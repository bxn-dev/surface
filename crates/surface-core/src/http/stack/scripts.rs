use super::{Detector, WebTechnologies, assets::Kind};

impl Detector<'_> {
    pub(super) fn import_map(&mut self, text: &str) {
        let Ok(map) = serde_json::from_str::<serde_json::Value>(text) else {
            return;
        };
        if let Some(imports) = map.get("imports").and_then(serde_json::Value::as_object) {
            for (name, location) in imports {
                if let Some(location) = location.as_str() {
                    self.module(name);
                    self.asset(location, Kind::Script);
                }
            }
        }
    }

    // Keep strings, regular expressions and comments out of identifier matches.
    // Only inspect literals used as module names, loader arguments or known runtime events.
    pub(super) fn script(&mut self, mut text: &str) {
        self.tech.format("JavaScript");
        while let Some(index) = text.find(['/', '\'', '"', '`']) {
            let (code, rest) = text.split_at(index);
            self.tech.script_code(code);
            if let Some(comment) = rest.strip_prefix("//") {
                text = comment
                    .split_once(['\r', '\n'])
                    .map_or("", |(_, tail)| tail);
            } else if let Some(comment) = rest.strip_prefix("/*") {
                text = comment.split_once("*/").map_or("", |(_, tail)| tail);
            } else if let Some(tail) = rest.strip_prefix('/')
                && !starts_pattern(code.trim_end())
            {
                text = tail;
            } else if let Some((literal, tail)) = quoted(rest) {
                if !rest.starts_with('/') {
                    self.literal(code.trim_end(), literal);
                }
                text = tail;
            } else {
                return; // Truncated sample or unterminated string.
            }
        }
        self.tech.script_code(text);
    }

    fn literal(&mut self, code: &str, value: &str) {
        // Modern wasm-bindgen loaders use init({ module_or_path: "..." }).
        let options = code
            .strip_suffix(':')
            .and_then(|s| s.trim_end().strip_suffix("module_or_path"))
            .and_then(|s| s.trim_end().strip_suffix('{'))
            .map(str::trim_end)
            .filter(|s| s.ends_with('('));
        let code = options.unwrap_or(code);
        let prefix = code.strip_suffix('(').unwrap_or(code).trim_end();
        let context = prefix
            .rsplit(|c: char| !identifier(c))
            .next()
            .unwrap_or_default();
        match context {
            "import" | "from" | "require" => self.module(value),
            "fetch" | "URL" | "init" | "initSync" | "__wbg_init" | "wasm_bindgen" => {
                let path = value.split(['?', '#']).next().unwrap_or_default();
                if path
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("wasm"))
                {
                    self.tech.format("WebAssembly");
                    if options.is_some()
                        && matches!(context, "init" | "__wbg_init" | "wasm_bindgen")
                    {
                        self.tech.tool("wasm-bindgen");
                    }
                }
            }
            "CustomEvent" | "Event" if value == "TrunkApplicationStarted" => {
                self.tech.tool("Trunk");
            }
            _ => {}
        }
    }

    fn module(&mut self, specifier: &str) {
        let specifier = specifier.split(['?', '#']).next().unwrap_or_default();
        if specifier.starts_with(['/', '.'])
            || specifier.contains(':')
            || (!specifier.contains('/') && specifier.contains('.'))
        {
            self.asset(specifier, Kind::Script);
        } else if specifier.starts_with("@angular/") {
            self.tech.framework("Angular");
        } else if specifier.starts_with("@hotwired/") {
            self.tech
                .package(specifier.trim_start_matches("@hotwired/"), Kind::Script);
        } else if let Some(package) = specifier.split('/').next() {
            self.tech.package(package, Kind::Script);
        }
    }
}

fn identifier(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
}

// A slash after an operand normally means division, not the start of a pattern.
fn starts_pattern(code: &str) -> bool {
    code.is_empty()
        || code.ends_with(|c| "=(:,;!?[{}&|~+*-^%<>".contains(c))
        || matches!(
            code.rsplit(|c| !identifier(c)).next(),
            Some("return" | "throw" | "case" | "yield" | "await")
        )
}

fn quoted(text: &str) -> Option<(&str, &str)> {
    let quote = text.as_bytes()[0];
    let mut escaped = false;
    let mut in_class = false;
    for (i, byte) in text.bytes().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if quote == b'/' && matches!(byte, b'[' | b']') {
            in_class = byte == b'[';
        } else if byte == quote && !in_class {
            return Some((&text[1..i], &text[i + 1..]));
        }
    }
    None
}

impl WebTechnologies {
    fn script_code(&mut self, code: &str) {
        let mut declaration = false;
        for token in code
            .split(|c| !identifier(c) && c != '.')
            .filter(|s| !s.is_empty())
        {
            let mut parts = token.split('.');
            let mut name = parts.next().unwrap_or_default();
            if matches!(name, "window" | "self" | "globalThis") {
                name = parts.next().unwrap_or_default();
            }
            let member = parts.next();
            match name {
                "WebAssembly"
                    if matches!(
                        member,
                        Some(
                            "instantiate"
                                | "instantiateStreaming"
                                | "compile"
                                | "compileStreaming"
                                | "Module"
                                | "Instance"
                        )
                    ) =>
                {
                    self.format("WebAssembly");
                }
                "wasm_bindgen" | "__wbg_init" | "__wbindgen_start" => {
                    self.tool("wasm-bindgen");
                    self.format("WebAssembly");
                }
                "ReactDOM" if member.is_some() => self.framework("React"),
                "React" if matches!(member, Some("createElement" | "useState" | "Fragment")) => {
                    self.framework("React");
                }
                name if name.starts_with("_reactListening") => self.framework("React"),
                "__next_f" | "__NEXT_DATA__" | "webpackChunk_N_E" => self.framework("Next.js"),
                "__remixContext" | "__remixManifest" | "__remixRouteModules" => {
                    self.framework("Remix");
                }
                "__NUXT__" => self.framework("Nuxt"),
                "Vue" if member.is_some() => self.framework("Vue.js"),
                "__vue_app__" => self.framework("Vue.js"),
                name if name.starts_with("__sveltekit_") => self.framework("SvelteKit"),
                "__svelte" => self.framework("Svelte"),
                "_$createComponent" => self.framework("Solid.js"),
                "_flutter" if member == Some("loader") => self.framework("Flutter"),
                "Shopify" if member == Some("theme") => {
                    self.cms.insert("Shopify".to_owned());
                }
                "prestashop" if declaration => {
                    self.cms.insert("PrestaShop".to_owned());
                }
                "Drupal" if member == Some("settings") => {
                    self.cms.insert("Drupal".to_owned());
                }
                "drupalSettings" => {
                    self.cms.insert("Drupal".to_owned());
                }
                "__vite__mapDeps" | "__vitePreload" => self.tool("Vite"),
                "webpackJsonp" | "__webpack_require__" => self.tool("webpack"),
                _ => {}
            }
            declaration = matches!(token, "var" | "let" | "const");
        }
    }
}
