use std::collections::BTreeSet;

use html5gum::StartTag;

use super::{Detector, Inline, WebTechnologies, assets::Kind, attribute};

impl Detector<'_> {
    pub(super) fn tag(&mut self, tag: &StartTag<()>, in_head: bool) {
        let name = tag.name.as_slice();
        match name {
            b"meta" if in_head && attribute(tag, b"name").eq_ignore_ascii_case("generator") => {
                self.tech.generator(attribute(tag, b"content"));
            }
            b"script" => self.script_tag(tag),
            b"link" => self.link(tag),
            b"img" | b"source" => self.asset(attribute(tag, b"src"), Kind::Image),
            b"style" => {
                let kind = attribute(tag, b"type");
                if kind.eq_ignore_ascii_case("text/tailwindcss") {
                    self.tech.css.insert("Tailwind CSS".to_owned());
                    self.inline = Some(Inline::Style);
                } else if kind.is_empty() || kind.eq_ignore_ascii_case("text/css") {
                    self.inline = Some(Inline::Style);
                }
            }
            b"astro-island" => {
                self.tech.framework("Astro");
                self.asset(attribute(tag, b"component-url"), Kind::IslandModule);
                self.asset(attribute(tag, b"renderer-url"), Kind::IslandModule);
            }
            b"astro-slot" | b"astro-static-slot" => self.tech.framework("Astro"),
            b"leptos-island" | b"leptos-children" => self.tech.framework("Leptos"),
            b"turbo-frame" | b"turbo-stream" => {
                self.tech.libraries.insert("Turbo".to_owned());
            }
            _ => {}
        }
        self.tech.element_id(attribute(tag, b"id"));
        for class in attribute(tag, b"class").split_ascii_whitespace() {
            self.tailwind.observe(class);
            self.tech.class(class);
        }
        self.attributes(tag);
    }

    fn attributes(&mut self, tag: &StartTag<()>) {
        for (attr, value) in &tag.attributes {
            let key = attr.as_slice();
            match key {
                b"style" if !value.value.is_empty() => self.tech.format("CSS"),
                b"onclick" | b"onload" | b"onerror" | b"onsubmit" | b"onchange" | b"oninput"
                | b"onfocus" | b"onmouseover" | b"onkeydown"
                    if !value.value.is_empty() =>
                {
                    self.tech.format("JavaScript");
                }
                b"data-reactroot" | b"data-reactid" | b"data-react-helmet" => {
                    self.tech.framework("React");
                }
                b"data-v-app" | b"v-cloak" => self.tech.framework("Vue.js"),
                b"ng-version" | b"ng-server-context" => self.tech.framework("Angular"),
                b"ng-app" | b"data-ng-app" => self.tech.framework("AngularJS"),
                b"data-topcoat-usize-bits"
                    if tag.name == b"script" && matches!(value.value.as_slice(), b"32" | b"64") =>
                {
                    self.tech.framework("Topcoat");
                }
                b"data-dioxus-id" | b"data-dioxus-head-key" => self.tech.framework("Dioxus"),
                b"wire:id" | b"wire:snapshot" | b"wire:model" => self.tech.framework("Livewire"),
                b"x-data" | b"x-init" => self.tech.framework("Alpine.js"),
                b"hx-get" | b"hx-post" | b"hx-swap" | b"hx-trigger" | b"data-hx-get"
                | b"data-hx-post" => {
                    self.tech.libraries.insert("htmx".to_owned());
                }
                b"data-turbo" | b"data-turbo-frame" => {
                    self.tech.libraries.insert("Turbo".to_owned());
                }
                b"data-controller" if !value.value.is_empty() => {
                    self.tech.libraries.insert("Stimulus".to_owned());
                }
                b"data-bs-toggle" | b"data-bs-target" | b"data-bs-dismiss" => {
                    self.tech.css.insert("Bootstrap".to_owned());
                }
                b"data-wf-site" | b"data-wf-page" => {
                    self.tech.cms.insert("Webflow".to_owned());
                }
                b"data-mage-init" => {
                    self.tech.cms.insert("Magento".to_owned());
                }
                _ if key.starts_with(b"data-topcoat-on:")
                    || key.starts_with(b"data-topcoat-bind:") =>
                {
                    self.tech.framework("Topcoat");
                }
                _ if key.starts_with(b"data-astro-") => self.tech.framework("Astro"),
                _ if key
                    .strip_prefix(b"data-v-")
                    .is_some_and(|id| id.len() == 8 && id.iter().all(u8::is_ascii_hexdigit)) =>
                {
                    self.tech.framework("Vue.js");
                }
                _ if key.starts_with(b"data-sveltekit-") => self.tech.framework("SvelteKit"),
                _ if key.starts_with(b"x-bind:") || key.starts_with(b"x-on:") => {
                    self.tech.framework("Alpine.js");
                }
                _ => {}
            }
        }
    }

    fn script_tag(&mut self, tag: &StartTag<()>) {
        let src = attribute(tag, b"src");
        match attribute(tag, b"type").to_ascii_lowercase().as_str() {
            ""
            | "module"
            | "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "application/x-javascript"
            | "text/jscript" => {
                if !src.is_empty() {
                    self.tech.format("JavaScript");
                    self.asset(src, Kind::Script);
                } else if !tag.attributes.contains_key(b"src".as_slice()) {
                    self.inline = Some(Inline::Script);
                }
            }
            "application/wasm" => self.tech.format("WebAssembly"),
            "importmap" if src.is_empty() => self.inline = Some(Inline::ImportMap),
            "text/x-magento-init" => {
                self.tech.cms.insert("Magento".to_owned());
            }
            _ => {} // JSON-LD, templates and other data blocks are not executable scripts.
        }
    }

    fn link(&mut self, tag: &StartTag<()>) {
        let rel = attribute(tag, b"rel").to_ascii_lowercase();
        let has = |value| rel.split_ascii_whitespace().any(|token| token == value);
        if has("https://api.w.org/") {
            self.tech.cms.insert("WordPress".to_owned());
        }
        if has("rust") && tag.attributes.contains_key(b"data-trunk".as_slice()) {
            self.tech.tool("Trunk");
        }
        let href = attribute(tag, b"href");
        if href.is_empty() {
            return;
        }
        let dest = attribute(tag, b"as");
        let script =
            has("modulepreload") || (has("preload") && dest.eq_ignore_ascii_case("script"));
        let style = has("stylesheet") || (has("preload") && dest.eq_ignore_ascii_case("style"));
        if script || style || has("preload") || has("icon") {
            if style {
                self.tech.format("CSS");
            }
            if script {
                self.tech.format("JavaScript");
            }
            if has("preload") && attribute(tag, b"type").eq_ignore_ascii_case("application/wasm") {
                self.tech.format("WebAssembly");
            }
            self.asset(
                href,
                if script {
                    Kind::Script
                } else if style {
                    Kind::Style
                } else {
                    Kind::Other
                },
            );
        } else if rel.is_empty() {
            self.asset(href, Kind::Other);
        } else if (has("pingback") || has("edituri"))
            && href.split(['?', '#']).next().is_some_and(|path| {
                path.rsplit('/')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("xmlrpc.php"))
            })
        {
            self.tech.cms.insert("WordPress".to_owned());
        }
    }
}

impl WebTechnologies {
    fn element_id(&mut self, id: &str) {
        match id {
            "__NEXT_DATA__" | "__next_data__" | "__next" => self.framework("Next.js"),
            "__NUXT_DATA__" | "__nuxt_data__" | "__nuxt" => self.framework("Nuxt"),
            "___gatsby" => self.framework("Gatsby"),
            "global-styles-inline-css" | "wp-block-library-css" => {
                self.cms.insert("WordPress".to_owned());
            }
            "wc-cart-fragments-js" | "wc-cart-fragments-js-extra" => {
                self.cms.insert("WordPress".to_owned());
                self.plugin("woocommerce");
            }
            "prestashop" => {
                self.cms.insert("PrestaShop".to_owned());
            }
            _ => {}
        }
    }

    fn class(&mut self, class: &str) {
        if class.starts_with("svelte-") {
            self.framework("Svelte");
        } else if class == "ember-view" {
            self.framework("Ember.js");
        } else if class.starts_with("wp-block-") {
            self.cms.insert("WordPress".to_owned());
        } else {
            self.wordpress_class(class);
        }
    }

    pub(super) fn style(&mut self, css: &str) {
        self.format("CSS");
        if css.contains("tailwindcss v")
            || css.contains("@tailwind utilities")
            || (css.contains("--tw-") && css.contains("var(--tw-"))
        {
            self.css.insert("Tailwind CSS".to_owned());
        }
        if css.contains("--bs-body-") {
            self.css.insert("Bootstrap".to_owned());
        }
        if css.contains(".svelte-") {
            self.framework("Svelte");
        }
    }
}

/// Count distinct families, not repeated classes on a list of similar elements.
#[derive(Default)]
pub(super) struct Utilities {
    families: BTreeSet<&'static str>,
    distinctive: bool,
}

impl Utilities {
    fn observe(&mut self, class: &str) {
        let utility = class
            .rsplit(':')
            .next()
            .unwrap_or_default()
            .trim_matches('!');
        let (family, value) = utility.split_once('-').unwrap_or((utility, ""));
        let key = match family {
            "flex" | "grid" | "block" | "hidden" | "inline" => "display",
            "items" | "justify" | "gap" | "space" | "place" => "alignment",
            "mb" | "mt" | "my" | "mx" | "mr" | "ml" | "m" => "margin",
            "pb" | "pt" | "py" | "px" | "pr" | "pl" | "p" => "padding",
            "max" | "min" | "w" | "h" | "size" => "size",
            "font" | "tracking" | "leading" => "font",
            "text" => "text",
            "bg" => "background",
            "border" | "ring" => "border",
            "shadow" => "shadow",
            "rounded" => "radius",
            _ => return,
        };
        self.distinctive |= utility != class
            || value.starts_with('[')
            || utility.starts_with("grid-cols-")
            || utility.starts_with("max-w-")
            || matches!(
                utility,
                "text-xs"
                    | "text-sm"
                    | "text-base"
                    | "text-lg"
                    | "text-xl"
                    | "items-center"
                    | "justify-between"
                    | "font-semibold"
                    | "rounded-full"
            )
            || value.rsplit_once('-').is_some_and(|(_, shade)| {
                shade.parse::<u16>().is_ok_and(|n| (50..=950).contains(&n))
            });
        self.families.insert(key);
    }

    pub(super) fn detected(&self) -> bool {
        self.distinctive && self.families.len() >= 5
    }
}
