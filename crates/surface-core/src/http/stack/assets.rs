use reqwest::Url;

use super::{Detector, WebTechnologies};

const MAX_DOMAINS: usize = 32;

pub(super) fn registrable(host: &str) -> Option<&str> {
    let domain = psl::domain(host.trim_end_matches('.').as_bytes())?;
    std::str::from_utf8(domain.as_bytes()).ok()
}

// Astro's image optimizer puts the source path in href, not in the asset path.
fn emdash_image(reference: &str) -> bool {
    const ENCODED: &str = "%2f_emdash%2f";
    let Some(query) = reference.strip_prefix("/_image?") else {
        return false;
    };
    query
        .split('#')
        .next()
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.strip_prefix("href="))
        .any(|value| {
            value.starts_with("/_emdash/")
                || value
                    .get(..ENCODED.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(ENCODED))
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Script,
    Style,
    Image,
    Other,
}

impl Detector<'_> {
    pub(super) fn asset(&mut self, reference: &str, kind: Kind) {
        let location = reference.split(['?', '#']).next().unwrap_or_default();
        if location.is_empty() || location.len() > 4096 {
            return;
        }
        if kind == Kind::Image && emdash_image(reference) {
            self.tech.cms.insert("EmDash".to_owned());
        }
        let absolute = if location.starts_with("//") {
            Url::parse(&format!("https:{location}")).ok()
        } else if location
            .split('/')
            .next()
            .is_some_and(|part| part.contains(':'))
        {
            Url::parse(location).ok()
        } else {
            self.tech.asset_path(location, kind);
            return;
        };
        let Some(url) = absolute.filter(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none()
        }) else {
            return;
        };
        if let Some(host) = url.domain() {
            self.tech.asset_host(host);
            if kind != Kind::Image
                && self.tech.external_services.len() < MAX_DOMAINS
                && let Some(domain) = registrable(host)
                && Some(domain) != self.origin
                && domain.len() <= 253
            {
                self.tech.external_services.insert(domain.to_owned());
            }
        }
        self.tech.asset_path(url.path(), kind);
    }
}

impl WebTechnologies {
    fn asset_host(&mut self, host: &str) {
        let cms = match registrable(host) {
            Some("shopify.com" | "shopifycdn.com") => "Shopify",
            Some("squarespace.com" | "squarespace-cdn.com") => "Squarespace",
            Some("wixstatic.com" | "parastorage.com") => "Wix",
            Some("website-files.com" | "webflow.com") => "Webflow",
            _ if host == "cdn.tailwindcss.com" => {
                self.css.insert("Tailwind CSS".to_owned());
                return;
            }
            _ => return,
        };
        self.cms.insert(cms.to_owned());
    }

    fn asset_path(&mut self, path: &str, kind: Kind) {
        let path = format!("/{}", path.trim_start_matches('/').to_ascii_lowercase());
        let file = path.rsplit('/').next().unwrap_or_default();
        self.wordpress_asset(&path, file);
        for (marker, cms) in [
            ("/_emdash/", "EmDash"),
            ("%2f_emdash%2f", "EmDash"),
            ("/media/jui/", "Joomla"),
            ("/media/system/js/joomla", "Joomla"),
            ("/cpresources/", "Craft CMS"),
            ("/static/frontend/magento/", "Magento"),
            ("/modules/ps_", "PrestaShop"),
            ("/typo3/", "TYPO3"),
            ("/typo3conf/", "TYPO3"),
            ("/core/misc/drupal", "Drupal"),
            ("/cdn/shop/", "Shopify"),
        ] {
            if path.contains(marker) {
                self.cms.insert(cms.to_owned());
            }
        }
        for (marker, framework) in [
            ("/_astro/", "Astro"),
            ("/_next/", "Next.js"),
            ("/_nuxt/", "Nuxt"),
            ("/_app/immutable/", "SvelteKit"),
            ("/livewire/livewire", "Livewire"),
        ] {
            if path.contains(marker) {
                self.framework(framework);
            }
        }
        if kind != Kind::Image && file.rsplit_once('.').is_some_and(|(_, ext)| ext == "wasm") {
            self.format("WebAssembly");
        }
        if kind == Kind::Script {
            self.loader(&path, file);
        }
        if matches!(kind, Kind::Script | Kind::Style) {
            self.package(file, kind);
            // Versioned package URLs can end in a generic file like `dist/index.js`.
            for segment in path.split('/') {
                if let Some((package, version)) = segment.split_once('@')
                    && !package.is_empty()
                    && !version.is_empty()
                {
                    self.package(package, kind);
                }
            }
        }
    }

    fn loader(&mut self, path: &str, file: &str) {
        if path.contains("/_framework/")
            && file.starts_with("blazor.")
            && file.rsplit_once('.').is_some_and(|(_, ext)| ext == "js")
        {
            self.framework("Blazor");
            if file.starts_with("blazor.webassembly.") {
                self.format("WebAssembly");
            }
        }
        if path.contains("/@tailwindcss/browser") {
            self.css.insert("Tailwind CSS".to_owned());
        }
        if path == "/@vite/client" || path == "/@react-refresh" {
            self.tool("Vite");
        }
        if path == "/@react-refresh" {
            self.framework("React");
        }
        match file {
            "wasm_exec.js" => {
                self.runtime("Go");
                self.format("WebAssembly");
            }
            "flutter_bootstrap.js" | "flutter.js" => self.framework("Flutter"),
            "wasm-bindgen.js" | "wasm_bindgen.js" => {
                self.tool("wasm-bindgen");
                self.format("WebAssembly");
            }
            _ => {}
        }
    }

    pub(super) fn package(&mut self, file: &str, kind: Kind) {
        let name = file.split('.').next().unwrap_or_default();
        let name = name
            .split_once('-')
            .filter(|(_, suffix)| suffix.starts_with(|c: char| c.is_ascii_digit()))
            .map_or(name, |(package, _)| package);
        let css = match name {
            "bootstrap" => Some("Bootstrap"),
            "bulma" => Some("Bulma"),
            "foundation" => Some("Foundation"),
            "tailwind" | "tailwindcss" => Some("Tailwind CSS"),
            "materialize" => Some("Materialize"),
            "uikit" => Some("UIkit"),
            "pico" => Some("Pico CSS"),
            _ => None,
        };
        if let Some(css) = css {
            self.css.insert(css.to_owned());
            return;
        }
        if kind != Kind::Script {
            return;
        }
        let library = match name {
            "react" | "react-dom" => return self.framework("React"),
            "preact" => return self.framework("Preact"),
            "vue" => return self.framework("Vue.js"),
            "angular" => return self.framework("AngularJS"),
            "svelte" => return self.framework("Svelte"),
            "alpine" | "alpinejs" => return self.framework("Alpine.js"),
            "solid-js" => return self.framework("Solid.js"),
            "ember" => return self.framework("Ember.js"),
            "lit-html" | "lit-element" | "lit" => return self.framework("Lit"),
            "jquery" | "jquery-migrate" => "jQuery",
            "htmx" => "htmx",
            "gsap" => "GSAP",
            "backbone" => "Backbone.js",
            "d3" | "d3-selection" => "D3.js",
            "three" => "Three.js",
            "turbo" => "Turbo",
            "stimulus" => "Stimulus",
            "lodash" => "Lodash",
            "underscore" => "Underscore.js",
            "moment" => "Moment.js",
            "chart" => "Chart.js",
            "swiper" | "swiper-bundle" => "Swiper",
            "axios" => "Axios",
            _ => return,
        };
        self.libraries.insert(library.to_owned());
    }
}
