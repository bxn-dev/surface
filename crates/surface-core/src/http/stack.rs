//! Passive inventory of the current HTTP response. Asset references are data, never requests.
//! Some recognition rules are adapted from Quien v0.13.0 (see `THIRD_PARTY_NOTICES.md`).

mod assets;
mod headers;
mod markup;
mod scripts;
mod wordpress;

use std::collections::BTreeSet;

use html5gum::{StartTag, Token};
use serde::{Deserialize, Serialize};

/// Technologies referenced by one response, without script bodies, asset URLs or cookie values.
///
/// ```
/// # fn uses_wasm(response: &surface_core::HttpObservation) -> bool {
/// response.technologies.formats.contains("WebAssembly")
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebTechnologies {
    /// Web formats, for example HTML, CSS, JavaScript and WebAssembly.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub formats: BTreeSet<String>,
    /// Application frameworks and site builders such as Astro and Laravel.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub frameworks: BTreeSet<String>,
    /// Languages and runtimes with a specific marker, independent of the web format.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub runtimes: BTreeSet<String>,
    /// Build tools and language bindings identified in asset or loader declarations.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub tooling: BTreeSet<String>,
    /// Content management and commerce platforms.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub cms: BTreeSet<String>,
    /// `WordPress` plugins named in the document or identified from their asset directories.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub plugins: BTreeSet<String>,
    /// JavaScript libraries.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub libraries: BTreeSet<String>,
    /// CSS frameworks and tooling.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub css: BTreeSet<String>,
    /// Content delivery and hosting providers.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub infrastructure: BTreeSet<String>,
    /// Registrable domains of external scripts and linked assets.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub external_services: BTreeSet<String>,
}

impl WebTechnologies {
    /// Whether all groups are empty, including for reports predating this inventory.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    fn framework(&mut self, name: &str) {
        if self.frameworks.contains(name) {
            return;
        }
        self.frameworks.insert(name.to_owned());
        match name {
            "Next.js" | "Gatsby" | "Remix" | "Docusaurus" => self.framework("React"),
            "Nuxt" => self.framework("Vue.js"),
            "SvelteKit" => self.framework("Svelte"),
            "Livewire" => self.framework("Laravel"),
            "Topcoat" | "Leptos" | "Dioxus" | "Yew" => self.runtime("Rust"),
            "Blazor" | "ASP.NET" | "ASP.NET Core" => self.runtime(".NET"),
            "Laravel" | "Symfony" => self.runtime("PHP"),
            "Django" | "FastAPI" | "Flask" => self.runtime("Python"),
            "Ruby on Rails" => self.runtime("Ruby"),
            "Express" | "NestJS" => self.runtime("Node.js"),
            "Spring Boot" => self.runtime("JVM"),
            "Flutter" => self.runtime("Dart"),
            _ => {}
        }
    }

    fn runtime(&mut self, name: &str) {
        self.runtimes.insert(name.to_owned());
    }

    fn tool(&mut self, name: &str) {
        self.tooling.insert(name.to_owned());
        if matches!(name, "Trunk" | "wasm-bindgen") {
            self.runtime("Rust");
        }
    }

    fn format(&mut self, name: &str) {
        if !self.formats.contains(name) {
            self.formats.insert(name.to_owned());
        }
    }

    fn generator(&mut self, generator: &str) {
        let name = generator
            .split([' ', '/', ';', ','])
            .next()
            .unwrap_or_default()
            .trim_end_matches('!')
            .to_ascii_lowercase();
        let cms = match name.as_str() {
            "wordpress" => "WordPress",
            "drupal" => "Drupal",
            "joomla" => "Joomla",
            "ghost" => "Ghost",
            "typo3" => "TYPO3",
            "shopify" => "Shopify",
            "prestashop" => "PrestaShop",
            "wix.com" | "wix" => "Wix",
            "squarespace" => "Squarespace",
            "webflow" => "Webflow",
            "magento" => "Magento",
            "emdash" => "EmDash",
            "blogger" => "Blogger",
            "mediawiki" => "MediaWiki",
            "hugo" => "Hugo",
            "jekyll" => "Jekyll",
            "eleventy" => "Eleventy",
            "astro" => return self.framework("Astro"),
            "gatsby" => return self.framework("Gatsby"),
            "next.js" => return self.framework("Next.js"),
            "nuxt" | "nuxt.js" => return self.framework("Nuxt"),
            "sveltekit" => return self.framework("SvelteKit"),
            "docusaurus" => return self.framework("Docusaurus"),
            "yew" => return self.framework("Yew"),
            "leptos" => return self.framework("Leptos"),
            "dioxus" => return self.framework("Dioxus"),
            "vitepress" => return self.framework("VitePress"),
            "woocommerce" | "elementor" => {
                self.plugin(&name);
                "WordPress"
            }
            _ => return,
        };
        self.cms.insert(cms.to_owned());
    }
}

#[derive(Clone, Copy)]
enum Inline {
    Script,
    ImportMap,
    Style,
}

/// Shares the metadata tokenizer, including its raw-text and template handling.
pub(super) struct Detector<'a> {
    tech: &'a mut WebTechnologies,
    origin: Option<&'a str>,
    inline: Option<Inline>,
    tailwind: markup::Utilities,
}

impl<'a> Detector<'a> {
    pub(super) fn new(tech: &'a mut WebTechnologies, domain: Option<&'a str>) -> Self {
        Self {
            tech,
            origin: domain.and_then(assets::registrable),
            inline: None,
            tailwind: markup::Utilities::default(),
        }
    }

    pub(super) fn observe(&mut self, token: &Token<()>, in_head: bool) {
        match token {
            Token::Doctype(tag) if tag.name == b"html" => self.tech.format("HTML"),
            Token::StartTag(tag) => {
                self.tech.format("HTML");
                self.tag(tag, in_head);
            }
            Token::EndTag(tag) if matches!(tag.name.as_slice(), b"script" | b"style") => {
                self.inline = None;
            }
            Token::String(text) if self.inline.is_some() => {
                let text = String::from_utf8_lossy(&text.value);
                if !text.trim().is_empty() {
                    match self.inline {
                        Some(Inline::Script) => self.script(&text),
                        Some(Inline::ImportMap) => self.import_map(&text),
                        Some(Inline::Style) => self.tech.style(&text),
                        None => {}
                    }
                }
            }
            Token::Comment(text) => {
                let text = String::from_utf8_lossy(&text.value);
                let text = text.trim_start();
                if text.starts_with("::topcoat::") {
                    self.tech.framework("Topcoat");
                } else {
                    self.tech.wordpress_comment(text);
                }
            }
            _ => {}
        }
    }

    pub(super) fn finish(self) {
        if self.tailwind.detected() {
            self.tech.css.insert("Tailwind CSS".to_owned());
        }
        if !self.tech.css.is_empty() {
            self.tech.format("CSS");
        }
        // Classes and comments can precede the first WordPress asset in document order.
        if !self.tech.cms.contains("WordPress") {
            self.tech.plugins.clear();
        }
    }
}

fn attribute<'a>(tag: &'a StartTag<()>, name: &[u8]) -> &'a str {
    tag.attributes
        .get(name)
        .and_then(|value| std::str::from_utf8(&value.value).ok())
        .unwrap_or_default()
        .trim()
}

#[cfg(test)]
mod tests;
