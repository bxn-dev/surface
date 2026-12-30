//! Metadata from the bounded HTML sample. No link here is a request target.

use std::collections::BTreeSet;

use html5gum::{DefaultEmitter, StartTag, Token, Tokenizer};
use serde::{Deserialize, Serialize};

use super::{WebTechnologies, stack::Detector};

/// Selected declarations in an HTML head, not verified claims about the site.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageMetadata {
    /// Language on the root element.
    pub language: Option<String>,
    /// Search result description.
    pub description: Option<String>,
    /// Indexing instructions in the document (separate from `X-Robots-Tag`).
    pub robots: Option<String>,
    /// Declared canonical location, without query or fragment.
    pub canonical: Option<String>,
    /// Mobile viewport declaration.
    pub viewport: Option<String>,
    /// Self-reported publishing software.
    pub generator: Option<String>,
    /// Open Graph title used by link previews.
    pub og_title: Option<String>,
    /// Open Graph description used by link previews.
    pub og_description: Option<String>,
    /// An image was declared for link previews. Its URL is not stored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub og_image_declared: bool,
    /// Language and region declared for link previews, e.g. `de_DE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub og_locale: Option<String>,
    /// Up to 16 declared alternate language tags, without the linked URLs.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub alternate_languages: BTreeSet<String>,
    /// Number of JSON-LD script tags observed, without reading or validating the payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_ld_blocks: Option<usize>,
}

pub(super) fn parse(
    body: &[u8],
    technologies: &mut WebTechnologies,
    domain: Option<&str>,
) -> (Option<String>, Option<PageMetadata>) {
    let mut emitter = DefaultEmitter::default();
    // Treat scripts, styles and titles as text, not additional markup.
    emitter.naively_switch_states(true);
    let mut page = PageMetadata::default();
    let mut title = None;
    let mut title_text: Option<Vec<u8>> = None;
    let mut templates = 0;
    let mut in_head = true;
    let mut detector = Detector::new(technologies, domain);
    detector.standalone_filename(body);
    for token in Tokenizer::new_with_emitter(body, emitter).flatten() {
        match &token {
            Token::StartTag(tag) if tag.name == b"template" => templates += 1,
            Token::EndTag(tag) if tag.name == b"template" && templates > 0 => templates -= 1,
            _ if templates > 0 => continue,
            _ => detector.observe(&token, in_head),
        }
        if !in_head || templates > 0 {
            continue;
        }
        match token {
            Token::EndTag(tag) if tag.name == b"head" => in_head = false,
            Token::StartTag(tag) => match tag.name.as_slice() {
                b"body" => in_head = false,
                b"html" => page.language = attribute(&tag, b"lang"),
                b"title" if title.is_none() => title_text = Some(Vec::new()),
                b"meta" => page.meta(&tag),
                b"link" => page.link(&tag),
                b"script" => page.script(&tag),
                _ => {}
            },
            Token::String(text) => {
                if let Some(buffer) = &mut title_text {
                    buffer.extend_from_slice(&text.value);
                }
            }
            Token::EndTag(tag) if tag.name == b"title" => {
                if let Some(text) = title_text.take() {
                    title = clean(&text);
                }
            }
            _ => {}
        }
    }
    detector.finish();
    (title, (page != PageMetadata::default()).then_some(page))
}

impl PageMetadata {
    fn meta(&mut self, tag: &StartTag<()>) {
        let Some(key) = attribute(tag, b"name").or_else(|| attribute(tag, b"property")) else {
            return;
        };
        let field = match key.to_ascii_lowercase().as_str() {
            "description" => &mut self.description,
            "robots" => &mut self.robots,
            "viewport" => &mut self.viewport,
            "generator" => &mut self.generator,
            "og:title" => &mut self.og_title,
            "og:description" => &mut self.og_description,
            "og:locale" if self.og_locale.is_none() => {
                self.og_locale = attribute(tag, b"content").filter(|value| {
                    value.split_once('_').is_some_and(|(lang, region)| {
                        language_code(lang) && region.len() == 2 && letters(region)
                    })
                });
                return;
            }
            "og:image" if !self.og_image_declared => {
                self.og_image_declared = location(tag, b"content").is_some();
                return;
            }
            _ => return,
        };
        if field.is_none() {
            *field = attribute(tag, b"content");
        }
    }

    fn link(&mut self, tag: &StartTag<()>) {
        let Some(rel) = attribute(tag, b"rel") else {
            return;
        };
        let Some(href) = location(tag, b"href") else {
            return;
        };
        for token in rel.split_ascii_whitespace() {
            if token.eq_ignore_ascii_case("canonical") && self.canonical.is_none() {
                self.canonical = Some(href.clone());
            }
            if token.eq_ignore_ascii_case("alternate")
                && self.alternate_languages.len() < 16
                && let Some(language) = attribute(tag, b"hreflang")
                && alternate_language(&language)
            {
                self.alternate_languages
                    .insert(language.to_ascii_lowercase());
            }
        }
    }

    fn script(&mut self, tag: &StartTag<()>) {
        if attribute(tag, b"type")
            .is_some_and(|kind| kind.eq_ignore_ascii_case("application/ld+json"))
        {
            *self.json_ld_blocks.get_or_insert(0) += 1;
        }
    }
}

fn letters(value: &str) -> bool {
    value.bytes().all(|c| c.is_ascii_alphabetic())
}

fn language_code(value: &str) -> bool {
    matches!(value.len(), 2 | 3) && letters(value)
}

// Keep only language, optional script and region. Do not retain free-form private subtags.
fn alternate_language(value: &str) -> bool {
    if value.eq_ignore_ascii_case("x-default") {
        return true;
    }
    let mut parts = value.split('-');
    if !parts.next().is_some_and(language_code) {
        return false;
    }
    let mut region = parts.next();
    if region.is_some_and(|part| part.len() == 4 && letters(part)) {
        region = parts.next();
    }
    parts.next().is_none()
        && region.is_none_or(|part| {
            (part.len() == 2 && letters(part))
                || (part.len() == 3 && part.bytes().all(|c| c.is_ascii_digit()))
        })
}

fn location(tag: &StartTag<()>, key: &[u8]) -> Option<String> {
    let href = attribute(tag, key)?;
    let location = href.split(['?', '#']).next()?;
    if location.is_empty() || location.contains('@') {
        return None;
    }
    if location
        .split('/')
        .next()?
        .split_once(':')
        .is_some_and(|(scheme, _)| {
            !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https")
        })
    {
        return None;
    }
    Some(location.to_owned())
}

fn attribute(tag: &StartTag<()>, key: &[u8]) -> Option<String> {
    clean(&tag.attributes.get(key)?.value)
}

fn clean(bytes: &[u8]) -> Option<String> {
    let mut text = String::new();
    let mut space = false;
    for ch in String::from_utf8_lossy(bytes).chars() {
        if ch.is_whitespace() {
            space = !text.is_empty();
        } else if !ch.is_control() {
            if text.len() + usize::from(space) + ch.len_utf8() > 512 {
                break;
            }
            if space {
                text.push(' ');
                space = false;
            }
            text.push(ch);
        }
    }
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::{PageMetadata, WebTechnologies};

    fn parse(body: &[u8]) -> (Option<String>, Option<PageMetadata>) {
        super::parse(body, &mut WebTechnologies::default(), None)
    }

    #[test]
    fn extracts_bounded_plain_title() {
        assert_eq!(
            parse(b"<html><title> Surface  Test </title></html>")
                .0
                .as_deref(),
            Some("Surface Test")
        );
        assert_eq!(parse(b"no title"), (None, None));
    }

    #[test]
    fn retains_only_selected_head_data_and_decodes_entities() {
        let (title, page) = parse(
            br#"<html lang=en><head>
            <script>const text = '<title>noise</title>';</script>
            <template><meta name="description" content="inert"></template>
            <TITLE>  Cats &amp; Dogs </TITLE>
            <meta content='A   shop &amp; cafe' NAME='Description'>
            <meta name="ROBOTS" content="noindex">
            <meta property='og:title' content='Cats'>
            <meta name="generator" content="Cedar CMS">
            <link rel="alternate Canonical" href="/about?token=secret#fragment">
            </head><body><meta name="viewport" content="fake">"#,
        );
        assert_eq!(title.as_deref(), Some("Cats & Dogs"));
        let page = page.expect("HTML metadata");
        assert_eq!(page.language.as_deref(), Some("en"));
        assert_eq!(page.description.as_deref(), Some("A shop & cafe"));
        assert_eq!(page.canonical.as_deref(), Some("/about"));
        assert_eq!(page.robots.as_deref(), Some("noindex"));
        assert_eq!(page.generator.as_deref(), Some("Cedar CMS"));
        assert_eq!(page.og_title.as_deref(), Some("Cats"));
        assert!(page.viewport.is_none());
    }

    #[test]
    fn ignores_secrets_broken_titles_and_active_links() {
        let sample = br"<meta name=secret content=ignored>
             <link rel=canonical href=https://user:pass@example.test/>
             <link rel=canonical href=javascript:alert()>
             <title>unfinished";
        assert_eq!(parse(sample), (None, None));
    }

    #[test]
    fn preview_and_language_declarations_never_retain_urls_or_script_payloads() {
        let (_, page) = parse(
            br#"<head>
            <link rel=canonical href="/news">
            <link rel=alternate hreflang="EN" href="/en/secret:token?sig=secret#frag">
            <link rel=alternate hreflang="en" href="/duplicate">
            <link rel=alternate hreflang="fr" href="https://secret.test/private/secret">
            <link rel=alternate hreflang="de" href="https://user:secret@example.test/">
            <meta property="og:image" content="/private/secret/cover:large.jpeg?sig=secret">
            <meta property="og:locale" content="de_DE">
            <script type="application/ld+json">{"secret":"not collected"}</script>
            </head>"#,
        );
        let page = page.expect("HTML head");
        assert_eq!(page.alternate_languages, ["en".into(), "fr".into()].into());
        assert!(page.og_image_declared);
        assert_eq!(page.og_locale.as_deref(), Some("de_DE"));
        assert_eq!(page.json_ld_blocks, Some(1));
        assert!(
            !serde_json::to_string(&page)
                .expect("JSON")
                .contains("secret")
        );
    }

    #[test]
    fn ignores_private_values_in_language_fields() {
        let (_, page) = parse(
            br#"<head>
            <meta property="og:locale" content="https://example.test/private?token=secret">
            <meta property="og:site_name" content="/private/secret">
            <link rel="alternate" hreflang="en-x-secret" href="/en">
            <link rel="alternate" hreflang="secret" href="/en">
            <link rel="alternate" hreflang="zh-Hans-CN" href="/zh">
            <link rel="alternate" hreflang="x-default" href="/">
            </head>"#,
        );
        let page = page.expect("alternate language tags");
        assert!(page.og_locale.is_none());
        assert_eq!(
            page.alternate_languages,
            ["x-default".into(), "zh-hans-cn".into()].into()
        );
        assert!(
            !serde_json::to_string(&page)
                .expect("JSON")
                .contains("secret")
        );
    }

    #[test]
    fn bounds_language_declarations() {
        use std::fmt::Write;
        let mut links = String::new();
        for n in 0..100 {
            write!(
                links,
                r#"<link rel="alternate" hreflang="de-{n:03}" href="/de/{n}">"#
            )
            .expect("format link");
        }
        let (_, page) = parse(links.as_bytes());
        assert_eq!(page.expect("alternates").alternate_languages.len(), 16);
    }
}
