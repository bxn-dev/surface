//! Metadata from the bounded HTML sample. No link here is a request target.

use html5gum::{DefaultEmitter, StartTag, Token, Tokenizer};
use serde::{Deserialize, Serialize};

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
}

pub(super) fn parse(body: &[u8]) -> (Option<String>, Option<PageMetadata>) {
    let mut emitter = DefaultEmitter::default();
    // Treat scripts, styles and titles as text, not additional markup.
    emitter.naively_switch_states(true);
    let mut page = PageMetadata::default();
    let mut title = None;
    let mut title_text: Option<Vec<u8>> = None;
    let mut templates = 0;
    for token in Tokenizer::new_with_emitter(body, emitter).flatten() {
        match token {
            Token::StartTag(tag) if tag.name == b"template" => templates += 1,
            Token::EndTag(tag) if tag.name == b"template" && templates > 0 => templates -= 1,
            _ if templates > 0 => {}
            Token::EndTag(tag) if tag.name == b"head" => break,
            Token::StartTag(tag) => match tag.name.as_slice() {
                b"body" => break,
                b"html" => page.language = attribute(&tag, b"lang"),
                b"title" if title.is_none() => title_text = Some(Vec::new()),
                b"meta" => page.meta(&tag),
                b"link" if page.canonical.is_none() => page.canonical = canonical(&tag),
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
            _ => return,
        };
        if field.is_none() {
            *field = attribute(tag, b"content");
        }
    }
}

fn canonical(tag: &StartTag<()>) -> Option<String> {
    if !attribute(tag, b"rel")?
        .split_ascii_whitespace()
        .any(|rel| rel.eq_ignore_ascii_case("canonical"))
    {
        return None;
    }
    let href = attribute(tag, b"href")?;
    let location = href.split(['?', '#']).next()?;
    if location.is_empty() || location.contains('@') {
        return None;
    }
    if location.split_once(':').is_some_and(|(scheme, _)| {
        !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https")
    }) {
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
    use super::parse;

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
}
