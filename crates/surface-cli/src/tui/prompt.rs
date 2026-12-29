//! Single-line target editor. Pasting never submits a lookup.

use std::io;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use surface_core::Lookup;
use surface_report::clean_terminal;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use super::quit_key;
use super::terminal::{Frame, Ink, Terminal, clip};
use crate::lookup;

pub(super) async fn ask(term: &mut Terminal, selectors: &[String]) -> io::Result<Option<Lookup>> {
    let mut prompt = Prompt::default();
    loop {
        term.draw(|frame| prompt.draw(frame))?;
        match term.next().await? {
            None => return Ok(None),
            Some(Event::Key(key)) if key.code == KeyCode::Esc || quit_key(key) => return Ok(None),
            Some(Event::Key(key)) if key.code == KeyCode::Enter => {
                match lookup::start(prompt.text.trim(), selectors.to_vec()) {
                    Ok(lookup) => return Ok(Some(lookup)),
                    Err(error) => prompt.error = clean_terminal(&error.message),
                }
            }
            Some(Event::Key(key)) => prompt.edit(key),
            Some(Event::Paste(text)) => prompt.insert(text.trim()),
            _ => {}
        }
    }
}

#[derive(Default)]
struct Prompt {
    text: String,
    cursor: usize,
    error: String,
}

impl Prompt {
    fn previous(&self) -> usize {
        self.text[..self.cursor]
            .grapheme_indices(true)
            .next_back()
            .map_or(0, |(i, _)| i)
    }

    fn next(&self) -> usize {
        self.cursor
            + self.text[self.cursor..]
                .graphemes(true)
                .next()
                .map_or(0, str::len)
    }

    fn edit(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        self.error.clear();
        match key.code {
            KeyCode::Left => self.cursor = self.previous(),
            KeyCode::Right => self.cursor = self.next(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Backspace => {
                let prev = self.previous();
                self.text.drain(prev..self.cursor);
                self.cursor = prev;
            }
            KeyCode::Delete => {
                self.text.drain(self.cursor..self.next());
            }
            KeyCode::Char('u') if control => {
                self.text.clear();
                self.cursor = 0;
            }
            KeyCode::Char(ch) if !control && !key.modifiers.contains(KeyModifiers::ALT) => {
                self.insert(ch.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        }
    }

    fn insert(&mut self, text: &str) {
        if self.text.len() + text.len() > 4096 {
            "Target too long. Use at most 4096 bytes.".clone_into(&mut self.error);
        } else if clean_terminal(text) != text {
            "Enter a single target without control characters.".clone_into(&mut self.error);
        } else {
            self.error.clear();
            self.text.insert_str(self.cursor, text);
            self.cursor += text.len();
        }
    }

    fn visible(&self, width: usize) -> (&str, usize) {
        let mut start = self.cursor;
        let mut column = 0;
        for (i, grapheme) in self.text[..self.cursor].grapheme_indices(true).rev() {
            if column + grapheme.width() >= width {
                break;
            }
            start = i;
            column += grapheme.width();
        }
        (clip(&self.text[start..], width), column)
    }

    fn draw(&self, frame: &mut Frame) -> io::Result<()> {
        let w = frame.width.min(62);
        let h = (frame.height - 1).min(10);
        let x = (frame.width - w) / 2;
        let y = (frame.height - h) / 3;
        let pad = if w >= 42 { 4 } else { 2 };
        let inner = w - 2 * pad;
        let left = x + pad;
        let row = y + h - 4;
        frame.border(x, y, w, h)?;
        frame.put(left, y + 1 + usize::from(h >= 9), Ink::Accent, "surface")?;
        let label = if inner >= 25 {
            "Domain, URL or IP address"
        } else {
            "Target"
        };
        frame.put(left, row - 1 - usize::from(h >= 9), Ink::Normal, label)?;
        frame.put(left, row, Ink::Accent, "›")?;
        let (text, offset) = self.visible(inner - 2);
        if text.is_empty() {
            frame.put(
                left + 2,
                row,
                Ink::Muted,
                clip("example.org or 192.0.2.1", inner - 2),
            )?;
        } else {
            frame.put(left + 2, row, Ink::Normal, text)?;
        }
        frame.put(left, row + 1, Ink::Border, &"─".repeat(inner))?;
        if self.error.is_empty() {
            if inner >= 41 {
                frame.put(
                    left,
                    row + 2,
                    Ink::Muted,
                    "Only look up targets you may assess.",
                )?;
            }
        } else {
            frame.put(left, row + 2, Ink::Bad, clip(&self.error, inner))?;
        }
        let hints = if w >= 48 {
            "enter look up   ·   ctrl+u clear   ·   esc quit"
        } else {
            "enter start · esc quit"
        };
        frame.put(x + (w - hints.width()) / 2, y + h, Ink::Muted, hints)?;
        frame.cursor(left + 2 + offset, row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_and_scrolls_by_grapheme_after_a_paste() {
        let mut prompt = Prompt::default();
        prompt.insert("例e\u{301}.test");
        assert_eq!(prompt.visible(5), ("test", 4));
        prompt.edit(KeyCode::Home.into());
        prompt.edit(KeyCode::Right.into());
        prompt.edit(KeyCode::Delete.into());
        assert_eq!(prompt.visible(4), ("例.t", 2));
        prompt.insert("foo\nbar");
        prompt.insert("\u{1b}[1A");
        prompt.insert(&"a".repeat(4097));
        assert_eq!(prompt.text, "例.test");
        prompt.edit(KeyCode::Backspace.into());
        assert_eq!(prompt.text, ".test");
    }
}
