//! Lay out evidence once per view or width change, not on every scroll event.

use std::io;

use surface_report::{ReportRow, Tone, clean_terminal};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use super::terminal::{Frame, Ink, clip};

struct Line {
    label: Option<String>,
    indent: usize,
    text: String,
    ink: Ink,
}

pub(super) struct Page {
    width: usize,
    lines: Vec<Line>,
}

impl Page {
    pub(super) fn rows(width: usize, mut group: &[ReportRow]) -> Self {
        let mut page = Self {
            width,
            lines: vec![],
        };
        while !group.is_empty() {
            let count = group[1..]
                .iter()
                .position(|row| matches!(row, ReportRow::Heading(_)))
                .map_or(group.len(), |index| index + 1);
            let (current, rest) = group.split_at(count);
            let label_width = current
                .iter()
                .filter_map(|row| match row {
                    ReportRow::Field(label, _, _) => Some(label.width()),
                    _ => None,
                })
                .max()
                .unwrap_or(0)
                .max(15)
                .min(width / 3);
            for row in current {
                page.row(row, label_width);
            }
            group = rest;
        }
        page
    }

    pub(super) fn json(width: usize, json: &str) -> Self {
        let mut page = Self {
            width,
            lines: vec![],
        };
        for line in json.lines() {
            page.wrap(&clean_terminal(line), 0, Ink::Normal, false);
        }
        page
    }

    fn row(&mut self, row: &ReportRow, label_width: usize) {
        match row {
            ReportRow::Heading(title) => {
                if !self.lines.is_empty() {
                    self.wrap("", 0, Ink::Normal, false);
                }
                self.wrap(title, 0, Ink::Heading, true);
            }
            ReportRow::Note(note) => self.wrap(note, 0, Ink::Muted, true),
            ReportRow::Field(label, value, tone) => {
                let ink = match tone {
                    Tone::Normal => Ink::Normal,
                    Tone::Accent => Ink::Accent,
                    Tone::Good => Ink::Good,
                    Tone::Warning => Ink::Warning,
                    Tone::Bad => Ink::Bad,
                };
                if label.width() > label_width || self.width < 32 {
                    self.wrap(label, 0, Ink::Muted, true);
                    self.wrap(value, 2, ink, true);
                } else {
                    let start = self.lines.len();
                    self.wrap(value, label_width + 2, ink, true);
                    self.lines[start].label = Some(label.clone());
                }
            }
        }
    }

    fn wrap(&mut self, mut text: &str, indent: usize, ink: Ink, words: bool) {
        loop {
            let mut chunk = clip(text, self.width - indent);
            if chunk.len() < text.len()
                && words
                && !text[chunk.len()..].starts_with(' ')
                && let Some((head, _)) = chunk.rsplit_once(' ').filter(|(head, _)| !head.is_empty())
            {
                chunk = head;
            }
            let (value, consumed) = if chunk.is_empty() && !text.is_empty() {
                // A grapheme wider than the whole column must still advance the viewport.
                (
                    "�",
                    text.graphemes(true).next().map_or(text.len(), str::len),
                )
            } else {
                (chunk, chunk.len())
            };
            self.lines.push(Line {
                label: None,
                indent,
                text: value.to_owned(),
                ink,
            });
            text = &text[consumed..];
            if words {
                text = text.trim_start_matches(' ');
            }
            if text.is_empty() {
                break;
            }
        }
    }

    pub(super) fn max_scroll(&self, height: usize) -> usize {
        self.lines.len().saturating_sub(height)
    }

    pub(super) fn draw(
        &self,
        frame: &mut Frame,
        x: usize,
        y: usize,
        height: usize,
        top: usize,
    ) -> io::Result<()> {
        for (index, line) in self.lines.iter().skip(top).take(height).enumerate() {
            if let Some(label) = &line.label {
                frame.put(x, y + index, Ink::Muted, label)?;
            }
            frame.put(x + line.indent, y + index, line.ink, &line.text)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_fields_wrap_at_cell_boundaries_and_keep_the_label_once() {
        let value = "例e\u{301}".repeat(48);
        let page = Page::rows(
            40,
            &[ReportRow::Field("TXT".into(), value.clone(), Tone::Normal)],
        );
        assert!(page.max_scroll(2) > 0);
        assert!(
            page.lines
                .iter()
                .all(|line| line.indent + line.text.width() <= 40)
        );
        assert_eq!(
            page.lines
                .iter()
                .filter_map(|line| line.label.as_deref())
                .collect::<Vec<_>>(),
            ["TXT"]
        );
        assert_eq!(
            page.lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<String>(),
            value
        );
    }

    #[test]
    fn raw_view_does_not_send_control_or_bidi_sequences_to_the_terminal() {
        let page = Page::json(20, "a\u{001b}[2J\r\u{009b}b\u{202e}");
        assert_eq!(page.lines[0].text, "a [2J  b ");
    }
}
