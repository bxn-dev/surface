//! Terminal ownership and cell-aware drawing. Only this module emits control sequences.

use std::env;
use std::io::{self, Stdout, Write};

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, Event, EventStream, KeyEventKind,
};
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{execute, queue};
use futures::StreamExt;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::{AppError, EXIT_SCAN_FAILED};

#[expect(
    clippy::needless_pass_by_value,
    reason = "map_err passes the owned I/O error"
)]
pub(super) fn failure(error: io::Error) -> AppError {
    AppError::new(format!("terminal: {error}"), EXIT_SCAN_FAILED)
}

pub(super) struct Terminal {
    output: Stdout,
    events: EventStream,
    theme: Theme,
}

impl Terminal {
    pub(super) fn open() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let mut term = Self {
            output: io::stdout(),
            events: EventStream::new(),
            theme: Theme::detect(),
        };
        execute!(
            term.output,
            EnterAlternateScreen,
            EnableBracketedPaste,
            Hide
        )?;
        Ok(term)
    }

    pub(super) async fn next(&mut self) -> io::Result<Option<Event>> {
        loop {
            let event = tokio::select! {
                event = self.events.next() => event.transpose()?,
                signal = tokio::signal::ctrl_c() => {
                    signal?;
                    return Ok(None);
                }
            };
            match event {
                Some(Event::Key(key)) if key.kind == KeyEventKind::Release => {}
                Some(Event::FocusGained | Event::FocusLost | Event::Mouse(_)) => {}
                _ => return Ok(event),
            }
        }
    }

    pub(super) fn draw(
        &mut self,
        paint: impl FnOnce(&mut Frame) -> io::Result<()>,
    ) -> io::Result<()> {
        let (cols, rows) = terminal::size()?;
        let mut frame = Frame::new(cols, rows, self.theme);
        queue!(
            frame.bytes,
            Hide,
            SetAttribute(Attribute::Reset),
            Clear(ClearType::All)
        )?;
        if cols < 24 || rows < 8 {
            frame.put(0, 0, Ink::Warning, "Resize to 24×8 or larger")?;
        } else {
            paint(&mut frame)?;
        }
        queue!(frame.bytes, SetAttribute(Attribute::Reset), ResetColor)?;
        let mut output = self.output.lock();
        output.write_all(&frame.bytes)?;
        output.flush()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = execute!(
            self.output,
            SetAttribute(Attribute::Reset),
            ResetColor,
            Show,
            DisableBracketedPaste,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

#[derive(Clone, Copy)]
pub(super) enum Ink {
    Normal,
    Accent,
    Heading,
    Muted,
    Border,
    Active,
    Good,
    Bad,
    Warning,
}

#[derive(Clone, Copy)]
enum Theme {
    Light,
    Dark,
    Mono,
}

impl Theme {
    fn detect() -> Self {
        if env::var_os("NO_COLOR").is_some_and(|s| !s.is_empty()) {
            return Self::Mono;
        }
        match env::var("SURFACE_THEME")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => {
                let colors = env::var("COLORFGBG").unwrap_or_default();
                match colors.rsplit(';').next() {
                    Some("7" | "15") => Self::Light,
                    _ => Self::Dark,
                }
            }
        }
    }

    fn color(self, ink: Ink) -> Color {
        let (light, dark) = match ink {
            Ink::Normal => return Color::Reset,
            Ink::Heading | Ink::Warning => ((142, 80, 8), (250, 203, 111)),
            Ink::Accent | Ink::Active => ((0, 99, 125), (88, 217, 231)),
            Ink::Muted => ((80, 94, 112), (159, 177, 196)),
            Ink::Border => ((128, 145, 161), (80, 104, 128)),
            Ink::Good => ((16, 110, 66), (113, 220, 166)),
            Ink::Bad => ((173, 36, 57), (255, 139, 146)),
        };
        let (r, g, b) = match self {
            Self::Mono => return Color::Reset,
            Self::Light => light,
            Self::Dark => dark,
        };
        Color::Rgb { r, g, b }
    }
}

pub(super) struct Frame {
    pub(super) width: usize,
    pub(super) height: usize,
    theme: Theme,
    bytes: Vec<u8>,
}

impl Frame {
    fn new(cols: u16, rows: u16, theme: Theme) -> Self {
        Self {
            width: usize::from(cols.min(240)),
            height: usize::from(rows.min(200)),
            theme,
            bytes: Vec::new(),
        }
    }

    pub(super) fn put(&mut self, x: usize, y: usize, ink: Ink, text: &str) -> io::Result<()> {
        if x >= self.width || y >= self.height || text.is_empty() {
            return Ok(());
        }
        let text = clip(text, self.width - x);
        queue!(
            self.bytes,
            MoveTo(coord(x), coord(y)),
            SetAttribute(Attribute::Reset),
            SetForegroundColor(self.theme.color(ink))
        )?;
        if matches!(ink, Ink::Heading | Ink::Accent | Ink::Active) {
            queue!(self.bytes, SetAttribute(Attribute::Bold))?;
        }
        if matches!(ink, Ink::Active) {
            queue!(self.bytes, SetAttribute(Attribute::Underlined))?;
        }
        queue!(self.bytes, Print(text))
    }

    pub(super) fn border(&mut self, x: usize, y: usize, w: usize, h: usize) -> io::Result<()> {
        let rule = "─".repeat(w - 2);
        self.put(x, y, Ink::Border, &format!("╭{rule}╮"))?;
        for line in y + 1..y + h - 1 {
            self.put(x, line, Ink::Border, "│")?;
            self.put(x + w - 1, line, Ink::Border, "│")?;
        }
        self.put(x, y + h - 1, Ink::Border, &format!("╰{rule}╯"))
    }

    pub(super) fn cursor(&mut self, x: usize, y: usize) -> io::Result<()> {
        queue!(self.bytes, MoveTo(coord(x), coord(y)), Show)
    }
}

fn coord(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

pub(super) fn clip(text: &str, width: usize) -> &str {
    let mut remaining = width;
    for (index, grapheme) in text.grapheme_indices(true) {
        let Some(rest) = remaining.checked_sub(grapheme.width()) else {
            return &text[..index];
        };
        remaining = rest;
    }
    text
}
