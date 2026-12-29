use std::io;
use std::ops::Range;

use crossterm::event::{Event, KeyCode, KeyModifiers};
use surface_core::{ScanReport, ScanStatus};
use surface_report::{ReportRow, ReportSection, Tone, clean_terminal};
use unicode_width::UnicodeWidthStr;

use super::page::Page;
use super::terminal::{Frame, Ink, clip};
use super::{Action, quit_key};
use crate::lookup;

#[derive(Clone, Copy)]
struct Tab {
    section: ReportSection,
    key: char,
    name: &'static str,
}

impl Tab {
    const fn new(section: ReportSection, key: char, name: &'static str) -> Self {
        Self { section, key, name }
    }

    fn caption(self) -> String {
        format!("[{}] {}", self.key, self.name)
    }

    fn width(self) -> usize {
        self.name.width() + 4
    }
}

const FINDINGS: Tab = Tab::new(ReportSection::Findings, 'f', "Findings");

fn tabs(report: &ScanReport, offline: bool) -> Vec<Tab> {
    use ReportSection::{Dns, Http, Ip, Mail, Overview, Ports, Seo, Stack, Tls, Whois};
    let target = &report.target;
    let domain = target.explicit_ip.is_none();
    let web = domain || target.scheme.is_some();
    let mut tabs = Vec::new();
    if offline {
        tabs.push(Tab::new(Overview, 'a', "Overview"));
    }
    if domain {
        if !offline || !Whois.rows(report, false).is_empty() {
            tabs.push(Tab::new(Whois, 'w', "WHOIS"));
        }
        tabs.push(Tab::new(Dns, 'd', "DNS"));
        tabs.push(Tab::new(Mail, 'm', "Mail"));
    }
    if (!offline && web && target.scheme.as_deref() != Some("http")) || !report.tls.is_empty() {
        tabs.push(Tab::new(Tls, 's', "TLS"));
    }
    if (!offline && web) || !report.http.is_empty() {
        tabs.push(Tab::new(Http, 'h', "HTTP"));
        tabs.push(Tab::new(Seo, 'e', "SEO"));
    }
    if (!offline && web) || !report.http.is_empty() || !report.services.is_empty() {
        tabs.push(Tab::new(Stack, 't', "Stack"));
    }
    tabs.push(Tab::new(Ip, 'i', "IP"));
    if offline {
        if !report.hosts.is_empty() {
            tabs.push(Tab::new(Ports, 'p', "Ports"));
        }
        tabs.push(FINDINGS);
    } else {
        tabs.push(Tab::new(Overview, 'a', "All"));
    }
    tabs
}

#[derive(Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Parsed,
    Json,
    Help,
}

pub(super) struct Browser {
    tabs: Vec<Tab>,
    active: usize,
    home: usize,
    offline: bool,
    mode: Mode,
    expand_spf: bool,
    page: Option<Page>,
    top: usize,
    height: usize,
    max_scroll: usize,
}

pub(super) struct Loading<'a> {
    pub(super) name: &'static str,
    pub(super) cached: &'a [ReportSection],
    pub(super) tick: usize,
}

impl Browser {
    pub(super) fn new(report: &ScanReport, offline: bool) -> Self {
        let tabs = tabs(report, offline);
        let home = if offline {
            0
        } else {
            tabs.iter()
                .position(|tab| tab.section == lookup::initial(&report.target))
                .unwrap_or(0)
        };
        Self {
            tabs,
            active: home,
            home,
            offline,
            mode: Mode::Parsed,
            expand_spf: false,
            page: None,
            top: 0,
            height: 1,
            max_scroll: 0,
        }
    }

    pub(super) fn section(&self) -> ReportSection {
        self.tabs[self.active].section
    }

    pub(super) fn name(&self) -> &'static str {
        self.tabs[self.active].name
    }

    pub(super) fn sections(&self) -> impl Iterator<Item = ReportSection> + '_ {
        self.tabs.iter().map(|tab| tab.section)
    }

    pub(super) fn help_visible(&self) -> bool {
        self.mode == Mode::Help
    }

    pub(super) fn refresh(&mut self, report: &ScanReport) {
        if !self.offline
            && report.completed_at.is_some()
            && self.tabs.last().is_none_or(|tab| tab.key != 'f')
        {
            self.tabs.push(FINDINGS);
        }
        self.page = None;
    }

    fn switch(&mut self, index: usize, mode: Mode) {
        self.active = index;
        self.mode = mode;
        self.page = None;
        self.top = 0;
    }

    pub(super) fn handle(&mut self, event: Option<Event>) -> Action {
        let Some(event) = event else {
            return Action::Quit;
        };
        if matches!(event, Event::Resize(..)) {
            self.page = None;
        }
        let Event::Key(key) = event else {
            return Action::Stay;
        };
        if quit_key(key) || key.code == KeyCode::Char('q') {
            return Action::Quit;
        }
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return Action::Stay;
        }
        let count = self.tabs.len();
        let page = self.height.saturating_sub(1).max(1);
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.top = self.top.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.top += 1,
            KeyCode::PageUp => self.top = self.top.saturating_sub(page),
            KeyCode::PageDown | KeyCode::Char(' ') => self.top += page,
            KeyCode::Home | KeyCode::Char('g') => self.top = 0,
            KeyCode::End | KeyCode::Char('G') => self.top = self.max_scroll,
            KeyCode::Esc if self.mode != Mode::Parsed => {
                self.switch(self.active, Mode::Parsed);
            }
            KeyCode::Esc => self.switch(self.home, Mode::Parsed),
            KeyCode::Char('?') => self.switch(
                self.active,
                if self.help_visible() {
                    Mode::Parsed
                } else {
                    Mode::Help
                },
            ),
            KeyCode::Char('r') => self.switch(
                self.active,
                if self.mode == Mode::Json {
                    Mode::Parsed
                } else {
                    Mode::Json
                },
            ),
            KeyCode::Char('x' | 'X') if self.section() == ReportSection::Mail => {
                self.expand_spf = !self.expand_spf;
                self.switch(self.active, Mode::Parsed);
            }
            KeyCode::Char('n') if !self.offline => return Action::New,
            KeyCode::Char('c') if !self.offline => return Action::Cancel,
            KeyCode::BackTab | KeyCode::Left => {
                self.switch((self.active + count - 1) % count, Mode::Parsed);
            }
            KeyCode::Right | KeyCode::Tab => self.switch((self.active + 1) % count, Mode::Parsed),
            KeyCode::Char(ch) => {
                if let Some(index) = self
                    .tabs
                    .iter()
                    .position(|tab| tab.key == ch.to_ascii_lowercase())
                {
                    self.switch(index, Mode::Parsed);
                }
            }
            _ => {}
        }
        self.top = self.top.min(self.max_scroll);
        Action::Stay
    }

    fn help(&self) -> Vec<ReportRow> {
        let field = |key: &str, action: &str| {
            ReportRow::Field(key.to_owned(), action.to_owned(), Tone::Normal)
        };
        let mut rows = vec![
            ReportRow::Heading("Keyboard".into()),
            field("← →  /  Tab", "Change tabs · Shift+Tab goes back"),
            field("↑ ↓  /  k j", "Scroll one line"),
            field("PgUp  PgDn", "Scroll one page"),
            field("Home  End", "Go to the first or last line"),
            field("r", "Toggle summary and JSON"),
            field(
                "Esc",
                &format!("Close help or JSON · back to {}", self.tabs[self.home].name),
            ),
            field("q  /  Ctrl+C", "Quit"),
        ];
        if !self.offline {
            rows.push(field("n", "Enter another target"));
            rows.push(field("c", "Stop loading and keep partial results"));
        }
        if self.sections().any(|s| s == ReportSection::Mail) {
            rows.push(field("x  in Mail", "Expand or collapse SPF terms"));
        }
        rows.push(ReportRow::Heading("Jump to a tab".into()));
        for tab in &self.tabs {
            let action = if tab.section == ReportSection::Overview && !self.offline {
                "Load all lookup tabs"
            } else {
                tab.name
            };
            rows.push(field(&tab.key.to_string(), action));
        }
        rows
    }

    fn page(&self, report: &ScanReport, width: usize) -> Page {
        if self.mode == Mode::Json {
            return match self.section().json(report) {
                Ok(text) => Page::json(width, &text),
                Err(error) => Page::rows(
                    width,
                    &[ReportRow::Note(clean_terminal(&error.to_string()))],
                ),
            };
        }
        let mut rows = if self.help_visible() {
            self.help()
        } else {
            self.section().rows(report, self.expand_spf)
        };
        if rows.is_empty() {
            rows.push(ReportRow::Heading(self.name().to_owned()));
            rows.push(ReportRow::Note("No data recorded.".into()));
        }
        Page::rows(width, &rows)
    }

    pub(super) fn draw(
        &mut self,
        frame: &mut Frame,
        report: &ScanReport,
        loading: Option<&Loading<'_>>,
    ) -> io::Result<()> {
        let w = frame.width.min(120);
        let x = (frame.width - w) / 2;
        let pad = if w >= 48 { 3 } else { 2 };
        let inner = w - 2 * pad;
        let y = if frame.height >= 16 { 3 } else { 2 };
        self.height = frame.height - 2 * y;
        self.tab_bar(frame, x + 1, w - 2)?;
        frame.border(x, 1, w, frame.height - 2)?;
        let status = match self.mode {
            Mode::Help => "help",
            Mode::Json => "JSON",
            Mode::Parsed if self.offline => "offline",
            Mode::Parsed if report.status == ScanStatus::Interrupted => "stopped",
            Mode::Parsed if report.status == ScanStatus::Partial => "partial",
            Mode::Parsed => "",
        };
        let title = clean_terminal(&report.target.identity());
        let title = clip(&title, inner.saturating_sub(status.len() + 4));
        frame.put(x + pad - 1, 1, Ink::Normal, &format!(" {title} "))?;
        if !status.is_empty() {
            frame.put(
                x + w - pad - status.len() - 1,
                1,
                Ink::Muted,
                &format!(" {status} "),
            )?;
        }
        if let Some(progress) =
            loading.filter(|p| !self.help_visible() && !p.cached.contains(&self.section()))
        {
            let spinner = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
            let marker = spinner[progress.tick % spinner.len()];
            let message = format!("{marker} Loading {}…", progress.name);
            frame.put(x + pad, y, Ink::Accent, clip(&message, inner))?;
            if self.name() != progress.name {
                frame.put(
                    x + pad,
                    y + 1,
                    Ink::Muted,
                    clip(&format!("Next: {}", self.name()), inner),
                )?;
            }
            self.max_scroll = 0;
        } else {
            if self.page.is_none() {
                self.page = Some(self.page(report, inner));
            }
            if let Some(page) = &self.page {
                self.max_scroll = page.max_scroll(self.height);
                self.top = self.top.min(self.max_scroll);
                page.draw(frame, x + pad, y, self.height, self.top)?;
            }
        }
        let footer = self.footer(w - 2, loading.is_some());
        frame.put(x + 1, frame.height - 1, Ink::Muted, &footer)
    }

    // Reserve two cells for each overflow arrow before admitting a whole tab.
    fn visible_tabs(&self, width: usize) -> Range<usize> {
        let mut range = self.active..self.active + 1;
        let mut used = self.tabs[self.active].width();
        let right = 2 * usize::from(range.end < self.tabs.len());
        while range.start > 0 {
            let prev = range.start - 1;
            let next = used + 2 + self.tabs[prev].width();
            if next + 2 * usize::from(prev > 0) + right > width {
                break;
            }
            used = next;
            range.start = prev;
        }
        used += 2 * usize::from(range.start > 0);
        while range.end < self.tabs.len() {
            let next = used + 2 + self.tabs[range.end].width();
            if next + 2 * usize::from(range.end + 1 < self.tabs.len()) > width {
                break;
            }
            used = next;
            range.end += 1;
        }
        range
    }

    fn tab_bar(&self, frame: &mut Frame, x: usize, width: usize) -> io::Result<()> {
        let range = self.visible_tabs(width);
        let mut offset = 0;
        if range.start > 0 {
            frame.put(x, 0, Ink::Muted, "‹")?;
            offset += 2;
        }
        if range.end < self.tabs.len() {
            frame.put(x + width - 1, 0, Ink::Muted, "›")?;
        }
        for index in range {
            let tab = self.tabs[index];
            let ink = if index == self.active {
                Ink::Active
            } else {
                Ink::Muted
            };
            frame.put(x + offset, 0, ink, &tab.caption())?;
            offset += tab.width() + 2;
        }
        Ok(())
    }

    fn footer(&self, width: usize, loading: bool) -> String {
        if width < 38 {
            let action = if self.help_visible() {
                "esc"
            } else if loading {
                "c stop"
            } else if self.mode == Mode::Json {
                "r back"
            } else if self.section() == ReportSection::Mail {
                "x SPF"
            } else if self.offline {
                "r JSON"
            } else {
                "a all"
            };
            return format!("←→  {action}  ?  q quit");
        }
        let mut hints = vec!["←→ tabs".to_owned()];
        if let Some(percent) = (self.top * 100).checked_div(self.max_scroll) {
            hints.push(format!("↑↓ {percent}%"));
        }
        if self.help_visible() {
            hints.push("esc back".to_owned());
        } else {
            if loading {
                hints.push("c stop".to_owned());
            }
            if self.section() == ReportSection::Mail {
                hints.push(
                    if self.expand_spf {
                        "x collapse SPF"
                    } else {
                        "x expand SPF"
                    }
                    .to_owned(),
                );
            }
            if !self.offline && self.section() != ReportSection::Overview {
                hints.push("a all".to_owned());
            }
            hints.push(
                if self.mode == Mode::Json {
                    "r summary"
                } else {
                    "r JSON"
                }
                .to_owned(),
            );
            if !self.offline {
                hints.push("n new".to_owned());
            }
        }
        let mut footer = String::new();
        let end = if self.help_visible() {
            "q quit"
        } else {
            "? help  ·  q quit"
        };
        for hint in hints {
            if footer.width() + hint.width() + 5 + end.width() <= width {
                footer.push_str(&hint);
                footer.push_str("  ·  ");
            }
        }
        footer.push_str(end);
        footer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use surface_core::Lookup;
    use tokio_util::sync::CancellationToken;

    fn session(input: &str) -> Lookup {
        lookup::start(input, vec![]).expect("fixture target")
    }

    fn press(browser: &mut Browser, key: KeyCode) -> Action {
        browser.handle(Some(Event::Key(key.into())))
    }

    #[test]
    fn opens_the_right_tab_and_shares_http_evidence() {
        use ReportSection::{Http, Ip, Seo, Stack, Tls, Whois};
        for (target, home) in [
            ("cedar.test", Whois),
            ("::1", Ip),
            ("http://127.0.0.1:8080/", Http),
            ("https://cedar.test/", Http),
        ] {
            let lookup = session(target);
            let mut browser = Browser::new(lookup.report(), false);
            assert_eq!(browser.section(), home);
            if target.starts_with("http:") {
                assert!(!browser.sections().any(|tab| tab == Tls));
            }
            if home == Http {
                for (key, tab) in [('e', Seo), ('t', Stack)] {
                    press(&mut browser, KeyCode::Char(key));
                    assert_eq!(browser.section(), tab);
                    assert_eq!(lookup::scope(tab), lookup::scope(Http));
                }
            }
            press(&mut browser, KeyCode::Esc);
            assert_eq!(browser.section(), home);
            assert_eq!(press(&mut browser, KeyCode::Char('n')), Action::New);
            assert_eq!(press(&mut browser, KeyCode::Char('q')), Action::Quit);
        }
    }

    #[test]
    fn offline_navigation_is_read_only_and_wraps() {
        let report: ScanReport =
            serde_json::from_str(include_str!("../../../../examples/cedar.json")).expect("demo");
        let mut browser = Browser::new(&report, true);
        assert_eq!(browser.section(), ReportSection::Overview);
        press(&mut browser, KeyCode::BackTab);
        assert_eq!(browser.section(), ReportSection::Findings);
        press(&mut browser, KeyCode::Tab);
        assert_eq!(browser.section(), ReportSection::Overview);
        press(&mut browser, KeyCode::Char('m'));
        assert_eq!(browser.section(), ReportSection::Mail);
        press(&mut browser, KeyCode::Char('x'));
        assert!(browser.expand_spf);
        press(&mut browser, KeyCode::Char('r'));
        assert_eq!(browser.mode, Mode::Json);
        press(&mut browser, KeyCode::Esc);
        assert_eq!(browser.mode, Mode::Parsed);
        assert_eq!(browser.section(), ReportSection::Mail);
        press(&mut browser, KeyCode::Char('?'));
        assert!(browser.help_visible());
        for key in ['n', 'c'] {
            assert_eq!(press(&mut browser, KeyCode::Char(key)), Action::Stay);
        }
        press(&mut browser, KeyCode::Esc);
        press(&mut browser, KeyCode::Esc);
        assert_eq!(browser.section(), ReportSection::Overview);
    }

    #[test]
    fn offline_ports_link_the_summary_to_individual_results_and_findings() {
        let report: ScanReport =
            serde_json::from_str(include_str!("../../../../examples/ports.json")).expect("demo");
        let mut browser = Browser::new(&report, true);
        press(&mut browser, KeyCode::Char('p'));
        assert_eq!(browser.section(), ReportSection::Ports);
        let text = browser.section().text(&report);
        assert!(text.contains("5000–5002/udp: open|filtered"));
        assert!(text.contains("5432/tcp: open  ·  High: common database port"));
        press(&mut browser, KeyCode::Char('r'));
        assert_eq!(browser.mode, Mode::Json);
        let json = browser.section().json(&report).expect("port details");
        assert!(json.lines().take(3).any(|line| line.contains("\"hosts\":")));
        let raw: serde_json::Value = serde_json::from_str(&json).expect("section JSON");
        assert_eq!(raw["hosts"], serde_json::json!(report.hosts));
        assert_eq!(
            raw["skipped_checks"],
            serde_json::json!(report.skipped_checks)
        );
        press(&mut browser, KeyCode::Char('f'));
        assert_eq!(browser.mode, Mode::Parsed);
        assert_eq!(browser.section(), ReportSection::Findings);
        assert!(browser.section().text(&report).contains("192.0.2.18:5432"));
    }

    #[test]
    fn offline_whois_distinguishes_an_excluded_lookup_from_an_unavailable_registry() {
        let mut report: ScanReport =
            serde_json::from_str(include_str!("../../../../examples/cedar.json")).expect("demo");
        report.intelligence = None;
        report.skipped_checks = vec![surface_core::SkippedCheck {
            check: "domain_registration".into(),
            reason: "not selected for this lookup".into(),
        }];
        let mut browser = Browser::new(&report, true);
        press(&mut browser, KeyCode::Char('w'));
        assert_eq!(browser.section(), ReportSection::Overview);
        report.skipped_checks[0].reason = "registry timed out".into();
        let mut browser = Browser::new(&report, true);
        press(&mut browser, KeyCode::Char('w'));
        assert_eq!(browser.section(), ReportSection::Whois);
        assert!(
            browser
                .section()
                .text(&report)
                .contains("registry timed out")
        );
    }

    #[test]
    fn active_tab_overflow_arrows_and_hints_fit_every_supported_width() {
        let lookup = session("cedar.test");
        let mut browser = Browser::new(lookup.report(), false);
        assert!(!browser.sections().any(|tab| tab == ReportSection::Findings));
        let report = lookup.into_report(&CancellationToken::new());
        browser.refresh(&report);
        browser.refresh(&report);
        assert_eq!(
            browser
                .sections()
                .filter(|tab| *tab == ReportSection::Findings)
                .count(),
            1
        );
        browser.max_scroll = 15;
        for index in 0..browser.tabs.len() {
            browser.switch(index, Mode::Parsed);
            press(&mut browser, KeyCode::End);
            for width in 22..=118 {
                let range = browser.visible_tabs(width);
                assert!(range.contains(&index));
                let mut used = 2 * usize::from(range.start != 0)
                    + 2 * usize::from(range.end != browser.tabs.len())
                    + 2 * (range.len() - 1);
                for tab in &browser.tabs[range] {
                    used += tab.caption().width();
                }
                assert!(used <= width, "{used} cells in {width}");
                for loading in [true, false] {
                    let footer = browser.footer(width, loading);
                    assert!(
                        footer.width() <= width && footer.contains("q quit"),
                        "{footer}"
                    );
                }
            }
        }
    }
}
