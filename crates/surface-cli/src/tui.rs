//! Interactive lookups and read-only report browsing share the same keyboard and layout.

mod browser;
mod page;
mod prompt;
mod terminal;

use std::io::{self, IsTerminal};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use surface_core::{Lookup, ScanReport};
use tokio_util::sync::CancellationToken;

use self::browser::{Browser, Loading};
use self::terminal::{Terminal, failure};
use crate::{AppError, EXIT_SCAN_FAILED, lookup};

pub(super) fn available() -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var("TERM").as_deref() != Ok("dumb")
}

fn quit_key(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'))
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Stay,
    New,
    Cancel,
    Quit,
}

pub(super) async fn view(report: &ScanReport) -> Result<(), AppError> {
    let mut term = Terminal::open().map_err(failure)?;
    let mut browser = Browser::new(report, true);
    loop {
        term.draw(|frame| browser.draw(frame, report, None))
            .map_err(failure)?;
        if browser.handle(term.next().await.map_err(failure)?) == Action::Quit {
            return Ok(());
        }
    }
}

pub(super) async fn browse(target: Option<&str>, selectors: &[String]) -> Result<(), AppError> {
    let mut initial = target
        .map(|input| lookup::start(input, selectors.to_vec()))
        .transpose()?;
    let mut term = Terminal::open().map_err(failure)?;
    loop {
        let mut lookup = if let Some(first) = initial.take() {
            first
        } else if let Some(next) = prompt::ask(&mut term, selectors).await.map_err(failure)? {
            next
        } else {
            return Ok(());
        };
        let mut browser = Browser::new(lookup.report(), false);
        loop {
            let action =
                if browser.help_visible() || lookup.loaded(lookup::scope(browser.section())) {
                    term.draw(|frame| browser.draw(frame, lookup.report(), None))
                        .map_err(failure)?;
                    browser.handle(term.next().await.map_err(failure)?)
                } else {
                    let action = load(&mut term, &mut browser, &mut lookup).await?;
                    browser.refresh(lookup.report());
                    action
                };
            match action {
                Action::Quit => return Ok(()),
                Action::New => break,
                Action::Stay | Action::Cancel => {}
            }
        }
    }
}

async fn load(
    term: &mut Terminal,
    browser: &mut Browser,
    lookup: &mut Lookup,
) -> Result<Action, AppError> {
    let scope = lookup::scope(browser.section());
    let cached = browser
        .sections()
        .filter(|section| lookup.loaded(lookup::scope(*section)))
        .collect::<Vec<_>>();
    // Keep previously loaded tabs readable while the single in-flight action owns the lookup.
    let preview = lookup.report().clone();
    let mut loading = Loading {
        name: browser.name(),
        cached: &cached,
        tick: 0,
    };
    let stop = CancellationToken::new();
    let work = lookup.load(scope, &stop);
    tokio::pin!(work);
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        term.draw(|frame| browser.draw(frame, &preview, Some(&loading)))
            .map_err(failure)?;
        tokio::select! {
            result = &mut work => {
                result.map_err(|error| AppError::new(error, EXIT_SCAN_FAILED))?;
                return Ok(Action::Stay);
            }
            event = term.next() => {
                let action = browser.handle(event.map_err(failure)?);
                if action != Action::Stay {
                    stop.cancel();
                    work.await.map_err(|error| AppError::new(error, EXIT_SCAN_FAILED))?;
                    return Ok(action);
                }
            }
            _ = ticks.tick() => loading.tick = loading.tick.wrapping_add(1),
        }
    }
}
