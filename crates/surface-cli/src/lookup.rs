//! Short, single-target lookups. A bare target selects the terminal browser when possible.

use std::io::{self, Write};

use surface_core::{Lookup, LookupScope, NormalizedTarget, ScanStatus, normalize_target};
use surface_report::ReportSection;
use tokio_util::sync::CancellationToken;

use crate::{AppError, EXIT_INVALID_INPUT, EXIT_SCAN_FAILED, tui};

#[derive(Debug, clap::Args)]
pub(super) struct Options {
    /// Domain, HTTP(S) URL, or IP address.
    target: Option<String>,
    /// Print the initial view as JSON instead of opening the browser.
    #[arg(long, conflicts_with = "plain", requires = "target")]
    json: bool,
    /// Print the initial view as plain text, even in a terminal.
    #[arg(long, requires = "target")]
    plain: bool,
    /// Check these DKIM selectors when Mail is opened (repeatable or comma-separated).
    #[arg(long = "dkim-selector", value_delimiter = ',')]
    selectors: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub(super) struct MailTarget {
    /// Domain or URL to inspect.
    target: String,
    /// Named DKIM selectors (repeatable or comma-separated).
    #[arg(long = "dkim-selector", value_delimiter = ',')]
    selectors: Vec<String>,
}

#[derive(Debug, clap::Subcommand)]
pub(super) enum Command {
    /// All applicable lookup tabs as a single JSON report (no port scan).
    All(MailTarget),
    /// Domain or IP registration via RDAP as JSON.
    Whois { target: String },
    /// Primary DNS records and DNSSEC as JSON.
    Dns { target: String },
    /// MX, SPF, DMARC, MTA-STS, TLS-RPT and optional DKIM as JSON.
    Mail(MailTarget),
    /// TLS handshake and certificate as JSON.
    Tls { target: String },
    /// HTTP response, redirects, headers and cookie flags as JSON.
    Http { target: String },
    /// Page metadata and standard path responses as JSON.
    Seo { target: String },
    /// Web formats, frameworks, CMS, plugins and related technologies as JSON.
    Stack { target: String },
    /// Primary addresses, network registrations and routing as JSON.
    Ip { target: String },
}

impl Options {
    pub(super) async fn run(self) -> Result<(), AppError> {
        if !self.json && !self.plain && tui::available() {
            return tui::browse(self.target.as_deref(), &self.selectors).await;
        }
        let target = self.target.ok_or_else(|| {
            invalid("a target is required outside a terminal; try `surface example.org` or `surface --help`")
        })?;
        let lookup = start(&target, self.selectors)?;
        let section = initial(&lookup.report().target);
        print_lookup(lookup, section, self.json).await
    }
}

impl Command {
    pub(super) async fn run(self) -> Result<(), AppError> {
        use ReportSection::{Dns, Http, Ip, Mail, Overview, Seo, Stack, Tls, Whois};
        let (target, selectors, section) = match self {
            Self::All(args) => (args.target, args.selectors, Overview),
            Self::Mail(args) => (args.target, args.selectors, Mail),
            Self::Whois { target } => (target, vec![], Whois),
            Self::Dns { target } => (target, vec![], Dns),
            Self::Tls { target } => (target, vec![], Tls),
            Self::Http { target } => (target, vec![], Http),
            Self::Seo { target } => (target, vec![], Seo),
            Self::Stack { target } => (target, vec![], Stack),
            Self::Ip { target } => (target, vec![], Ip),
        };
        let lookup = start(&target, selectors)?;
        print_lookup(lookup, section, true).await
    }
}

pub(super) fn initial(target: &NormalizedTarget) -> ReportSection {
    if target.scheme.is_some() {
        ReportSection::Http
    } else if target.explicit_ip.is_some() {
        ReportSection::Ip
    } else {
        ReportSection::Whois
    }
}

pub(super) fn scope(section: ReportSection) -> LookupScope {
    match section {
        ReportSection::Whois => LookupScope::Whois,
        ReportSection::Dns => LookupScope::Dns,
        ReportSection::Mail => LookupScope::Mail,
        ReportSection::Tls => LookupScope::Tls,
        ReportSection::Http | ReportSection::Seo | ReportSection::Stack => LookupScope::Http,
        ReportSection::Ip => LookupScope::Ip,
        ReportSection::Overview | ReportSection::Findings | ReportSection::Ports => {
            LookupScope::All
        }
    }
}

pub(super) fn start(input: &str, selectors: Vec<String>) -> Result<Lookup, AppError> {
    let target = normalize_target(input).map_err(|error| invalid(error.to_string()))?;
    Lookup::new(target, selectors).map_err(invalid)
}

fn invalid(error: impl Into<String>) -> AppError {
    AppError::new(error, EXIT_INVALID_INPUT)
}

async fn print_lookup(
    mut lookup: Lookup,
    section: ReportSection,
    json: bool,
) -> Result<(), AppError> {
    let stop = CancellationToken::new();
    {
        let load = lookup.load(scope(section), &stop);
        tokio::pin!(load);
        tokio::select! {
            result = &mut load => result,
            signal = tokio::signal::ctrl_c() => {
                if signal.is_ok() {
                    stop.cancel();
                }
                load.await
            }
        }
        .map_err(invalid)?;
    }
    let report = lookup.into_report(&stop);
    let section = if section == ReportSection::Whois && report.target.explicit_ip.is_some() {
        ReportSection::Ip
    } else {
        section
    };
    if json {
        let mut output = section.json(&report).map_err(|error| {
            AppError::new(
                format!("could not serialize lookup: {error}"),
                EXIT_SCAN_FAILED,
            )
        })?;
        output.push('\n');
        print_text(&output)?;
    } else {
        print_text(&section.text(&report))?;
    }
    match report.status {
        ScanStatus::Completed => Ok(()),
        ScanStatus::Interrupted => Err(AppError::new("lookup interrupted", EXIT_SCAN_FAILED)),
        _ => Err(AppError::new(
            "lookup incomplete; see returned evidence",
            EXIT_SCAN_FAILED,
        )),
    }
}

pub(super) fn print_text(text: &str) -> Result<(), AppError> {
    match io::stdout().lock().write_all(text.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(AppError::new(
            format!("could not write output: {error}"),
            EXIT_SCAN_FAILED,
        )),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::Cli;

    #[test]
    fn prompt_and_single_target_are_distinct_from_subcommands() {
        let prompt = Cli::try_parse_from(["surface"]).expect("no arguments");
        assert!(prompt.command.is_none() && prompt.lookup.target.is_none());
        let cli = Cli::try_parse_from(["surface", "cedar.test", "--json"]).expect("bare target");
        assert!(cli.command.is_none() && cli.lookup.json);
        assert_eq!(cli.lookup.target.as_deref(), Some("cedar.test"));
        let mail = Cli::try_parse_from([
            "surface",
            "mail",
            "cedar.test",
            "--dkim-selector",
            "mail,s1",
        ])
        .expect("filtered lookup");
        let Some(crate::Command::Lookup(Command::Mail(mail))) = mail.command else {
            panic!("expected a mail lookup");
        };
        assert_eq!(mail.selectors, ["mail", "s1"]);
        assert!(Cli::try_parse_from(["surface", "--json"]).is_err());
        assert!(Cli::try_parse_from(["surface", "cedar.test", "--json", "--plain"]).is_err());
        assert!(Cli::try_parse_from(["surface", "--plain", "scan", "127.0.0.1"]).is_err());
    }

    #[tokio::test]
    async fn incompatible_targets_fail_before_a_request() {
        for (section, target) in [
            ("mail", "::1"),
            ("dns", "127.0.0.1"),
            ("tls", "http://cedar.test"),
        ] {
            let cli = Cli::try_parse_from(["surface", section, target]).expect("lookup");
            let error = crate::run(cli).await.expect_err("invalid scope");
            assert_eq!(error.exit_code, EXIT_INVALID_INPUT);
        }
    }
}
