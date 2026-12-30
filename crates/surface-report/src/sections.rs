//! Shared content for the terminal browser, plain lookups and focused JSON.

mod json;

use std::collections::BTreeMap;
use std::fmt::{Display, Write};

use surface_core::{
    DnsRecord, HttpObservation, PageMetadata, PortState, ScanReport, ScanStatus, Severity,
    SkippedCheck,
};
use time::OffsetDateTime;

use crate::{clean_terminal, projection};

/// One view of an existing report. Rendering never makes a network request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportSection {
    /// Summary, coverage and errors; the entire report in JSON mode.
    Overview,
    /// Registry-provided domain metadata, without registrant contact information.
    Whois,
    /// Resource records and validation.
    Dns,
    /// Mail configuration and supplied DKIM selectors.
    Mail,
    /// TLS handshakes and peer certificates.
    Tls,
    /// HTTP responses, headers, redirects and cookies without values.
    Http,
    /// Search-related signals observable in the retained HTTP evidence.
    Seo,
    /// Web formats, technologies, server headers and observed services.
    Stack,
    /// Primary addresses, network registrations and observed routes.
    Ip,
    /// Port results from an explicit scan.
    Ports,
    /// Findings with evidence and remediation.
    Findings,
}

/// Semantic emphasis. Text always conveys the result without color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Ordinary evidence.
    Normal,
    /// Primary identifier.
    Accent,
    /// Affirmative observation.
    Good,
    /// Limitation or incomplete observation.
    Warning,
    /// Error or high-severity finding.
    Bad,
}

/// Terminal-safe content independent of screen size and styling.
#[derive(Debug, PartialEq, Eq)]
pub enum ReportRow {
    /// Starts a group.
    Heading(String),
    /// A named value and its semantic emphasis.
    Field(String, String, Tone),
    /// Context or limitation.
    Note(String),
}

impl ReportSection {
    /// Renders the section in display order. `expand_spf` splits observed terms locally.
    #[must_use]
    pub fn rows(self, report: &ScanReport, expand_spf: bool) -> Vec<ReportRow> {
        let mut rows = Rows::default();
        match self {
            Self::Overview => overview(&mut rows, report),
            Self::Whois => whois(&mut rows, report),
            Self::Dns => dns(&mut rows, report),
            Self::Mail => mail(&mut rows, report, expand_spf),
            Self::Tls => tls(&mut rows, report),
            Self::Http => http(&mut rows, report),
            Self::Seo => seo(&mut rows, report),
            Self::Stack => stack(&mut rows, report),
            Self::Ip => ip(&mut rows, report),
            Self::Ports => ports(&mut rows, report),
            Self::Findings => findings(&mut rows, report),
        }
        let check = match self {
            Self::Dns => Some(("dns_records", "DNS records")),
            Self::Mail => Some(("mail", "Mail configuration")),
            Self::Tls => Some(("tls", "TLS connection")),
            Self::Http | Self::Seo | Self::Stack => Some(("http", "HTTP response")),
            _ => None,
        };
        if let Some((check, title)) = check
            && let Some(skip) = coverage_gaps(report).find(|skip| skip.check == check)
        {
            if rows.0.is_empty() {
                rows.heading(title);
            }
            rows.mark("Not checked", &skip.reason, Tone::Warning);
        }
        rows.0
    }
    /// Renders just this section as plain text, suitable for a pipe.
    #[must_use]
    pub fn text(self, report: &ScanReport) -> String {
        let mut output = String::new();
        for row in self.rows(report, false) {
            match row {
                ReportRow::Heading(title) => {
                    if !output.is_empty() {
                        output.push('\n');
                    }
                    let _ = writeln!(output, "{title}");
                }
                ReportRow::Field(name, value, _) => {
                    let _ = writeln!(output, "  {name}: {value}");
                }
                ReportRow::Note(value) => {
                    let _ = writeln!(output, "  {value}");
                }
            }
        }
        output
    }
}

/// Renders the available evidence from a complete report without terminal controls.
#[must_use]
pub fn render_lookup_text(report: &ScanReport) -> String {
    [
        ReportSection::Overview,
        ReportSection::Whois,
        ReportSection::Dns,
        ReportSection::Mail,
        ReportSection::Tls,
        ReportSection::Http,
        ReportSection::Seo,
        ReportSection::Stack,
        ReportSection::Ip,
        ReportSection::Ports,
        ReportSection::Findings,
    ]
    .into_iter()
    .map(|section| section.text(report))
    .filter(|section| !section.is_empty())
    .collect::<Vec<_>>()
    .join("\n")
}

#[derive(Default)]
struct Rows(Vec<ReportRow>);

impl Rows {
    fn heading(&mut self, title: &str) {
        self.0.push(ReportRow::Heading(clean_terminal(title)));
    }

    fn note(&mut self, text: &str) {
        self.0.push(ReportRow::Note(clean_terminal(text)));
    }

    fn field(&mut self, name: &str, value: impl Display) {
        self.mark(name, value, Tone::Normal);
    }

    fn mark(&mut self, name: &str, value: impl Display, tone: Tone) {
        self.0.push(ReportRow::Field(
            clean_terminal(name),
            clean_terminal(&value.to_string()),
            tone,
        ));
    }

    fn optional(&mut self, name: &str, value: Option<impl Display>) {
        if let Some(value) = value {
            self.field(name, value);
        }
    }

    fn check(&mut self, name: &str, value: Option<bool>) {
        match value {
            Some(true) => self.mark(name, "yes", Tone::Good),
            Some(false) => self.mark(name, "no", Tone::Bad),
            None => self.field(name, "unknown"),
        }
    }

    fn gaps<'a>(&mut self, gaps: impl Iterator<Item = &'a SkippedCheck>) {
        let mut reasons = BTreeMap::<&str, String>::new();
        for skip in gaps {
            let names = reasons.entry(&skip.reason).or_default();
            if !names.is_empty() {
                names.push_str(" / ");
            }
            names.push_str(match skip.check.as_str() {
                "domain_registration" => "WHOIS",
                "dns" => "DNS",
                "dns_records" => "DNS records",
                "dnssec_validation" => "DNSSEC",
                "mail" => "Mail",
                "dkim" => "DKIM",
                "tls" => "TLS",
                "http" => "HTTP",
                "network_registration" => "RDAP",
                "bgp_origin" => "BGP",
                other => other,
            });
        }
        for (reason, names) in reasons {
            self.field(&names, reason);
        }
    }
}

// Scope exclusions still count for completeness and remain in the JSON report.
fn coverage_gaps(report: &ScanReport) -> impl Iterator<Item = &SkippedCheck> {
    report.skipped_checks.iter().filter(|skip| {
        !matches!(
            (skip.check.as_str(), skip.reason.as_str()),
            (
                _,
                "not part of a lookup"
                    | "not selected for this lookup"
                    | "excluded by --only"
                    | "not applicable: target has no hostname"
            ) | (
                "dangling_cname",
                "no primary-target CNAME destination was directly observed"
            ) | ("tls", "plain HTTP URL")
                | ("dkim", "no selectors supplied")
                | ("subdomain_dns", "no child domains supplied")
                | (
                    "offline_network_metadata" | "offline_cve_correlation",
                    "no intelligence bundle supplied"
                )
                | (
                    "related_domains",
                    "SURFACE_WHOISXML_API_KEY is not configured"
                )
        )
    })
}

fn overview(rows: &mut Rows, report: &ScanReport) {
    rows.heading("Target");
    rows.mark("Name", report.target.identity(), Tone::Accent);
    if report.target.scheme.is_some() {
        rows.field("URL", &report.target.original);
    }
    match report.status {
        ScanStatus::NotStarted => rows.field(
            "Status",
            if report.completed_at.is_none() {
                "in progress"
            } else {
                "not started"
            },
        ),
        ScanStatus::Completed => rows.mark("Status", "completed", Tone::Good),
        ScanStatus::Partial => rows.mark("Status", "partial", Tone::Warning),
        ScanStatus::Interrupted => rows.mark("Status", "interrupted", Tone::Warning),
        ScanStatus::Failed => rows.mark("Status", "failed", Tone::Bad),
    }
    if !report.hosts.is_empty() {
        rows.field(
            "Ports",
            projection::port_summary(report.hosts.iter().flat_map(|host| &host.ports)),
        );
    }
    if let Some(dns) = &report.dns {
        for host in &dns.resolved_hosts {
            rows.field(if host.ip.is_ipv4() { "IPv4" } else { "IPv6" }, host.ip);
        }
        if report.target.explicit_ip.is_none() {
            rows.optional(
                "DNSSEC",
                dns.dnssec.as_ref().map(|value| value.status.as_str()),
            );
            rows.optional("SPF", dns.mail.spf.terminal_policy.as_deref());
            rows.optional(
                "DMARC",
                dns.mail.dmarc.first().and_then(|d| d.policy.as_deref()),
            );
        }
    }
    if report.completed_at.is_some() {
        assessment(rows, report);
    }
    if !report.http.is_empty() || !report.tls.is_empty() {
        rows.heading("Web");
        for response in &report.http {
            rows.field("Endpoint", &response.url);
            rows.optional("Page title", response.title.as_deref());
            if let Some(status) = response.status {
                rows.mark(
                    "Response",
                    format_args!("{status}   {}", response.version.as_deref().unwrap_or("")),
                    http_tone(status),
                );
            }
            rows.optional("Server", response.headers.get("server"));
        }
        for handshake in &report.tls {
            rows.optional("Protocol", handshake.protocol_version.as_deref());
            rows.check("TLS handshake", Some(handshake.handshake_succeeded));
        }
    }
    if !report.errors.is_empty()
        || report
            .intelligence
            .as_ref()
            .is_some_and(|info| !info.errors.is_empty())
    {
        rows.heading("Errors");
        for error in &report.errors {
            rows.mark(&format!("{:?}", error.stage), &error.message, Tone::Bad);
        }
        if let Some(info) = &report.intelligence {
            for error in &info.errors {
                rows.mark("Source", error, Tone::Bad);
            }
        }
    }
    let mut gaps = coverage_gaps(report).peekable();
    if gaps.peek().is_some() {
        rows.heading("Not checked");
        rows.gaps(gaps);
    }
}

fn assessment(rows: &mut Rows, report: &ScanReport) {
    rows.heading("Assessment");
    if let Some(score) = &report.exposure_score {
        let coverage = if score.incomplete {
            "   limited coverage"
        } else {
            ""
        };
        rows.field("Score", format_args!("{} / 100{coverage}", score.value));
    }
    rows.field("Findings", report.findings.len());
    let target = report.target.identity();
    for finding in report.findings.iter().take(3) {
        let label = format!("{:?}", finding.severity);
        let tone = severity_tone(finding.severity);
        if finding.target == target || finding.target.is_empty() {
            rows.mark(&label, &finding.title, tone);
        } else {
            rows.mark(
                &label,
                format_args!("{}  ·  {}", finding.target, finding.title),
                tone,
            );
        }
    }
}

fn whois(rows: &mut Rows, report: &ScanReport) {
    let data = report
        .intelligence
        .as_ref()
        .and_then(|info| info.domain_registration.as_ref());
    if let Some(data) = data {
        rows.heading("Domain registration");
        rows.mark("Domain", &data.domain, Tone::Accent);
        rows.optional("Registrar", data.registrar.as_deref());
        rows.field("RDAP source", &data.registry);
        rows.optional("Registered", data.registered.as_deref());
        rows.optional("Updated", data.updated.as_deref());
        rows.optional("Expires", data.expires.as_deref());
        for status in &data.status {
            rows.field("Status", status);
        }
        if !data.nameservers.is_empty() || data.delegation_signed.is_some() {
            rows.heading("Delegation");
            for server in &data.nameservers {
                rows.field("Name server", server);
            }
            rows.check("DNSSEC signed", data.delegation_signed);
        }
    } else if let Some(skip) =
        coverage_gaps(report).find(|skip| skip.check == "domain_registration")
    {
        rows.heading("Domain registration");
        rows.mark("Target", report.target.identity(), Tone::Accent);
        rows.mark("Unavailable", &skip.reason, Tone::Warning);
    }
}

fn dns(rows: &mut Rows, report: &ScanReport) {
    let Some(dns) = &report.dns else { return };
    if report.target.explicit_ip.is_some() {
        return;
    }
    rows.heading("DNS records");
    if dns.records.is_empty() {
        rows.note("No records returned.");
    }
    for record in &dns.records {
        match record {
            DnsRecord::A(ip) => rows.mark("A", ip, Tone::Accent),
            DnsRecord::Aaaa(ip) => rows.mark("AAAA", ip, Tone::Accent),
            DnsRecord::Ns(value) => rows.field("NS", value),
            DnsRecord::Cname(value) => rows.field("CNAME", value),
            DnsRecord::Mx {
                preference,
                exchange,
            } => rows.field("MX", format_args!("{preference}   {exchange}")),
            DnsRecord::Txt(value) => rows.field("TXT", value),
            DnsRecord::Caa { flags, tag, value } => {
                rows.field("CAA", format_args!("{flags} {tag} {value}"));
            }
        }
    }
    if let Some(validation) = &dns.dnssec {
        rows.heading("DNSSEC");
        rows.field("Validation", validation.status.as_str());
        for query in &validation.checked_rrsets {
            rows.field(query.record_type.as_str(), query.status.as_str());
        }
        for error in &validation.errors {
            rows.mark("Error", error, Tone::Bad);
        }
    }
    for error in &dns.errors {
        rows.mark("Error", &error.message, Tone::Bad);
    }
}

fn mail(rows: &mut Rows, report: &ScanReport, expand_spf: bool) {
    let Some(dns) = &report.dns else { return };
    if report.target.explicit_ip.is_some() {
        return;
    }
    let mail = &dns.mail;
    let complete = dns.errors.is_empty()
        && !report
            .skipped_checks
            .iter()
            .any(|skip| matches!(skip.check.as_str(), "mail" | "dns_records" | "dns"));
    if mail.mx_present || complete {
        rows.heading("Mail exchange");
    }
    for record in &dns.records {
        if let DnsRecord::Mx {
            preference,
            exchange,
        } = record
        {
            rows.mark(&format!("MX  {preference}"), exchange, Tone::Accent);
        }
    }
    if !mail.mx_present && complete {
        rows.note("No MX records observed.");
    }
    if !mail.spf.records.is_empty() || complete {
        rows.heading(if expand_spf && !mail.spf.records.is_empty() {
            "Sender policy  ·  SPF  ·  direct terms"
        } else {
            "Sender policy  ·  SPF"
        });
    }
    if mail.spf.records.is_empty() && complete {
        rows.note("No SPF record observed.");
    }
    for record in &mail.spf.records {
        rows.field("Record", record);
        if expand_spf {
            for term in record.split_ascii_whitespace().skip(1) {
                let (action, body) = match term.as_bytes().first() {
                    Some(b'-') => ("Fail", &term[1..]),
                    Some(b'~') => ("Soft fail", &term[1..]),
                    Some(b'?') => ("Neutral", &term[1..]),
                    Some(b'+') => ("Pass", &term[1..]),
                    _ if term.contains('=') => ("Modifier", term),
                    _ => ("Pass", term),
                };
                rows.field(action, body);
            }
        }
    }
    rows.optional("Final policy", mail.spf.terminal_policy.as_deref());
    if !mail.dmarc.is_empty() || complete {
        rows.heading("Domain policy  ·  DMARC");
    }
    if mail.dmarc.is_empty() && complete {
        rows.note("No DMARC record observed.");
    }
    for dmarc in &mail.dmarc {
        rows.optional("Policy", dmarc.policy.as_deref());
        rows.optional("Subdomains", dmarc.subdomain_policy.as_deref());
        if let Some(percent) = dmarc.percentage {
            rows.field("Coverage", format_args!("{percent}%"));
        }
        rows.field("Record", &dmarc.record);
    }
    dkim(rows, report);
    if !mail.mta_sts.is_empty() || !mail.tls_rpt.is_empty() {
        rows.heading("Transport");
        for record in &mail.mta_sts {
            rows.field("MTA-STS", record);
        }
        for record in &mail.tls_rpt {
            rows.field("TLS-RPT", record);
        }
    }
    if !dns.errors.is_empty() {
        rows.heading("DNS errors");
        for error in &dns.errors {
            rows.mark("Error", &error.message, Tone::Bad);
        }
    }
}

fn dkim(rows: &mut Rows, report: &ScanReport) {
    if let Some(info) = report
        .intelligence
        .as_ref()
        .filter(|info| !info.dkim.is_empty())
    {
        rows.heading("Signing keys  ·  DKIM");
        for key in &info.dkim {
            let (summary, tone) = if key.revoked {
                ("revoked", Tone::Bad)
            } else if key.malformed {
                ("malformed", Tone::Warning)
            } else if key.records == 0 && !info.complete {
                ("unconfirmed", Tone::Warning)
            } else if key.records == 0 {
                ("no record", Tone::Normal)
            } else {
                (
                    key.key_type.as_deref().unwrap_or("record observed"),
                    Tone::Normal,
                )
            };
            rows.mark(&key.selector, summary, tone);
        }
        for error in &info.errors {
            if error.starts_with("DKIM ") {
                rows.mark("Error", error, Tone::Bad);
            }
        }
    }
}

fn tls(rows: &mut Rows, report: &ScanReport) {
    for peer in &report.tls {
        rows.heading("TLS connection");
        rows.mark("Server name", &peer.server_name, Tone::Accent);
        rows.field("Endpoint", peer.address);
        rows.check("Handshake", Some(peer.handshake_succeeded));
        rows.optional("Protocol", peer.protocol_version.as_deref());
        rows.optional("Cipher suite", peer.cipher_suite.as_deref());
        rows.optional("ALPN", peer.alpn.as_deref());
        for error in &peer.errors {
            rows.mark("Error", error, Tone::Bad);
        }
        rows.heading("Certificate");
        rows.check("Chain trusted", peer.certificate_trusted);
        rows.check("Name matches", peer.hostname_matches);
        rows.optional("Subject", peer.subject.as_deref());
        rows.optional("Issuer", peer.issuer.as_deref());
        for (label, timestamp) in [
            ("Valid from", peer.valid_from_unix),
            ("Valid until", peer.valid_until_unix),
        ] {
            if let Some(date) =
                timestamp.and_then(|ts| OffsetDateTime::from_unix_timestamp(ts).ok())
            {
                rows.field(
                    label,
                    format_args!(
                        "{}  {:02}:{:02} UTC",
                        date.date(),
                        date.hour(),
                        date.minute()
                    ),
                );
            }
        }
        rows.optional("SHA-256", peer.leaf_certificate_sha256.as_deref());
        if !peer.subject_alt_names.is_empty() {
            rows.field("Alt names", peer.subject_alt_names.join(", "));
        }
        if peer.subject_alt_names_truncated {
            rows.note("Additional names omitted.");
        }
    }
}

fn http_tone(status: u16) -> Tone {
    match status {
        200..=299 => Tone::Good,
        300..=399 => Tone::Warning,
        400..=599 => Tone::Bad,
        _ => Tone::Normal,
    }
}

fn body_sample(rows: &mut Rows, response: &HttpObservation) {
    let suffix = if response.body_truncated {
        " (truncated)"
    } else {
        ""
    };
    rows.field(
        "Body sampled",
        format_args!("{} bytes{suffix}", response.body_bytes),
    );
}

fn http(rows: &mut Rows, report: &ScanReport) {
    for response in &report.http {
        rows.heading("HTTP response");
        rows.mark("URL", &response.url, Tone::Accent);
        rows.field("Endpoint", response.address);
        if let Some(status) = response.status {
            rows.mark("Status", status, http_tone(status));
        }
        rows.optional("Protocol", response.version.as_deref());
        if let Some(ms) = response.latency_ms {
            rows.field("To headers", format_args!("{ms} ms"));
        }
        if response.status.is_some() {
            rows.optional("Server", response.headers.get("server"));
            rows.optional("Content type", response.headers.get("content-type"));
            body_sample(rows, response);
        }
        rows.optional("Title", response.title.as_deref());
        if let Some(error) = &response.error {
            rows.mark("Error", error, Tone::Bad);
        }
        if !response.redirects.is_empty() {
            rows.heading("Redirects");
            for hop in &response.redirects {
                rows.field(&hop.status.to_string(), &hop.to);
            }
            rows.optional("Last response", response.final_url.as_deref());
            if response
                .redirects
                .last()
                .is_some_and(|hop| hop.to != response.effective_url())
            {
                rows.note("No response was collected from the last redirect destination.");
            }
        }
        let mut headers = response
            .headers
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "server" | "content-type"))
            .peekable();
        if headers.peek().is_some() {
            rows.heading("Other response headers");
            for (name, value) in headers {
                rows.field(name, value);
            }
        }
        if !response.cookies.is_empty() {
            rows.heading("Cookies  ·  values omitted");
            for cookie in &response.cookies {
                let mut attributes = Vec::new();
                if cookie.secure {
                    attributes.push("Secure".to_owned());
                }
                if cookie.http_only {
                    attributes.push("HttpOnly".to_owned());
                }
                if let Some(policy) = &cookie.same_site {
                    attributes.push(format!("SameSite={policy}"));
                }
                if attributes.is_empty() {
                    attributes.push("no security flags observed".to_owned());
                }
                rows.field(&cookie.name, attributes.join("  ·  "));
            }
        }
    }
}

fn seo(rows: &mut Rows, report: &ScanReport) {
    for page in &report.http {
        rows.heading("Page metadata");
        rows.mark("Page", page.effective_url(), Tone::Accent);
        if let Some(status) = page.status {
            rows.mark("Status", status, http_tone(status));
        }
        if let Some(error) = &page.error {
            rows.mark("Error", error, Tone::Bad);
            if page.status.is_none() {
                continue;
            }
        }
        if page.title.is_none() && page.page.is_none() {
            if page
                .headers
                .get("content-encoding")
                .is_some_and(|encoding| !encoding.eq_ignore_ascii_case("identity"))
            {
                rows.field("Metadata", "not parsed (encoded body)");
            } else {
                rows.note("No page metadata recorded.");
            }
        } else {
            rows.field("Title", page.title.as_deref().unwrap_or("not observed"));
        }
        if let Some(meta) = &page.page {
            rows.optional("Description", meta.description.as_deref());
            rows.optional("Canonical", meta.canonical.as_deref());
            rows.optional("HTML language", meta.language.as_deref());
            rows.optional("Meta robots", meta.robots.as_deref());
            rows.optional("Viewport", meta.viewport.as_deref());
            rows.optional("JSON-LD blocks", meta.json_ld_blocks);
        }
        for (key, name) in [
            ("x-robots-tag", "Robots directive"),
            ("content-language", "Language"),
            ("content-type", "Content type"),
            ("content-encoding", "Encoding"),
            ("cache-control", "Caching"),
        ] {
            rows.optional(name, page.headers.get(key));
        }
        body_sample(rows, page);
        if let Some(meta) = &page.page {
            if !meta.alternate_languages.is_empty() {
                rows.field(
                    "Hreflang",
                    meta.alternate_languages
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                );
            }
            link_preview(rows, meta, page.title.as_deref());
        }
        rows.heading("Standard paths  ·  HEAD");
        for (path, result) in [
            ("/robots.txt", page.robots_txt),
            ("/sitemap.xml", page.sitemap_xml),
            ("/.well-known/security.txt", page.security_txt),
        ] {
            if let Some(&status) = page.path_statuses.get(path) {
                rows.mark(path, format_args!("HTTP {status}"), http_tone(status));
            } else {
                // Older reports only distinguished 404 from other responses.
                rows.field(
                    path,
                    match result {
                        Some(true) => "non-404 response (status not recorded)",
                        Some(false) => "404 Not Found",
                        None => "unknown",
                    },
                );
            }
        }
    }
}

fn link_preview(rows: &mut Rows, meta: &PageMetadata, title: Option<&str>) {
    if meta.og_title.is_none()
        && meta.og_description.is_none()
        && !meta.og_image_declared
        && meta.og_locale.is_none()
    {
        return;
    }
    rows.heading("Link preview  ·  Open Graph");
    rows.optional("Locale", meta.og_locale.as_deref());
    for (label, preview, original, same) in [
        (
            "Title",
            meta.og_title.as_deref(),
            title,
            "same as page title",
        ),
        (
            "Description",
            meta.og_description.as_deref(),
            meta.description.as_deref(),
            "same as page description",
        ),
    ] {
        if let Some(value) = preview {
            rows.field(label, if preview == original { same } else { value });
        }
    }
    if meta.og_image_declared {
        rows.field("Image", "declared (URL omitted)");
    }
}

fn stack(rows: &mut Rows, report: &ScanReport) {
    for response in &report.http {
        rows.heading("Web stack");
        rows.mark("URL", response.effective_url(), Tone::Accent);
        if let Some(status) = response.status.filter(|s| !(200..300).contains(s)) {
            rows.mark("Status", status, http_tone(status));
        }
        if let Some(error) = &response.error {
            rows.mark("Error", error, Tone::Bad);
            if response.status.is_none() {
                continue;
            }
        }
        for (label, names) in projection::web_stack(&response.technologies) {
            rows.field(label, names);
        }
        rows.optional("Server", response.headers.get("server"));
        rows.optional("Powered by", response.headers.get("x-powered-by"));
        if let Some(generator) = response.page.as_ref().and_then(|p| p.generator.as_deref())
            && !response.technologies.cms.contains(generator)
            && !response.technologies.frameworks.contains(generator)
        {
            rows.field("Generator", generator);
        }
        rows.optional("Protocol", response.version.as_deref());
        if response.body_truncated {
            body_sample(rows, response);
        }
    }
    if !report.services.is_empty() {
        rows.heading("Observed services");
        for service in &report.services {
            rows.field(
                &service.address.to_string(),
                format_args!(
                    "{}  ·  {:?} confidence",
                    service.service, service.confidence
                ),
            );
            rows.optional("Banner", service.banner.as_deref());
            if let Some(ssh) = projection::ssh(service) {
                rows.field("SSH posture", ssh.status);
                rows.optional("Software", ssh.software);
                rows.optional("Limit", ssh.reason);
            }
        }
    }
}

fn ip(rows: &mut Rows, report: &ScanReport) {
    if let Some(dns) = &report.dns {
        rows.heading("Primary addresses");
        for host in &dns.resolved_hosts {
            rows.mark(
                if host.ip.is_ipv4() { "IPv4" } else { "IPv6" },
                host.ip,
                Tone::Accent,
            );
        }
        if dns.resolved_hosts.is_empty() {
            rows.note("No primary address observed.");
        }
    }
    if let Some(info) = &report.intelligence {
        for registration in &info.network_registrations {
            rows.heading("IP registration  ·  RDAP");
            rows.field("Address", registration.address);
            rows.field("Registry", &registration.registry);
            rows.optional("Network", registration.name.as_deref());
            rows.optional("Handle", registration.handle.as_deref());
            if let (Some(first), Some(last)) =
                (registration.start_address, registration.end_address)
            {
                rows.field("Range", format_args!("{first} – {last}"));
            }
            rows.optional(
                "Registered in",
                registration.registration_country.as_deref(),
            );
        }
        for route in &info.bgp_routes {
            rows.heading("Observed route  ·  BGP");
            rows.field("Address", route.address);
            rows.field("Prefix", route.prefix.as_deref().unwrap_or("not observed"));
            for number in &route.origin_asns {
                rows.field("Origin", format_args!("AS{number}"));
            }
            for limitation in projection::observation_notes(&route.limitations) {
                rows.note(limitation);
            }
        }
        for error in &info.errors {
            rows.mark("Source", error, Tone::Bad);
        }
    }
    rows.gaps(
        coverage_gaps(report)
            .filter(|skip| matches!(skip.check.as_str(), "network_registration" | "bgp_origin")),
    );
}

fn ports(rows: &mut Rows, report: &ScanReport) {
    for host in projection::ports(report) {
        rows.heading(&format!("Ports  ·  {}", host.ip));
        rows.field("Summary", host.summary);
        for port in host.entries {
            let tone = match port.severity {
                Some(level) => severity_tone(level),
                None if port.state == PortState::Open => Tone::Accent,
                None => Tone::Normal,
            };
            rows.mark(&port.label, port.detail, tone);
        }
    }
}

fn severity_tone(severity: Severity) -> Tone {
    match severity {
        Severity::Critical | Severity::High => Tone::Bad,
        Severity::Medium => Tone::Warning,
        Severity::Low | Severity::Info => Tone::Normal,
    }
}

fn findings(rows: &mut Rows, report: &ScanReport) {
    if report.findings.is_empty() && report.completed_at.is_some() {
        rows.heading("Findings");
        rows.note("No findings recorded.");
    }
    for finding in &report.findings {
        rows.heading(&finding.title);
        rows.mark(
            "Severity",
            format_args!("{:?}", finding.severity),
            severity_tone(finding.severity),
        );
        rows.field("Target", &finding.target);
        rows.field("Rule", &finding.id);
        let header_only = finding.severity == Severity::Info
            && finding.id == "HTTP-VERSION-DISCLOSURE"
            && !finding.evidence.is_empty();
        if !header_only {
            rows.field(
                "Details",
                projection::finding_description(&finding.description),
            );
        }
        for evidence in &finding.evidence {
            rows.field(&evidence.location, &evidence.observed);
        }
        if !header_only {
            rows.optional("Remediation", finding.remediation.as_deref());
        }
    }
}

#[cfg(test)]
mod tests {
    use surface_core::{DnsRecord, ScanReport, Severity, SkippedCheck};

    use super::{ReportSection, render_lookup_text};

    fn example() -> ScanReport {
        serde_json::from_str(include_str!("../../../examples/cedar.json")).expect("offline report")
    }

    #[test]
    fn stack_matches_the_stored_inventory_in_all_views() {
        let mut report = example();
        let http = &mut report.http[0];
        http.body_truncated = true;
        http.status = Some(503);
        http.technologies.plugins.insert("Example & Co.".into());
        let text = ReportSection::Stack.text(&report);
        assert!(text.contains("Status: 503"));
        assert!(text.contains("bytes (truncated)"));
        assert!(!text.contains("Generator: Hugo"));
        for value in [
            "Formats: HTML · CSS · JavaScript · WebAssembly",
            "Frameworks: React",
            "Languages & runtimes: Rust",
            "Build tools: wasm-bindgen",
            "CMS: Hugo",
            "WP plugins: Example & Co.",
            "CSS tools: Tailwind CSS",
            "External domains: maps.test",
        ] {
            assert!(text.contains(value), "{value}");
            assert!(crate::render_terminal(&report).contains(value), "{value}");
        }
        let html = crate::render_html(&report);
        assert!(html.contains("HTML · CSS · JavaScript · WebAssembly"));
        assert!(html.contains("Example &amp; Co."));
        let focused: serde_json::Value =
            serde_json::from_str(&ReportSection::Stack.json(&report).unwrap()).unwrap();
        let stored = serde_json::to_value(&report).unwrap();
        let page = &focused["stack"][0];
        assert_eq!(page["status"], 503);
        assert_eq!(page["body_truncated"], true);
        assert_eq!(page["technologies"], stored["http"][0]["technologies"]);
        assert!(page["technologies"].get("libraries").is_none());
        report.http[0].page.as_mut().unwrap().generator = Some("Hugo 0.145".into());
        assert!(
            ReportSection::Stack
                .text(&report)
                .contains("Generator: Hugo 0.145")
        );
    }

    #[test]
    fn stack_preserves_legacy_reports_and_escapes_imported_labels() {
        let mut old = serde_json::to_value(example()).unwrap();
        old["http"][0]
            .as_object_mut()
            .unwrap()
            .remove("technologies");
        let mut report: ScanReport = serde_json::from_value(old).unwrap();
        assert!(report.http[0].technologies.is_empty());
        assert!(
            !ReportSection::Stack
                .json(&report)
                .unwrap()
                .contains("technologies")
        );
        assert!(
            !crate::render_json(&report)
                .unwrap()
                .contains("technologies")
        );
        let text = ReportSection::Stack.text(&report);
        assert!(text.contains("Server: Caddy"));
        assert!(text.contains("Generator: Hugo"));
        assert!(!text.contains("Frameworks"));
        report.http[0]
            .technologies
            .plugins
            .insert("<tag>\x1b[31m".into());
        assert!(!ReportSection::Stack.text(&report).contains('\x1b'));
        assert!(!crate::render_terminal(&report).contains('\x1b'));
        let html = crate::render_html(&report);
        assert!(html.contains("&lt;tag&gt;"));
        assert!(!html.contains("<tag>"));
    }

    #[test]
    fn human_views_keep_failed_checks_but_not_unselected_ones() {
        let mut report = example();
        let excluded = [
            ("domain_registration", "not selected for this lookup"),
            ("ports", "not part of a lookup"),
            ("http", "excluded by --only"),
            ("bgp_origin", "not selected for this lookup"),
            ("dkim", "no selectors supplied"),
            (
                "dnssec_validation",
                "not applicable: target has no hostname",
            ),
            (
                "dangling_cname",
                "no primary-target CNAME destination was directly observed",
            ),
            (
                "offline_network_metadata",
                "no intelligence bundle supplied",
            ),
        ];
        report
            .intelligence
            .as_mut()
            .expect("metadata")
            .domain_registration = None;
        report.skipped_checks = excluded
            .into_iter()
            .map(|(check, reason)| SkippedCheck {
                check: check.into(),
                reason: reason.into(),
            })
            .collect();
        assert!(
            !ReportSection::Overview
                .text(&report)
                .contains("Not checked")
        );
        let text = render_lookup_text(&report);
        let raw = ReportSection::Overview.json(&report).expect("JSON");
        for (_, reason) in excluded {
            assert!(!text.contains(reason), "{reason}");
            assert!(raw.contains(reason), "{reason}");
        }

        report.skipped_checks.push(SkippedCheck {
            check: "network_registration".into(),
            reason: "registry timed out".into(),
        });
        assert!(
            ReportSection::Overview
                .text(&report)
                .contains("registry timed out")
        );
        assert!(
            ReportSection::Ip
                .text(&report)
                .contains("registry timed out")
        );
    }

    #[test]
    fn shared_ip_limit_is_shown_once_per_view() {
        let report = example();
        for section in [ReportSection::Overview, ReportSection::Ip] {
            let text = section.text(&report);
            assert!(text.contains("RDAP / BGP: documentation addresses only"));
            assert_eq!(text.matches("documentation addresses only").count(), 1);
        }
    }

    #[test]
    fn header_disclosure_shows_evidence_instead_of_generic_advice() {
        let report = example();
        let info = report
            .findings
            .iter()
            .find(|f| f.severity == Severity::Info)
            .expect("info");
        let text = ReportSection::Findings.text(&report);
        assert!(text.contains(&info.title));
        assert!(text.contains(&info.id));
        assert!(text.contains(&info.evidence[0].observed));
        assert!(!text.contains(&info.description));
        assert!(!text.contains(info.remediation.as_deref().expect("advice")));
        let low = report
            .findings
            .iter()
            .find(|f| f.severity == Severity::Low)
            .expect("low");
        assert!(text.contains(&low.description));
        assert!(text.contains(low.remediation.as_deref().expect("remediation")));
        let raw = ReportSection::Findings.json(&report).expect("JSON");
        assert!(raw.contains(&info.description));
        assert!(raw.contains(info.remediation.as_deref().expect("advice")));
    }

    #[test]
    fn informational_findings_keep_context_not_present_in_the_evidence() {
        let mut report = example();
        let info = report
            .findings
            .iter_mut()
            .find(|f| f.severity == Severity::Info)
            .expect("info");
        info.id = "DNS-WILDCARD-DETECTED".into();
        info.title = "Wildcard DNS answers detected".into();
        info.description = "Two random child names returned identical answers.".into();
        info.evidence[0].observed = "probes_attempted=2".into();
        let text = ReportSection::Findings.text(&report);
        assert!(text.contains("Two random child names returned identical answers."));
        assert!(text.contains("probes_attempted=2"));
    }

    #[test]
    fn seo_explains_unparsed_encoded_content_only_when_applicable() {
        let mut report = example();
        report.http[0]
            .headers
            .insert("content-encoding".into(), "gzip".into());
        let hint = "not parsed (encoded body)";
        assert!(!ReportSection::Seo.text(&report).contains(hint));
        report.http[0].title = None;
        report.http[0].page = None;
        let text = ReportSection::Seo.text(&report);
        assert!(text.contains(hint));
        assert!(text.contains("Encoding: gzip"));
        report.http[0]
            .headers
            .insert("content-encoding".into(), "Identity".into());
        assert!(!ReportSection::Seo.text(&report).contains(hint));
    }

    #[test]
    fn incomplete_mail_keeps_positive_evidence_but_does_not_assert_absence() {
        let mut report = example();
        let dns = report.dns.as_mut().expect("DNS");
        dns.records
            .retain(|record| !matches!(record, DnsRecord::Mx { .. }));
        dns.mail.mx_present = false;
        dns.mail.dmarc.clear();
        report.skipped_checks.push(SkippedCheck {
            check: "mail".into(),
            reason: "DNS collection interrupted".into(),
        });
        let text = ReportSection::Mail.text(&report);
        assert!(text.contains("v=spf1"));
        assert!(text.contains("DNS collection interrupted"));
        assert!(!text.contains("No MX"));
        assert!(!text.contains("No DMARC"));
        report.skipped_checks.clear();
        assert!(ReportSection::Mail.text(&report).contains("No DMARC"));
    }

    #[test]
    fn a_failed_selector_is_not_reported_as_missing() {
        let mut report = example();
        let info = report.intelligence.as_mut().expect("DKIM");
        info.dkim[0].records = 0;
        info.complete = false;
        info.errors.push("DKIM selector mail: timed out".into());
        let text = ReportSection::Mail.text(&report);
        assert!(text.contains("unconfirmed"));
        assert!(text.contains("timed out"));
        assert!(!text.contains("no record"));
    }

    #[test]
    fn focused_views_share_one_page_and_only_terminal_text_sanitizes_values() {
        let mut report = example();
        let title = "Cedar\u{1b}[2J\r\u{202e}test";
        report.http[0].title = Some(title.into());
        let text = render_lookup_text(&report);
        assert!(!text.contains(['\u{1b}', '\r', '\u{202e}']));
        let seo = ReportSection::Seo.json(&report).expect("focused SEO");
        let data: serde_json::Value = serde_json::from_str(&seo).expect("valid JSON");
        assert_eq!(data["seo"][0]["title"], title);
        assert!(data["seo"][0]["page"]["canonical"].is_string());
        assert!(data.get("http").is_none());
        assert!(!seo.contains('\u{1b}'));
    }

    #[test]
    fn web_views_distinguish_legacy_path_flags_from_exact_head_results() {
        let mut report = example();
        let old = ReportSection::Seo.text(&report);
        assert!(old.contains("/robots.txt: non-404 response (status not recorded)"));

        let response = &mut report.http[0];
        response.path_statuses.insert("/sitemap.xml".into(), 405);
        let page = response.page.as_mut().expect("metadata");
        page.alternate_languages.insert("en".into());
        page.og_title.clone_from(&response.title);
        page.og_image_declared = true;
        let seo = ReportSection::Seo.text(&report);
        assert!(seo.contains("/sitemap.xml: HTTP 405"));
        assert!(seo.contains("Hreflang: en"));
        assert!(seo.contains("same as page title"));
        assert!(seo.contains("Image: declared (URL omitted)"));
        let http = ReportSection::Http.text(&report);
        assert_eq!(http.matches("Caddy").count(), 1);
        assert!(http.contains("16204 bytes"));
        let json = |section: ReportSection| {
            serde_json::from_str::<serde_json::Value>(&section.json(&report).expect("JSON"))
                .expect("section")
        };
        assert_eq!(
            json(ReportSection::Seo)["seo"][0]["path_statuses"]["/sitemap.xml"],
            405
        );
        assert_eq!(
            json(ReportSection::Seo)["seo"][0]["page"]["og_image_declared"],
            true
        );
    }
}
