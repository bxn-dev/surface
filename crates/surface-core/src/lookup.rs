//! On-demand observations of one authorized target, without port discovery.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::dns::{DnsGroup, analyze_dnssec, collect_group};
use crate::intelligence::{
    MAX_SELECTORS, lookup_network_registrations, lookup_registration, validate_selector,
};
use crate::lifecycle::add_skipped_check;
use crate::{
    IntelligenceObservation, NormalizedTarget, ScanConfiguration, ScanError, ScanErrorKind,
    ScanReport, ScanStage, ScanStatus, analyze_bgp_routes, analyze_intelligence,
};

const REQUEST_MS: u64 = 4_000;
const GLOBAL_MS: u64 = 30_000;
const REQUEST: Duration = Duration::from_millis(REQUEST_MS);
const DNS_QUERY: Duration = Duration::from_secs(2);

/// Evidence selected by a single lookup action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupScope {
    /// Fetch all applicable groups. Bare IPs receive only IP metadata.
    All,
    /// Public domain or address registration via RDAP, without routing queries.
    Whois,
    /// Primary DNS records and address validation.
    Dns,
    /// Mail configuration and explicitly supplied DKIM selectors.
    Mail,
    /// Validating TLS handshake.
    Tls,
    /// Response metadata for one origin, shared by HTTP, SEO and stack views.
    Http,
    /// Address registration and observed routing information.
    Ip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Domain,
    Addresses,
    Records,
    Mail,
    Dkim,
    Dnssec,
    Tls,
    Http,
    Registration,
    Routing,
}

impl LookupScope {
    fn steps(self, target: &NormalizedTarget) -> &'static [Step] {
        use Step::{
            Addresses, Dkim, Dnssec, Domain, Http, Mail, Records, Registration, Routing, Tls,
        };
        match self {
            Self::All if target.explicit_ip.is_some() && target.scheme.is_none() => {
                &[Addresses, Registration, Routing]
            }
            Self::All if target.explicit_ip.is_some() => {
                &[Addresses, Tls, Http, Registration, Routing]
            }
            Self::All => &[
                Domain,
                Addresses,
                Records,
                Mail,
                Tls,
                Http,
                Dnssec,
                Dkim,
                Registration,
                Routing,
            ],
            Self::Whois if target.explicit_ip.is_some() => &[Addresses, Registration],
            Self::Whois => &[Domain],
            Self::Dns => &[Addresses, Records, Dnssec],
            Self::Mail => &[Addresses, Records, Mail, Dkim],
            Self::Tls => &[Addresses, Tls],
            Self::Http => &[Addresses, Http],
            Self::Ip => &[Addresses, Registration, Routing],
        }
    }
}

impl Step {
    fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain_registration",
            Self::Addresses => "dns",
            Self::Records => "dns_records",
            Self::Mail => "mail",
            Self::Dkim => "dkim",
            Self::Dnssec => "dnssec_validation",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Registration => "network_registration",
            Self::Routing => "bgp_origin",
        }
    }
}

/// An on-demand lookup. Completed groups, including errors, are reused for this target.
///
/// ```no_run
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use surface_core::{Lookup, LookupScope, normalize_target};
/// use tokio_util::sync::CancellationToken;
///
/// let mut lookup = Lookup::new(normalize_target("example.test")?, vec![])?;
/// let stop = CancellationToken::new();
/// lookup.load(LookupScope::Dns, &stop).await?;
/// let report = lookup.into_report(&stop);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Lookup {
    report: ScanReport,
    selectors: Vec<String>,
    attempted: BTreeSet<Step>,
}

impl Lookup {
    /// Prepares a lookup without network access.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent, oversized or malformed targets and invalid selectors.
    pub fn new(target: NormalizedTarget, selectors: Vec<String>) -> Result<Self, String> {
        if target.original.len() > 4096 || target.explicit_port == Some(0) {
            return Err("target must fit in 4096 bytes and use a nonzero port".to_owned());
        }
        if crate::normalize_target(&target.original).as_ref() != Ok(&target) {
            return Err("lookup requires a normalized target".to_owned());
        }
        if target.explicit_ip.is_some() && !selectors.is_empty() {
            return Err("DKIM selectors require a hostname".to_owned());
        }
        if selectors.len() > MAX_SELECTORS {
            return Err(format!("specify at most {MAX_SELECTORS} DKIM selectors"));
        }
        selectors
            .iter()
            .try_for_each(|value| validate_selector(value))?;
        let report = ScanReport::not_started(
            target,
            ScanConfiguration {
                ports: Vec::new(),
                udp_ports: Vec::new(),
                concurrency: 1,
                connect_timeout_ms: REQUEST_MS,
                request_timeout_ms: REQUEST_MS,
                global_timeout_ms: GLOBAL_MS,
                ipv4_only: false,
                ipv6_only: false,
                authorization_acknowledged: true,
            },
        );
        Ok(Self {
            report,
            selectors,
            attempted: BTreeSet::new(),
        })
    }

    /// Borrows available evidence. Findings are only computed on finalization.
    #[must_use]
    pub fn report(&self) -> &ScanReport {
        &self.report
    }

    /// Reports whether a group can be displayed without further requests.
    #[must_use]
    pub fn loaded(&self, scope: LookupScope) -> bool {
        self.report.completed_at.is_some()
            || (scope != LookupScope::All
                && scope
                    .steps(&self.report.target)
                    .iter()
                    .all(|step| self.attempted.contains(step)))
    }

    /// Collects missing observations within a 30-second budget per action.
    ///
    /// Loading `All`, cancellation or deadline expiry ends the session. Network errors
    /// and completed observations are retained in the report.
    ///
    /// # Errors
    ///
    /// Rejects a scope incompatible with the supplied target.
    pub async fn load(
        &mut self,
        scope: LookupScope,
        stop: &CancellationToken,
    ) -> Result<(), String> {
        let target = &self.report.target;
        if target.explicit_ip.is_some() && matches!(scope, LookupScope::Mail | LookupScope::Dns) {
            return Err("this lookup requires a hostname".to_owned());
        }
        if scope == LookupScope::Tls && target.scheme.as_deref() == Some("http") {
            return Err("TLS requires an HTTPS URL or a bare hostname or IP".to_owned());
        }
        if self.report.completed_at.is_some() {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_millis(GLOBAL_MS);
        let steps = scope.steps(target);
        for &step in steps {
            if stop.is_cancelled() || Instant::now() >= deadline {
                break;
            }
            if !self.attempted.contains(&step) {
                self.collect(step, deadline, stop).await?;
                self.attempted.insert(step);
            }
        }
        if stop.is_cancelled() || Instant::now() >= deadline {
            for step in steps {
                if !self.attempted.contains(step) {
                    add_skipped_check(
                        &mut self.report,
                        step.name(),
                        "lookup stopped before this check",
                    );
                }
            }
        }
        if scope == LookupScope::All || stop.is_cancelled() || Instant::now() >= deadline {
            self.finish(stop, deadline);
        }
        Ok(())
    }

    /// Finalizes the selected evidence once, without starting more requests.
    #[must_use]
    pub fn into_report(mut self, stop: &CancellationToken) -> ScanReport {
        if self.report.completed_at.is_none() {
            self.finish(stop, Instant::now() + REQUEST);
        }
        self.report
    }

    fn finish(&mut self, stop: &CancellationToken, deadline: Instant) {
        let report = &mut self.report;
        for check in [
            "ports",
            "services",
            "authoritative_axfr",
            "wildcard_dns",
            "dangling_cname",
        ] {
            add_skipped_check(report, check, "not part of a lookup");
        }
        for step in LookupScope::All
            .steps(&report.target)
            .iter()
            .chain([&Step::Http, &Step::Tls])
        {
            if !self.attempted.contains(step) {
                add_skipped_check(report, step.name(), "not selected for this lookup");
            }
        }
        if report
            .intelligence
            .as_ref()
            .is_some_and(|info| !info.complete)
            && report.status == ScanStatus::NotStarted
        {
            report.status = ScanStatus::Partial;
            "Some lookup sources did not return complete results.".clone_into(&mut report.message);
        }
        crate::lifecycle::finalize(report, stop, deadline, &|_| {}, |_| {
            crate::findings::Endpoints::Direct
        });
    }

    async fn collect(
        &mut self,
        step: Step,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<(), String> {
        let report = &mut self.report;
        match step {
            Step::Domain => {
                match lookup_registration(
                    &report.target.identity(),
                    REQUEST,
                    deadline,
                    cancellation,
                )
                .await
                {
                    Ok(Some(data)) => intelligence(report).domain_registration = Some(data),
                    Ok(None) => {
                        add_skipped_check(report, step.name(), "no public registrable domain");
                    }
                    Err(reason) => {
                        intelligence(report).complete = false;
                        add_skipped_check(report, step.name(), reason);
                    }
                }
            }
            Step::Addresses => {
                collect_dns(report, DnsGroup::Addresses, deadline, cancellation).await;
            }
            Step::Records => collect_dns(report, DnsGroup::Records, deadline, cancellation).await,
            Step::Mail => collect_dns(report, DnsGroup::Mail, deadline, cancellation).await,
            Step::Dnssec => {
                if let Some(dns) = report.dns.as_mut() {
                    dns.dnssec = bounded(
                        analyze_dnssec(&report.target, DNS_QUERY, false, false),
                        deadline,
                        cancellation,
                    )
                    .await;
                }
                if report.dns.as_ref().is_none_or(|dns| dns.dnssec.is_none()) {
                    add_skipped_check(report, step.name(), "validation unavailable");
                }
            }
            Step::Dkim if self.selectors.is_empty() => {
                add_skipped_check(report, step.name(), "no selectors supplied");
            }
            Step::Dkim => {
                let result = analyze_intelligence(
                    report,
                    &[],
                    &self.selectors,
                    None,
                    REQUEST,
                    deadline,
                    cancellation,
                )
                .await?;
                let info = intelligence(report);
                info.dkim = result.dkim;
                info.errors.extend(result.errors);
                info.complete &= result.complete;
            }
            Step::Tls if report.target.scheme.as_deref() == Some("http") => {
                add_skipped_check(report, step.name(), "plain HTTP URL");
            }
            Step::Tls | Step::Http | Step::Registration | Step::Routing => {
                collect_endpoint(report, step, deadline, cancellation).await;
            }
        }
        Ok(())
    }
}

fn intelligence(report: &mut ScanReport) -> &mut IntelligenceObservation {
    report
        .intelligence
        .get_or_insert_with(|| IntelligenceObservation {
            complete: true,
            ..IntelligenceObservation::default()
        })
}

async fn bounded<T>(
    work: impl Future<Output = T>,
    deadline: Instant,
    stop: &CancellationToken,
) -> Option<T> {
    tokio::select! {
        biased;
        () = stop.cancelled() => None,
        result = timeout_at(deadline, work) => result.ok(),
    }
}

async fn collect_dns(
    report: &mut ScanReport,
    group: DnsGroup,
    deadline: Instant,
    stop: &CancellationToken,
) {
    let before = report.dns.as_ref().map_or(0, |dns| dns.errors.len());
    let check = match group {
        DnsGroup::Addresses => Step::Addresses,
        DnsGroup::Records => Step::Records,
        DnsGroup::Mail => Step::Mail,
    };
    let work = collect_group(&report.target, &mut report.dns, group, DNS_QUERY);
    match bounded(work, deadline, stop).await {
        Some(Ok(())) => {}
        Some(Err(message)) => {
            add_skipped_check(report, check.name(), &message);
            report.errors.push(ScanError::new(
                ScanStage::Dns,
                report.target.hostname.clone(),
                ScanErrorKind::Dns,
                message,
                true,
            ));
        }
        None => {
            add_skipped_check(report, check.name(), "DNS collection interrupted");
        }
    }
    if let Some(dns) = &report.dns {
        report.errors.extend_from_slice(&dns.errors[before..]);
    }
}

async fn collect_endpoint(
    report: &mut ScanReport,
    step: Step,
    deadline: Instant,
    cancellation: &CancellationToken,
) {
    let Some(host) = report
        .dns
        .as_ref()
        .and_then(|dns| dns.resolved_hosts.first())
    else {
        let reason = "no primary A or AAAA address available";
        add_skipped_check(report, step.name(), reason);
        if !report.errors.iter().any(|error| error.message == reason) {
            report.errors.push(ScanError::new(
                ScanStage::Dns,
                report.target.hostname.clone(),
                ScanErrorKind::Dns,
                reason,
                true,
            ));
        }
        return;
    };
    let target = &report.target;
    let scheme = target.scheme.as_deref().unwrap_or("https");
    let port = target
        .explicit_port
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let address = SocketAddr::new(host.ip, port);
    match step {
        Step::Tls => {
            let work =
                crate::tls::inspect_endpoint(address, target.identity(), REQUEST, cancellation);
            let tls = bounded(work, deadline, cancellation).await.flatten();
            if tls.is_none() {
                add_skipped_check(report, step.name(), "TLS handshake unavailable");
            }
            if !tls.as_ref().is_some_and(|tls| tls.handshake_succeeded)
                && !cancellation.is_cancelled()
            {
                report.errors.push(ScanError::new(
                    ScanStage::Tls,
                    Some(address.to_string()),
                    ScanErrorKind::Tls,
                    "TLS handshake failed; see TLS details",
                    true,
                ));
            }
            report.tls.extend(tls);
        }
        Step::Http => {
            let mut response = None;
            let work =
                crate::http::inspect_endpoint(target, address, scheme, REQUEST, &mut response);
            if bounded(work, deadline, cancellation).await.is_none() {
                add_skipped_check(report, step.name(), "HTTP collection interrupted");
            }
            if let Some(error) = response.as_ref().and_then(|http| http.error.as_ref()) {
                report.errors.push(ScanError::new(
                    ScanStage::Http,
                    Some(address.to_string()),
                    ScanErrorKind::Http,
                    error,
                    true,
                ));
            }
            report.http.extend(response);
        }
        Step::Registration => {
            lookup_network_registrations(report, REQUEST, deadline, cancellation).await;
        }
        Step::Routing => analyze_bgp_routes(report, REQUEST, deadline, cancellation).await,
        _ => unreachable!("only address-dependent steps are dispatched here"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    use super::{Lookup, LookupScope};
    use crate::{ScanStatus, normalize_target};

    fn lookup(input: &str) -> Lookup {
        Lookup::new(normalize_target(input).expect("fixture target"), vec![]).expect("valid lookup")
    }

    #[test]
    fn validates_target_and_selectors_before_any_requests() {
        let target = normalize_target("example.test").expect("domain");
        assert!(Lookup::new(target.clone(), vec!["a.b".into(); 33]).is_err());
        assert!(Lookup::new(target.clone(), vec!["unrelated.test/".into()]).is_err());
        let mut changed = target;
        changed.hostname = Some("different.test".to_owned());
        assert!(Lookup::new(changed, vec![]).is_err());
        let ip = normalize_target("::1").expect("IP");
        assert!(Lookup::new(ip, vec!["mail".into()]).is_err());
    }

    #[tokio::test]
    async fn address_whois_does_not_request_routing_information() {
        let mut lookup = lookup("127.0.0.1");
        let stop = CancellationToken::new();
        lookup.load(LookupScope::Whois, &stop).await.expect("RDAP");
        assert!(lookup.loaded(LookupScope::Whois));
        assert!(!lookup.loaded(LookupScope::Ip));
        let report = lookup.into_report(&stop);
        assert!(report.skipped_checks.iter().any(|skip| {
            skip.check == "bgp_origin" && skip.reason == "not selected for this lookup"
        }));
    }

    #[tokio::test]
    async fn bare_ip_is_metadata_only_and_all_is_finalized_once() {
        let mut lookup = lookup("::1");
        let stop = CancellationToken::new();
        assert!(lookup.load(LookupScope::Mail, &stop).await.is_err());
        lookup.load(LookupScope::Ip, &stop).await.expect("loopback");
        assert!(lookup.loaded(LookupScope::Ip));
        assert!(!lookup.loaded(LookupScope::All));
        assert!(lookup.report().completed_at.is_none());
        lookup.load(LookupScope::All, &stop).await.expect("all");
        let completed = lookup.report().completed_at.expect("finalized");
        let report = lookup.into_report(&stop);
        assert_eq!(report.completed_at, Some(completed));
        assert!(
            report.dns.expect("explicit address").resolved_hosts[0]
                .ip
                .is_loopback()
        );
        assert!(report.hosts.is_empty() && report.services.is_empty());
        assert!(report.tls.is_empty() && report.http.is_empty());
        for check in [
            "network_registration",
            "bgp_origin",
            "http",
            "tls",
            "ports",
            "services",
        ] {
            assert!(
                report.skipped_checks.iter().any(|skip| skip.check == check),
                "{check}"
            );
        }
    }

    #[tokio::test]
    async fn unregistered_name_does_not_trigger_dns_and_skips_unselected_groups() {
        let mut lookup = lookup("host.example.test");
        let stop = CancellationToken::new();
        lookup
            .load(LookupScope::Whois, &stop)
            .await
            .expect("registry");
        assert!(lookup.loaded(LookupScope::Whois));
        assert!(!lookup.loaded(LookupScope::Dns));
        let report = lookup.into_report(&stop);
        assert!(report.dns.is_none());
        for check in ["domain_registration", "dns", "mail", "http", "tls", "dkim"] {
            assert_eq!(
                report
                    .skipped_checks
                    .iter()
                    .filter(|skip| skip.check == check)
                    .count(),
                1
            );
        }
    }

    #[tokio::test]
    async fn cancellation_keeps_previous_observations_and_marks_unfinished_work() {
        let mut lookup = lookup("https://127.0.0.1/");
        let stop = CancellationToken::new();
        lookup.load(LookupScope::Ip, &stop).await.expect("loopback");
        stop.cancel();
        lookup.load(LookupScope::All, &stop).await.expect("cancel");
        let report = lookup.into_report(&stop);
        assert_eq!(report.status, ScanStatus::Interrupted);
        assert!(report.dns.is_some());
        assert!(
            report
                .skipped_checks
                .iter()
                .any(|skip| skip.check == "http" && skip.reason.contains("stopped"))
        );
    }

    async fn request(listener: &TcpListener, expected: &str) -> TcpStream {
        let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("request timeout")
            .expect("accept");
        let mut prefix = vec![0; expected.len()];
        stream.read_exact(&mut prefix).await.expect("request line");
        assert_eq!(prefix, expected.as_bytes());
        stream
    }

    #[tokio::test]
    async fn http_is_cached_and_does_not_follow_a_different_origin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
        let mut lookup = lookup(&format!(
            "http://{}/news?q=one",
            listener.local_addr().expect("address")
        ));
        let stop = CancellationToken::new();
        assert!(lookup.load(LookupScope::Tls, &stop).await.is_err());
        let server = async {
            let mut stream = request(&listener, "GET /news?q=one ").await;
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/other\r\nX-Robots-Tag: noindex\r\nSet-Cookie: id=private; Secure\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.expect("redirect");
            for path in ["/robots.txt", "/.well-known/security.txt", "/sitemap.xml"] {
                let mut stream = request(&listener, &format!("HEAD {path} ")).await;
                stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .expect("HEAD");
            }
        };
        let (loaded, ()) = tokio::join!(lookup.load(LookupScope::Http, &stop), server);
        loaded.expect("response");
        assert!(lookup.loaded(LookupScope::Http));
        drop(listener);
        lookup.load(LookupScope::Http, &stop).await.expect("cached");
        let report = lookup.into_report(&stop);
        assert_eq!(report.http.len(), 1);
        let page = &report.http[0];
        assert_eq!(page.status, Some(302));
        assert_eq!(page.redirects.len(), 1);
        assert_eq!(page.headers["x-robots-tag"], "noindex");
        assert_eq!(page.robots_txt, Some(false));
        assert!(
            !serde_json::to_string(page)
                .expect("json")
                .contains("private")
        );
        assert!(report.skipped_checks.iter().any(|skip| skip.check == "tls"));
    }

    #[tokio::test]
    async fn dropped_load_is_not_cached_and_a_cancelled_redirect_retains_its_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
        let mut lookup = lookup(&format!(
            "http://{}/",
            listener.local_addr().expect("address")
        ));
        let stop = CancellationToken::new();
        tokio::select! {
            _stream = request(&listener, "GET / ") => {}
            _ = lookup.load(LookupScope::Http, &stop) => panic!("missing HTTP request"),
        }
        assert!(!lookup.loaded(LookupScope::Http));

        let server = async {
            let mut stream = request(&listener, "GET / ").await;
            stream.write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: /docs\r\nServer: fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.expect("redirect");
            let _waiting = request(&listener, "GET /docs ").await;
            stop.cancel();
        };
        let (loaded, ()) = tokio::join!(lookup.load(LookupScope::Http, &stop), server);
        loaded.expect("retry");
        let report = lookup.into_report(&stop);
        assert_eq!(report.status, ScanStatus::Interrupted);
        assert_eq!(report.http.len(), 1);
        let page = &report.http[0];
        assert_eq!(page.status, Some(301));
        assert_eq!(page.headers["server"], "fixture");
        assert!(page.redirects[0].to.ends_with("/docs"));
    }

    #[tokio::test]
    async fn cancelling_path_checks_keeps_the_received_page() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
        let mut lookup = lookup(&format!(
            "http://{}/",
            listener.local_addr().expect("address")
        ));
        let stop = CancellationToken::new();
        let server = async {
            let mut stream = request(&listener, "GET / ").await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\n<title>News</title>").await.expect("page");
            let _waiting = request(&listener, "HEAD /robots.txt ").await;
            stop.cancel();
        };
        let (loaded, ()) = tokio::join!(lookup.load(LookupScope::Http, &stop), server);
        loaded.expect("interrupted");
        let report = lookup.into_report(&stop);
        assert_eq!(report.status, ScanStatus::Interrupted);
        assert_eq!(report.http[0].status, Some(200));
        assert_eq!(report.http[0].title.as_deref(), Some("News"));
        assert_eq!(report.http[0].robots_txt, None);
        assert!(
            report
                .skipped_checks
                .iter()
                .any(|skip| skip.check == "http")
        );
    }
}
