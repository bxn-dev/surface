//! Shared semantic projections for report renderers.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};

use surface_core::{
    DetectionConfidence, PartialSshAlgorithmSelections, PortObservation, PortState, ScanReport,
    ScanStatus, ServiceKind, ServiceObservation, Severity, SshAlgorithmSelections,
    SshPostureOutcome, TransportProtocol, WebTechnologies,
};

pub(crate) fn web_stack(tech: &WebTechnologies) -> impl Iterator<Item = (&'static str, String)> {
    [
        ("Formats", &tech.formats),
        ("Frameworks", &tech.frameworks),
        ("Languages & runtimes", &tech.runtimes),
        ("Build tools", &tech.tooling),
        ("CMS", &tech.cms),
        ("WP plugins", &tech.plugins),
        ("JS libraries", &tech.libraries),
        ("CSS tools", &tech.css),
        ("Hosting & CDN", &tech.infrastructure),
        ("External domains", &tech.external_services),
    ]
    .into_iter()
    .filter(|(_, group)| !group.is_empty())
    .map(|(label, group)| {
        let mut names = group.iter().map(String::as_str).collect::<Vec<_>>();
        if let Some(index) = names.iter().position(|name| *name == "HTML") {
            names[..=index].rotate_right(1);
        }
        (label, names.join(" · "))
    })
}

// Keep stored descriptions intact for signatures, exports and semantic diffs. Match only
// Surface's own wording so that other details in imported reports survive unchanged.
pub(crate) fn finding_description(description: &str) -> &str {
    match description {
        "Two random child names returned identical non-empty DNS answer fingerprints. This is contextual routing evidence and is not automatically a vulnerability." => {
            "Two random child names returned identical non-empty DNS answer fingerprints."
        }
        "A directly observed primary-target CNAME destination returned conclusive NXDOMAIN across the selected address queries. This is a potential dangling CNAME indicator; ownership, claimability, and takeover feasibility were not tested." => {
            "All selected address queries for the CNAME destination returned NXDOMAIN."
        }
        "A TCP connection succeeded on a port commonly used by database or data-store software; the product was not inferred solely from the port." => {
            "A TCP connection succeeded on a common database or data-store port."
        }
        "RFC 4253 client-first KEXINIT preference intersection inferred the listed legacy selection before any completed key exchange. Surface closed after KEXINIT, so no cryptographic negotiation completed, and this does not establish server preference." => {
            "The client-first algorithm match selected legacy algorithms. Surface closed the connection after KEXINIT."
        }
        "The endpoint returned Server or X-Powered-By metadata; this is informational and does not prove a vulnerability." => {
            "The response included a Server or X-Powered-By header."
        }
        other => other,
    }
}

pub(crate) fn observation_notes(items: &[String]) -> impl Iterator<Item = &str> {
    items.iter().filter_map(|item| match item.trim_end_matches('.') {
        "Shared DNS infrastructure does not prove common ownership"
        | "Random probe answers were not scanned or used as downstream targets"
        | "Destination addresses were not scanned or used as downstream targets"
        | "Ownership, claimability, and takeover feasibility were not tested"
        | "Mixed, rotating, incomplete, or errored probe answers are not classified as wildcard DNS" => None,
        "RIPE RIS is observer-dependent and network-info uses eight-hour data dumps" => {
            Some("Source: RIPE RIS, eight-hour snapshots.")
        }
        "Only selected A/AAAA lookups were performed; ownership, claimability, and takeover feasibility were not tested" => {
            Some("Scope: selected A/AAAA lookups.")
        }
        "Validation uses Hickory Resolver's built-in trust anchors and covers only selected primary-host A/AAAA RRsets" => {
            Some("Scope: selected primary-host A/AAAA records, using Hickory trust anchors.")
        }
        "Detection uses exactly two random UUID-v4 child names and selected A/AAAA plus CNAME lookups" => {
            Some("Method: two random UUID-v4 names, selected A/AAAA and CNAME lookups.")
        }
        _ => Some(item.as_str()),
    })
}

#[derive(Debug)]
pub(crate) struct SshProjection<'a> {
    pub(crate) protocol: Option<&'a str>,
    pub(crate) software: Option<&'a str>,
    pub(crate) status: &'static str,
    pub(crate) selections: PartialSshAlgorithmSelectionsRef<'a>,
    pub(crate) reason: Option<&'a str>,
}

#[derive(Debug, Default)]
pub(crate) struct PartialSshAlgorithmSelectionsRef<'a> {
    pub(crate) kex: Option<&'a str>,
    pub(crate) host_key: Option<&'a str>,
    pub(crate) cipher_c2s: Option<&'a str>,
    pub(crate) cipher_s2c: Option<&'a str>,
    pub(crate) mac_c2s: Option<&'a str>,
    pub(crate) mac_s2c: Option<&'a str>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LifecycleProjection {
    pub(crate) status: &'static str,
    pub(crate) successful: bool,
    pub(crate) partial: bool,
    pub(crate) errors: usize,
    pub(crate) score_incomplete: bool,
}

#[derive(Debug)]
pub(crate) struct HostPorts {
    pub(crate) ip: IpAddr,
    pub(crate) summary: String,
    pub(crate) entries: Vec<PortProjection>,
}

#[derive(Debug)]
pub(crate) struct PortProjection {
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) state: PortState,
    pub(crate) severity: Option<Severity>,
}

pub(crate) fn port_summary<'a>(ports: impl Iterator<Item = &'a PortObservation>) -> String {
    let (mut open, mut uncertain, mut timeouts, mut closed) = (0_usize, 0_usize, 0_usize, 0_usize);
    let (mut unreachable, mut errors, mut cancelled) = (0_usize, 0_usize, 0_usize);
    for port in ports {
        match port.state {
            PortState::Open => open += 1,
            PortState::OpenFiltered => uncertain += 1,
            PortState::TimedOut => timeouts += 1,
            PortState::Closed => closed += 1,
            PortState::Unreachable => unreachable += 1,
            PortState::Error => errors += 1,
            PortState::Cancelled => cancelled += 1,
        }
    }
    if open + uncertain + timeouts + closed + unreachable + errors + cancelled == 0 {
        return "No port results".to_owned();
    }
    let mut summary = format!("{open} open");
    for (count, label) in [
        (uncertain, "open|filtered"),
        (timeouts, if timeouts == 1 { "timeout" } else { "timeouts" }),
        (closed, "closed"),
        (unreachable, "unreachable"),
        (errors, if errors == 1 { "error" } else { "errors" }),
        (cancelled, "cancelled"),
    ] {
        if count > 0 {
            let _ = write!(summary, " · {count} {label}");
        }
    }
    summary
}

pub(crate) fn ports(report: &ScanReport) -> impl Iterator<Item = HostPorts> {
    let services: BTreeMap<_, _> = report
        .services
        .iter()
        .filter(|s| s.service != ServiceKind::Unknown)
        .map(|s| ((s.address, s.transport), s))
        .collect();
    let databases: BTreeMap<SocketAddr, Severity> = report
        .findings
        .iter()
        .filter(|finding| finding.id == "NET-DATABASE-EXPOSED")
        .filter_map(|finding| Some((finding.target.parse().ok()?, finding.severity)))
        .collect();

    report.hosts.iter().map(move |host| {
        let mut entries = Vec::new();
        for (state, name) in [
            (PortState::Open, "open"),
            (PortState::OpenFiltered, "open|filtered"),
            (PortState::TimedOut, "timeout"),
        ] {
            let mut matching = host.ports.iter().filter(|p| p.state == state).peekable();
            while let Some(port) = matching.next() {
                let first = port.address.port();
                let mut last = first;
                let mut detail = name.to_owned();
                if state != PortState::TimedOut
                    && let Some(service) = services.get(&(port.address, port.transport))
                {
                    let _ = write!(detail, "  {}", service.service);
                    if service.confidence == DetectionConfidence::Low || state != PortState::Open {
                        detail.push_str(" (hint)");
                    }
                } else if state != PortState::Open {
                    // Coalesce consecutive silent ports, never gaps or named observations.
                    while let Some(next) = matching.next_if(|next| {
                        next.transport == port.transport
                            && next.address.ip() == port.address.ip()
                            && last.checked_add(1) == Some(next.address.port())
                            && !services.contains_key(&(next.address, next.transport))
                    }) {
                        last = next.address.port();
                    }
                }
                let severity = match (state, port.transport) {
                    (PortState::Open, TransportProtocol::Tcp) => {
                        databases.get(&port.address).copied()
                    }
                    _ => None,
                };
                if let Some(level) = severity {
                    let _ = write!(detail, "  ·  {level:?}: common database port");
                }
                let transport = port.transport.as_str();
                let label = if first == last {
                    format!("{first}/{transport}")
                } else {
                    format!("{first}–{last}/{transport}")
                };
                entries.push(PortProjection {
                    label,
                    detail,
                    state,
                    severity,
                });
            }
        }
        HostPorts {
            ip: host.ip,
            summary: port_summary(host.ports.iter()),
            entries,
        }
    })
}

pub(crate) fn lifecycle(report: &ScanReport) -> LifecycleProjection {
    LifecycleProjection {
        status: match report.status {
            ScanStatus::NotStarted => "not_started",
            ScanStatus::Completed => "completed",
            ScanStatus::Partial => "partial",
            ScanStatus::Interrupted => "interrupted",
            ScanStatus::Failed => "failed",
        },
        successful: report.status == ScanStatus::Completed,
        partial: report.status == ScanStatus::Partial,
        errors: report.errors.len(),
        score_incomplete: report
            .exposure_score
            .as_ref()
            .is_some_and(|score| score.incomplete),
    }
}

impl<'a> From<&'a SshAlgorithmSelections> for PartialSshAlgorithmSelectionsRef<'a> {
    fn from(value: &'a SshAlgorithmSelections) -> Self {
        Self {
            kex: Some(&value.kex),
            host_key: Some(&value.host_key),
            cipher_c2s: Some(&value.cipher_c2s),
            cipher_s2c: Some(&value.cipher_s2c),
            mac_c2s: Some(&value.mac_c2s),
            mac_s2c: Some(&value.mac_s2c),
        }
    }
}

impl<'a> From<&'a PartialSshAlgorithmSelections> for PartialSshAlgorithmSelectionsRef<'a> {
    fn from(value: &'a PartialSshAlgorithmSelections) -> Self {
        Self {
            kex: value.kex.as_deref(),
            host_key: value.host_key.as_deref(),
            cipher_c2s: value.cipher_c2s.as_deref(),
            cipher_s2c: value.cipher_s2c.as_deref(),
            mac_c2s: value.mac_c2s.as_deref(),
            mac_s2c: value.mac_s2c.as_deref(),
        }
    }
}

pub(crate) fn ssh(service: &ServiceObservation) -> Option<SshProjection<'_>> {
    let posture = service.ssh.as_ref()?;
    let (status, selections, reason) = match &posture.outcome {
        SshPostureOutcome::Complete { selections } => ("complete", selections.into(), None),
        SshPostureOutcome::Partial { selections, reason } => {
            ("partial", selections.into(), Some(reason.as_str()))
        }
        SshPostureOutcome::Indeterminate { reason } => (
            "indeterminate",
            PartialSshAlgorithmSelectionsRef::default(),
            Some(reason.as_str()),
        ),
    };
    Some(SshProjection {
        protocol: posture
            .identification
            .as_ref()
            .map(|identification| identification.protocol.as_str()),
        software: posture
            .identification
            .as_ref()
            .map(|identification| identification.software.as_str()),
        status,
        selections,
        reason,
    })
}
