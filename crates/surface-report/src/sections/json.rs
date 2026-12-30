use std::collections::BTreeMap;

use serde::Serialize;
use surface_core::{
    BgpRouteObservation, DkimObservation, DnsObservation, DnsRecord, DomainRegistration, Finding,
    HostObservation, HttpObservation, MailObservation, NetworkRegistrationObservation,
    NormalizedTarget, PageMetadata, ResolvedHost, ScanError, ScanReport, ScanStatus,
    ServiceObservation, SkippedCheck, TlsObservation, WebTechnologies,
};

use super::ReportSection;

#[derive(Serialize)]
struct Section<'a> {
    // Keep the selected tab's data on the first screen, ahead of shared metadata.
    #[serde(flatten)]
    data: Data<'a>,
    target: &'a NormalizedTarget,
    status: ScanStatus,
    errors: &'a [ScanError],
    skipped_checks: &'a [SkippedCheck],
}

#[derive(Serialize)]
#[serde(untagged)]
enum Data<'a> {
    Whois {
        domain_registration: Option<&'a DomainRegistration>,
    },
    Dns {
        dns: Option<&'a DnsObservation>,
    },
    Mail {
        mx: Vec<&'a DnsRecord>,
        mail: Option<&'a MailObservation>,
        dkim: &'a [DkimObservation],
        source_errors: &'a [String],
    },
    Tls {
        tls: &'a [TlsObservation],
    },
    Http {
        http: &'a [HttpObservation],
    },
    Seo {
        seo: Vec<SearchSignals<'a>>,
    },
    Stack {
        stack: Vec<WebStack<'a>>,
        services: &'a [ServiceObservation],
    },
    Ip {
        resolved_hosts: &'a [ResolvedHost],
        network_registrations: &'a [NetworkRegistrationObservation],
        bgp_routes: &'a [BgpRouteObservation],
        source_errors: &'a [String],
    },
    Ports {
        hosts: &'a [HostObservation],
    },
    Findings {
        findings: &'a [Finding],
    },
}

#[derive(Serialize)]
struct SearchSignals<'a> {
    url: &'a str,
    status: Option<u16>,
    title: Option<&'a str>,
    page: Option<&'a PageMetadata>,
    robots_directive: Option<&'a str>,
    language: Option<&'a str>,
    content_type: Option<&'a str>,
    encoding: Option<&'a str>,
    cache_control: Option<&'a str>,
    body_bytes: usize,
    body_truncated: bool,
    path_statuses: &'a BTreeMap<String, u16>,
    robots_txt_non_404: Option<bool>,
    sitemap_xml_non_404: Option<bool>,
    security_txt_non_404: Option<bool>,
    error: Option<&'a str>,
}

#[derive(Serialize)]
struct WebStack<'a> {
    url: &'a str,
    status: Option<u16>,
    body_truncated: bool,
    http_version: Option<&'a str>,
    server: Option<&'a str>,
    powered_by: Option<&'a str>,
    generator: Option<&'a str>,
    #[serde(skip_serializing_if = "WebTechnologies::is_empty")]
    technologies: &'a WebTechnologies,
    error: Option<&'a str>,
}

impl ReportSection {
    /// Returns pretty JSON for this section. Only `Overview` is a complete, reloadable report.
    ///
    /// # Errors
    ///
    /// Returns the serialization error if a field cannot be encoded.
    pub fn json(self, report: &ScanReport) -> Result<String, serde_json::Error> {
        let dns = report.dns.as_ref();
        let info = report.intelligence.as_ref();
        let source_errors = info.map_or(&[][..], |info| &info.errors);
        let data = match self {
            Self::Overview => return crate::render_json(report),
            Self::Whois => Data::Whois {
                domain_registration: info.and_then(|info| info.domain_registration.as_ref()),
            },
            Self::Dns => Data::Dns { dns },
            Self::Mail => Data::Mail {
                mx: dns
                    .into_iter()
                    .flat_map(|dns| &dns.records)
                    .filter(|record| matches!(record, DnsRecord::Mx { .. }))
                    .collect(),
                mail: dns.map(|dns| &dns.mail),
                dkim: info.map_or(&[], |info| &info.dkim),
                source_errors,
            },
            Self::Tls => Data::Tls { tls: &report.tls },
            Self::Http => Data::Http { http: &report.http },
            Self::Seo => Data::Seo {
                seo: report
                    .http
                    .iter()
                    .map(|page| SearchSignals {
                        url: page.effective_url(),
                        status: page.status,
                        title: page.title.as_deref(),
                        page: page.page.as_ref(),
                        robots_directive: page.headers.get("x-robots-tag").map(String::as_str),
                        language: page.headers.get("content-language").map(String::as_str),
                        content_type: page.headers.get("content-type").map(String::as_str),
                        encoding: page.headers.get("content-encoding").map(String::as_str),
                        cache_control: page.headers.get("cache-control").map(String::as_str),
                        body_bytes: page.body_bytes,
                        body_truncated: page.body_truncated,
                        path_statuses: &page.path_statuses,
                        robots_txt_non_404: page.robots_txt,
                        sitemap_xml_non_404: page.sitemap_xml,
                        security_txt_non_404: page.security_txt,
                        error: page.error.as_deref(),
                    })
                    .collect(),
            },
            Self::Stack => Data::Stack {
                stack: report
                    .http
                    .iter()
                    .map(|page| WebStack {
                        url: page.effective_url(),
                        status: page.status,
                        body_truncated: page.body_truncated,
                        http_version: page.version.as_deref(),
                        server: page.headers.get("server").map(String::as_str),
                        powered_by: page.headers.get("x-powered-by").map(String::as_str),
                        generator: page
                            .page
                            .as_ref()
                            .and_then(|meta| meta.generator.as_deref()),
                        technologies: &page.technologies,
                        error: page.error.as_deref(),
                    })
                    .collect(),
                services: &report.services,
            },
            Self::Ip => Data::Ip {
                resolved_hosts: dns.map_or(&[], |dns| &dns.resolved_hosts),
                network_registrations: info.map_or(&[], |info| &info.network_registrations),
                bgp_routes: info.map_or(&[], |info| &info.bgp_routes),
                source_errors,
            },
            Self::Ports => Data::Ports {
                hosts: &report.hosts,
            },
            Self::Findings => Data::Findings {
                findings: &report.findings,
            },
        };
        serde_json::to_string_pretty(&Section {
            data,
            target: &report.target,
            status: report.status,
            errors: &report.errors,
            skipped_checks: &report.skipped_checks,
        })
    }
}
