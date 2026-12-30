//! Bounded HTTP endpoint inspection without crawling.

mod page;
mod stack;

pub use page::PageMetadata;
pub use stack::WebTechnologies;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use futures::{StreamExt, stream};
use reqwest::header::{HeaderMap, LOCATION, SET_COOKIE};
use reqwest::{Client, StatusCode, Url, redirect};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::{NormalizedTarget, ServiceKind, ServiceObservation};

// Rust guideline compliant 2026-02-21

const MAX_BODY_BYTES: usize = 131_072;
const MAX_COOKIES: usize = 64;
const MAX_HEADER_BYTES: usize = 4_096;
const MAX_REDIRECTS: usize = 5;
const USER_AGENT: &str = concat!(
    "Surface/",
    env!("CARGO_PKG_VERSION"),
    " (+authorized-security-assessment)"
);
const SELECTED_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "x-frame-options",
    "server",
    "x-powered-by",
    "content-type",
    "content-encoding",
    "content-language",
    "cache-control",
    "x-robots-tag",
];

/// Parsed security-relevant cookie attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieObservation {
    /// Cookie name only; values are intentionally omitted.
    pub name: String,
    /// Secure transport requirement.
    pub secure: bool,
    /// Script-access restriction.
    pub http_only: bool,
    /// `SameSite` attribute when present.
    pub same_site: Option<String>,
    /// Domain attribute when present.
    pub domain: Option<String>,
    /// Path attribute when present.
    pub path: Option<String>,
}

/// One observed HTTP redirect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectObservation {
    /// Source URL.
    pub from: String,
    /// Response status.
    pub status: u16,
    /// Absolute destination URL.
    pub to: String,
}

/// Bounded HTTP endpoint evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpObservation {
    /// Connected socket address.
    pub address: SocketAddr,
    /// Initial URL.
    pub url: String,
    /// Final same-host URL.
    pub final_url: Option<String>,
    /// Final status code.
    pub status: Option<u16>,
    /// HTTP protocol version.
    pub version: Option<String>,
    /// Request latency in milliseconds.
    pub latency_ms: Option<u64>,
    /// Redirect chain, capped at five hops.
    pub redirects: Vec<RedirectObservation>,
    /// Selected capped response headers.
    pub headers: BTreeMap<String, String>,
    /// Cookies without values.
    pub cookies: Vec<CookieObservation>,
    /// Safely extracted page title.
    pub title: Option<String>,
    /// Metadata observed in the bounded HTML sample, not the response body itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageMetadata>,
    /// Technologies identified in this response, grouped by role.
    #[serde(default, skip_serializing_if = "WebTechnologies::is_empty")]
    pub technologies: WebTechnologies,
    /// Number of retained response-body bytes.
    pub body_bytes: usize,
    /// Whether the body exceeded the retention limit.
    pub body_truncated: bool,
    /// Observed HEAD status codes for the three standard paths, without following redirects.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_statuses: BTreeMap<String, u16>,
    /// Whether `/robots.txt` returned a non-404 response, not proof of presence.
    pub robots_txt: Option<bool>,
    /// Whether `/.well-known/security.txt` returned a non-404 response.
    pub security_txt: Option<bool>,
    /// Whether `/sitemap.xml` returned a non-404 response.
    pub sitemap_xml: Option<bool>,
    /// Concise request error.
    pub error: Option<String>,
}

/// Security state of the final observed HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HstsState {
    /// The final response was HTTPS and included HSTS.
    Present,
    /// The final response was HTTPS but omitted HSTS.
    Missing,
    /// The final response was not HTTPS.
    NotApplicable,
}

impl HttpObservation {
    /// Returns the final observed URL, falling back to the initial URL.
    #[must_use]
    pub fn effective_url(&self) -> &str {
        self.final_url.as_deref().unwrap_or(&self.url)
    }

    /// Interprets HSTS against the final observed response.
    #[must_use]
    pub fn hsts_state(&self) -> HstsState {
        if !self.effective_url().starts_with("https://") {
            HstsState::NotApplicable
        } else if self.headers.contains_key("strict-transport-security") {
            HstsState::Present
        } else {
            HstsState::Missing
        }
    }
}

/// Inspects discovered HTTP candidates with bounded concurrency.
#[must_use]
pub async fn analyze_http(
    target: &NormalizedTarget,
    services: &[ServiceObservation],
    concurrency: usize,
    request_timeout: Duration,
    cancellation: &CancellationToken,
) -> Vec<HttpObservation> {
    let candidates = services.iter().filter(|service| {
        service.transport == crate::TransportProtocol::Tcp
            && (matches!(service.service, ServiceKind::Http | ServiceKind::Https)
                || matches!(service.address.port(), 80 | 443 | 8000 | 8080 | 8443))
    });
    let mut observations = stream::iter(candidates)
        .map(|service| inspect(target, service, request_timeout, cancellation.clone()))
        .buffer_unordered(concurrency.clamp(1, 16))
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    observations.sort_by_key(|observation| observation.address);
    observations
}

async fn inspect(
    target: &NormalizedTarget,
    service: &ServiceObservation,
    request_timeout: Duration,
    cancellation: CancellationToken,
) -> Option<HttpObservation> {
    let scheme =
        if service.service == ServiceKind::Https || matches!(service.address.port(), 443 | 8443) {
            "https"
        } else {
            "http"
        };
    let mut observation = None;
    tokio::select! {
        biased;
        () = cancellation.cancelled() => {}
        () = inspect_endpoint(target, service.address, scheme, request_timeout, &mut observation) => {}
    }
    observation
}

pub(crate) async fn inspect_endpoint(
    target: &NormalizedTarget,
    address: SocketAddr,
    scheme: &str,
    request_timeout: Duration,
    result: &mut Option<HttpObservation>,
) {
    let hostname = target.hostname.as_deref().unwrap_or_else(|| {
        if address.is_ipv6() {
            "[::1]"
        } else {
            "127.0.0.1"
        }
    });
    let path = target.initial_path.as_deref().unwrap_or("/");
    let url_text = format!("{scheme}://{}:{}{path}", url_host(hostname), address.port());
    let Ok(initial_url) = Url::parse(&url_text) else {
        *result = Some(error_observation(
            address,
            url_text,
            "could not construct endpoint URL",
        ));
        return;
    };
    let mut builder = Client::builder()
        .no_proxy()
        .user_agent(USER_AGENT)
        .http2_max_header_list_size(64 * 1024)
        .timeout(request_timeout)
        .redirect(redirect::Policy::none());
    if target.explicit_ip.is_none() {
        builder = builder.resolve(hostname, address);
    }
    let Ok(client) = builder.build() else {
        *result = Some(error_observation(
            address,
            url_text,
            "could not initialize HTTP client",
        ));
        return;
    };

    let Some(response) = get_page(&client, &initial_url, address, result).await else {
        return;
    };
    if let Some(observation) = result {
        read_body(response, observation, initial_url.domain()).await;
        for (path, non_404) in [
            ("/robots.txt", &mut observation.robots_txt),
            ("/.well-known/security.txt", &mut observation.security_txt),
            ("/sitemap.xml", &mut observation.sitemap_xml),
        ] {
            if let Some(status) = check_path(&client, &initial_url, path).await {
                observation
                    .path_statuses
                    .insert(path.to_owned(), status.as_u16());
                *non_404 = Some(status != StatusCode::NOT_FOUND);
            }
        }
    }
}

async fn get_page(
    client: &Client,
    initial_url: &Url,
    address: SocketAddr,
    result: &mut Option<HttpObservation>,
) -> Option<reqwest::Response> {
    let started = Instant::now();
    let mut current = initial_url.clone();
    loop {
        let response = match client.get(current.clone()).send().await {
            Ok(response) => response,
            Err(error) => {
                let message = error.to_string();
                if let Some(previous) = result {
                    previous.error = Some(sanitize(&message));
                } else {
                    *result = Some(error_observation(
                        address,
                        initial_url.to_string(),
                        &message,
                    ));
                }
                return None;
            }
        };
        // Keep the last received response if the next hop, body or path check stalls.
        let redirects = result
            .take()
            .map_or_else(Vec::new, |previous| previous.redirects);
        let cookies = parse_cookies(response.headers());
        let observation = result.insert(HttpObservation {
            address,
            url: initial_url.to_string(),
            final_url: Some(current.to_string()),
            status: Some(response.status().as_u16()),
            version: Some(format!("{:?}", response.version())),
            latency_ms: u64::try_from(started.elapsed().as_millis()).ok(),
            redirects,
            headers: selected_headers(response.headers()),
            technologies: WebTechnologies::from_response(response.headers(), &cookies),
            cookies,
            title: None,
            page: None,
            body_bytes: 0,
            body_truncated: true,
            path_statuses: BTreeMap::new(),
            robots_txt: None,
            security_txt: None,
            sitemap_xml: None,
            error: None,
        });
        if !response.status().is_redirection() || observation.redirects.len() >= MAX_REDIRECTS {
            return Some(response);
        }
        let Some(next) = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|location| current.join(location).ok())
            .filter(|url| url.username().is_empty() && url.password().is_none())
        else {
            return Some(response);
        };
        observation.redirects.push(RedirectObservation {
            from: current.to_string(),
            status: response.status().as_u16(),
            to: next.to_string(),
        });
        if !same_origin(initial_url, &next) {
            return Some(response);
        }
        current = next;
    }
}

async fn read_body(
    response: reqwest::Response,
    observation: &mut HttpObservation,
    domain: Option<&str>,
) {
    let mut body = Vec::new();
    let mut truncated = false;
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let Ok(chunk) = chunk else {
            truncated = true;
            observation.error = Some("HTTP body transfer incomplete".to_owned());
            break;
        };
        let remaining = MAX_BODY_BYTES.saturating_sub(body.len());
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
        observation.body_bytes = body.len();
    }
    let media_type = observation
        .headers
        .get("content-type")
        .map(|value| value.split(';').next().unwrap_or_default().trim());
    if media_type.is_none_or(|mime| {
        mime.eq_ignore_ascii_case("text/html") || mime.eq_ignore_ascii_case("application/xhtml+xml")
    }) && observation
        .headers
        .get("content-encoding")
        .is_none_or(|value| value.eq_ignore_ascii_case("identity"))
    {
        (observation.title, observation.page) =
            page::parse(&body, &mut observation.technologies, domain);
    }
    observation.body_bytes = body.len();
    observation.body_truncated = truncated;
}

async fn check_path(client: &Client, base: &Url, path: &str) -> Option<StatusCode> {
    let mut url = base.clone();
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Some(client.head(url).send().await.ok()?.status())
}

fn selected_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    SELECTED_HEADERS
        .iter()
        .filter_map(|name| {
            headers
                .get(*name)
                .and_then(|value| value.to_str().ok())
                .map(|value| ((*name).to_owned(), cap(value, MAX_HEADER_BYTES)))
        })
        .collect()
}

fn parse_cookies(headers: &HeaderMap) -> Vec<CookieObservation> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(parse_cookie)
        .take(MAX_COOKIES)
        .collect()
}

fn parse_cookie(value: &str) -> Option<CookieObservation> {
    let mut parts = value.split(';').map(str::trim);
    let name = parts.next()?.split_once('=')?.0.trim();
    if name.is_empty() {
        return None;
    }
    let mut cookie = CookieObservation {
        name: cap(name, 256),
        secure: false,
        http_only: false,
        same_site: None,
        domain: None,
        path: None,
    };
    for attribute in parts {
        let (name, value) = attribute.split_once('=').unwrap_or((attribute, ""));
        match name.to_ascii_lowercase().as_str() {
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "samesite" => cookie.same_site = Some(cap(value, 64)),
            "domain" => cookie.domain = Some(cap(value, 256)),
            "path" => cookie.path = Some(cap(value, 256)),
            _ => {}
        }
    }
    Some(cookie)
}

fn same_origin(initial: &Url, next: &Url) -> bool {
    initial.scheme() == next.scheme()
        && initial.host_str() == next.host_str()
        && initial.port_or_known_default() == next.port_or_known_default()
}

fn url_host(hostname: &str) -> String {
    if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]")
    } else {
        hostname.to_owned()
    }
}

fn error_observation(address: SocketAddr, url: String, message: &str) -> HttpObservation {
    HttpObservation {
        address,
        url,
        final_url: None,
        status: None,
        version: None,
        latency_ms: None,
        redirects: Vec::new(),
        headers: BTreeMap::new(),
        cookies: Vec::new(),
        title: None,
        page: None,
        technologies: WebTechnologies::default(),
        body_bytes: 0,
        body_truncated: false,
        path_statuses: BTreeMap::new(),
        robots_txt: None,
        security_txt: None,
        sitemap_xml: None,
        error: Some(sanitize(message)),
    }
}

fn cap(value: &str, max: usize) -> String {
    value
        .chars()
        .take(max)
        .filter(|character| !character.is_control())
        .collect()
}

fn sanitize(value: &str) -> String {
    cap(value, 512)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::{analyze_http, parse_cookie, same_origin};
    use crate::{DetectionConfidence, ServiceKind, ServiceObservation, normalize_target};

    #[test]
    fn parses_cookie_flags_without_retaining_values() {
        let cookie = parse_cookie("session=secret; Secure; HttpOnly; SameSite=Lax; Path=/")
            .unwrap_or_else(|| panic!("cookie should parse"));
        assert_eq!(cookie.name, "session");
        assert!(cookie.secure && cookie.http_only);
        assert_eq!(cookie.same_site.as_deref(), Some("Lax"));
    }

    #[test]
    fn redirects_cannot_expand_endpoint_scope() {
        let initial =
            reqwest::Url::parse("http://127.0.0.1:8080/").unwrap_or_else(|error| panic!("{error}"));
        let other_port =
            reqwest::Url::parse("http://127.0.0.1:9090/").unwrap_or_else(|error| panic!("{error}"));
        let https = reqwest::Url::parse("https://127.0.0.1:8080/")
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(!same_origin(&initial, &other_port));
        assert!(!same_origin(&initial, &https));
    }

    #[tokio::test]
    async fn inspects_local_http_with_bounded_metadata() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let address = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("{error}"));
        let server = tokio::spawn(async move {
            for path in [
                "/",
                "/robots.txt",
                "/.well-known/security.txt",
                "/sitemap.xml",
            ] {
                let (mut stream, _) = listener
                    .accept()
                    .await
                    .unwrap_or_else(|error| panic!("{error}"));
                let mut request = [0_u8; 2_048];
                let length = stream
                    .read(&mut request)
                    .await
                    .unwrap_or_else(|error| panic!("{error}"));
                let request = String::from_utf8_lossy(&request[..length]);
                let method = if path == "/" { "GET" } else { "HEAD" };
                assert!(request.starts_with(&format!("{method} {path} ")));
                let status = if request.contains("/.well-known/security.txt") {
                    "404 Not Found"
                } else if request.contains("/sitemap.xml") {
                    "405 Method Not Allowed"
                } else {
                    "200 OK"
                };
                let body = if request.starts_with("HEAD") {
                    ""
                } else {
                    concat!(
                        "<head><title>Local Fixture</title></head><body>",
                        "<script type=module src='/Header.astro_A1.js'></script>",
                        "<link rel=modulepreload href='/vendor-react-D8f3.js?v=1'>",
                        "<link rel=preload as=fetch href='/map.wasm'></body>"
                    )
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'none'\r\nSet-Cookie: laravel_session=secret; HttpOnly; SameSite=Lax\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .await
                    .unwrap_or_else(|error| panic!("{error}"));
            }
        });
        let target = normalize_target("localhost").unwrap_or_else(|error| panic!("{error}"));
        let service = ServiceObservation {
            transport: crate::TransportProtocol::Tcp,
            address,
            service: ServiceKind::Http,
            confidence: DetectionConfidence::High,
            banner: None,
            protocol_details: BTreeMap::new(),
            ssh: None,
        };
        let observations = analyze_http(
            &target,
            &[service],
            1,
            Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .await;
        server.await.unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(observations[0].status, Some(200));
        assert_eq!(observations[0].title.as_deref(), Some("Local Fixture"));
        assert_eq!(observations[0].security_txt, Some(false));
        assert_eq!(observations[0].path_statuses["/robots.txt"], 200);
        assert_eq!(
            observations[0].path_statuses["/.well-known/security.txt"],
            404
        );
        assert_eq!(observations[0].path_statuses["/sitemap.xml"], 405);
        assert_eq!(observations[0].sitemap_xml, Some(true));
        assert_eq!(observations[0].cookies[0].name, "laravel_session");
        let stack = &observations[0].technologies;
        assert_eq!(
            stack.frameworks,
            ["Astro", "Laravel", "React"].map(str::to_owned).into()
        );
        assert_eq!(
            stack.formats,
            ["HTML", "JavaScript", "WebAssembly"]
                .map(str::to_owned)
                .into()
        );
        assert_eq!(stack.runtimes, ["PHP".to_owned()].into());
    }

    #[tokio::test]
    async fn cancellation_aborts_in_progress_body_request() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let address = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("{error}"));
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            let mut request = [0_u8; 2_048];
            let _ = stream.read(&mut request).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let cancellation = CancellationToken::new();
        let trigger = cancellation.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            trigger.cancel();
        });
        let service = ServiceObservation {
            transport: crate::TransportProtocol::Tcp,
            address,
            service: ServiceKind::Http,
            confidence: DetectionConfidence::High,
            banner: None,
            protocol_details: BTreeMap::new(),
            ssh: None,
        };
        let observations = analyze_http(
            &normalize_target("localhost").unwrap_or_else(|error| panic!("{error}")),
            &[service],
            1,
            Duration::from_secs(10),
            &cancellation,
        )
        .await;
        server.abort();
        assert_eq!(observations, []);
    }
}
