//! Passive domain registration via the IANA DNS bootstrap and DENIC. No referrals.

use std::time::Duration;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    MAX_BOOTSTRAP_STRING_BYTES, MAX_RDAP_RESPONSE_BYTES, MAX_RDAP_STATUSES, PinnedClients,
    RdapBootstrap, get_bounded, rdap_fetch_reason, validate_json_depth,
};

const IANA_DNS_BOOTSTRAP: &str = "https://data.iana.org/rdap/dns.json";
// DENIC publishes its pilot separately from the IANA DNS bootstrap.
// https://www.denic.de/en/services/whois-service/rdap-service/
const DENIC_RDAP: &str = "https://rdap.denic.de/";

/// Administrative metadata from the registry for the registrable domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRegistration {
    pub domain: String,
    pub registry: String,
    pub registrar: Option<String>,
    pub registered: Option<String>,
    pub updated: Option<String>,
    pub expires: Option<String>,
    pub status: Vec<String>,
    pub nameservers: Vec<String>,
    pub delegation_signed: Option<bool>,
}

fn registrable(hostname: &str) -> Option<&str> {
    let domain = psl::domain(hostname.as_bytes())?;
    if domain.suffix().typ() != Some(psl::Type::Icann) {
        return None;
    }
    std::str::from_utf8(domain.as_bytes()).ok()
}

pub(crate) async fn lookup_registration(
    hostname: &str,
    timeout: Duration,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Option<DomainRegistration>, &'static str> {
    let Some(domain) = registrable(hostname) else {
        return Ok(None);
    };
    let bootstrap = Url::parse(IANA_DNS_BOOTSTRAP).map_err(|_| "invalid IANA endpoint")?;
    let mut clients = PinnedClients::new(timeout);
    let bytes = fetch(&mut clients, bootstrap, timeout, deadline, cancellation).await?;
    let url = domain_url(&bytes, domain)?;
    let registry = url.host_str().ok_or("missing RDAP registry")?.to_owned();
    let bytes = fetch(&mut clients, url, timeout, deadline, cancellation).await?;
    parse_domain(&bytes, domain, registry).map(Some)
}

async fn fetch(
    clients: &mut PinnedClients,
    url: Url,
    timeout: Duration,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Vec<u8>, &'static str> {
    let client = clients
        .client_for(&url, deadline, cancellation)
        .await
        .map_err(rdap_fetch_reason)?;
    let body = get_bounded(
        &client,
        url,
        MAX_RDAP_RESPONSE_BYTES,
        timeout,
        deadline,
        cancellation,
    )
    .await
    .map_err(rdap_fetch_reason)?;
    validate_json_depth(&body).map_err(|()| "RDAP response exceeded nesting limit")?;
    Ok(body)
}

fn domain_url(body: &[u8], domain: &str) -> Result<Url, &'static str> {
    let bootstrap: RdapBootstrap =
        serde_json::from_slice(body).map_err(|_| "invalid IANA DNS bootstrap")?;
    let (_, tld) = domain.rsplit_once('.').ok_or("missing top-level domain")?;
    let mut base = bootstrap
        .services
        .into_iter()
        .filter(|(zones, _)| zones.iter().any(|zone| zone.eq_ignore_ascii_case(tld)))
        .flat_map(|(_, urls)| urls)
        .filter(|url| url.len() <= MAX_BOOTSTRAP_STRING_BYTES)
        .filter_map(|url| Url::parse(&url).ok())
        .find(|url| {
            url.scheme() == "https"
                && url.domain().is_some()
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .or_else(|| {
            if tld.eq_ignore_ascii_case("de") {
                Url::parse(DENIC_RDAP).ok()
            } else {
                None
            }
        })
        .ok_or("no HTTPS RDAP service listed by IANA for this domain")?;
    base.path_segments_mut()
        .map_err(|()| "invalid registry path")?
        .pop_if_empty()
        .push("domain")
        .push(domain);
    Ok(base)
}

fn parse_domain(
    body: &[u8],
    domain: &str,
    registry: String,
) -> Result<DomainRegistration, &'static str> {
    let data: Value = serde_json::from_slice(body).map_err(|_| "invalid domain RDAP response")?;
    if data["objectClassName"] != "domain"
        || !data["ldhName"]
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(domain))
    {
        return Err("RDAP response did not match the requested domain");
    }
    let event = |action: &str| {
        data["events"]
            .as_array()?
            .iter()
            .find(|item| item["eventAction"] == action)
            .and_then(|item| text(&item["eventDate"]))
    };
    let registrar = data["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entity| {
            entity["roles"]
                .as_array()
                .is_some_and(|roles| roles.iter().any(|role| role == "registrar"))
        })
        .find_map(|entity| {
            entity["vcardArray"][1]
                .as_array()?
                .iter()
                .find(|field| field[0] == "fn")
                .and_then(|field| text(&field[3]))
        });
    let mut nameservers = data["nameservers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|ns| text(&ns["ldhName"]))
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .take(32)
        .collect::<Vec<_>>();
    nameservers.sort();
    nameservers.dedup();
    Ok(DomainRegistration {
        domain: domain.to_owned(),
        registry,
        registrar,
        registered: event("registration"),
        updated: event("last changed"),
        expires: event("expiration"),
        status: data["status"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(text)
            .take(MAX_RDAP_STATUSES)
            .collect(),
        nameservers,
        delegation_signed: data["secureDNS"]["delegationSigned"].as_bool(),
    })
}

fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|text| !text.is_empty() && text.len() <= 256 && !text.chars().any(char::is_control))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::{domain_url, parse_domain, registrable};

    #[test]
    fn only_a_public_registrable_name_goes_to_the_registry() {
        assert_eq!(registrable("mail.example.co.uk"), Some("example.co.uk"));
        assert_eq!(registrable("localhost"), None);
        assert_eq!(registrable("secret.internal"), None);
        assert_eq!(registrable("example.test"), None);
        assert_eq!(registrable("co.uk"), None);
    }

    #[test]
    fn only_use_the_matching_https_registry_base() {
        let body = br#"{"services":[
            [["net"],["https://wrong.test/"]],
            [["com"],["http://wrong.test/","https://user@wrong.test/","https://wrong.test:1234/","https://rdap.test/v1"]]
        ]}"#;
        assert_eq!(
            domain_url(body, "example.com").expect("registry").as_str(),
            "https://rdap.test/v1/domain/example.com"
        );
        assert!(domain_url(body, "example.org").is_err());
    }

    #[test]
    fn denic_fills_only_the_missing_de_bootstrap_entry() {
        let body = br#"{"services":[]}"#;
        assert_eq!(
            domain_url(body, "example.de").unwrap().as_str(),
            "https://rdap.denic.de/domain/example.de"
        );
        assert!(domain_url(body, "example.dev").is_err());
        let body = br#"{"services":[[["de"],["https://registry.test/"]]]}"#;
        assert_eq!(
            domain_url(body, "example.de").unwrap().host_str(),
            Some("registry.test")
        );
        let body = br#"{"objectClassName":"domain","ldhName":"example.de",
            "nameservers":[{"ldhName":"NS1.EXAMPLE.DE."},{"ldhName":"ns1.example.de"}],
            "events":[{"eventAction":"last changed","eventDate":"2026-08-01T10:00:00+02:00"}]}"#;
        let data = parse_domain(body, "example.de", "rdap.denic.de".into()).unwrap();
        assert_eq!(data.nameservers, ["ns1.example.de"]);
        assert_eq!(data.updated.as_deref(), Some("2026-08-01T10:00:00+02:00"));
        assert!(data.expires.is_none() && data.registrar.is_none());
    }

    #[test]
    fn reject_other_domains_and_drop_personal_contacts_and_referrals() {
        let body = br#"{"objectClassName":"domain","ldhName":"EXAMPLE.COM",
            "entities":[
                {"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Personal name"]]]},
                {"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Registrar Inc."]]]}
            ],"links":[{"href":"https://unrelated.test/"}],
            "nameservers":[{"ldhName":"ns.example.com"}],
            "secureDNS":{"delegationSigned":true},
            "events":[{"eventAction":"registration","eventDate":"2001-02-03"}]}"#;
        assert!(parse_domain(body, "other.com", "rdap.test".into()).is_err());
        let data = parse_domain(body, "example.com", "rdap.test".into()).expect("valid RDAP");
        assert_eq!(data.registrar.as_deref(), Some("Registrar Inc."));
        assert_eq!(data.registered.as_deref(), Some("2001-02-03"));
        assert_eq!(data.delegation_signed, Some(true));
        let output = serde_json::to_string(&data).expect("json");
        assert!(!output.contains("Personal") && !output.contains("unrelated"));
    }
}
