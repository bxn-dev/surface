use reqwest::header::HeaderMap;

use super::WebTechnologies;
use crate::http::{CookieObservation, MAX_HEADER_BYTES};

impl WebTechnologies {
    pub(in crate::http) fn from_response(
        headers: &HeaderMap,
        cookies: &[CookieObservation],
    ) -> Self {
        let mut tech = Self::default();
        for (header, provider) in [
            ("cf-ray", "Cloudflare"),
            ("x-fastly-request-id", "Fastly"),
            ("x-amz-cf-id", "Amazon CloudFront"),
            ("x-amz-cf-pop", "Amazon CloudFront"),
            ("x-vercel-id", "Vercel"),
            ("x-nf-request-id", "Netlify"),
            ("x-kinsta-cache", "Kinsta"),
            ("x-pantheon-styx-hostname", "Pantheon"),
            ("x-github-request-id", "GitHub Pages"),
            ("fly-request-id", "Fly.io"),
            ("x-azure-ref", "Azure Front Door"),
        ] {
            if headers.get(header).is_some_and(|value| !value.is_empty()) {
                tech.infrastructure.insert(provider.to_owned());
            }
        }
        if headers.contains_key("x-drupal-cache") || headers.contains_key("x-drupal-dynamic-cache")
        {
            tech.cms.insert("Drupal".to_owned());
        }
        if headers.contains_key("x-aspnet-version") || headers.contains_key("x-aspnetmvc-version") {
            tech.framework("ASP.NET");
        }
        if headers.contains_key("x-nextjs-cache") || headers.contains_key("x-nextjs-prerender") {
            tech.framework("Next.js");
        }
        for (key, value) in headers {
            let Ok(value) = value.to_str() else { continue };
            if value.len() > MAX_HEADER_BYTES {
                continue;
            }
            match key.as_str() {
                "server" | "x-powered-by" => {
                    for product in value.split(',') {
                        tech.product(product.trim());
                    }
                }
                "content-type" => {
                    let mime = value.split(';').next().unwrap_or_default().trim();
                    match mime.to_ascii_lowercase().as_str() {
                        "text/html" | "application/xhtml+xml" => tech.format("HTML"),
                        "text/javascript" | "application/javascript" => tech.format("JavaScript"),
                        "application/wasm" => tech.format("WebAssembly"),
                        "text/css" => tech.format("CSS"),
                        _ => {}
                    }
                }
                "x-generator" => tech.generator(value.trim()),
                "link" if value.contains("rel=\"https://api.w.org/\"") => {
                    tech.cms.insert("WordPress".to_owned());
                }
                _ => {}
            }
        }
        for cookie in cookies {
            match cookie.name.to_ascii_lowercase().as_str() {
                "laravel_session" | "laravel-session" => tech.framework("Laravel"),
                "phpsessid" => tech.runtime("PHP"),
                "jsessionid" => tech.runtime("Java"),
                "asp.net_sessionid" => tech.framework("ASP.NET"),
                name if name.starts_with(".aspnetcore.") => tech.framework("ASP.NET Core"),
                name if name.starts_with("wordpress_logged_in_") => {
                    tech.cms.insert("WordPress".to_owned());
                }
                _ => {}
            }
        }
        tech
    }

    fn product(&mut self, value: &str) {
        let value = value.to_ascii_lowercase();
        let provider = match value.split('/').next().unwrap_or_default() {
            "cloudflare" => "Cloudflare",
            "netlify" => "Netlify",
            "vercel" => "Vercel",
            "github.com" | "github pages" => "GitHub Pages",
            "wp engine" => "WP Engine",
            "php" => return self.runtime("PHP"),
            "node.js" | "node" => return self.runtime("Node.js"),
            "gunicorn" | "uvicorn" | "werkzeug" => return self.runtime("Python"),
            "kestrel" | "asp.net core" => return self.framework("ASP.NET Core"),
            "asp.net" => return self.framework("ASP.NET"),
            "express" => return self.framework("Express"),
            "nestjs" => return self.framework("NestJS"),
            "next.js" => return self.framework("Next.js"),
            "nuxt" | "nuxt.js" => return self.framework("Nuxt"),
            "laravel" => return self.framework("Laravel"),
            "symfony" => return self.framework("Symfony"),
            "fastapi" => return self.framework("FastAPI"),
            "flask" => return self.framework("Flask"),
            "django" => return self.framework("Django"),
            "ruby on rails" => return self.framework("Ruby on Rails"),
            "spring boot" => return self.framework("Spring Boot"),
            _ => return,
        };
        self.infrastructure.insert(provider.to_owned());
    }
}
