use reqwest::header::HeaderMap;

use super::WebTechnologies;
use crate::http::{page, parse_cookies};

fn detect(html: &str) -> WebTechnologies {
    let mut tech = WebTechnologies::default();
    page::parse(html.as_bytes(), &mut tech, Some("www.cedar.test"));
    tech
}

#[test]
fn separates_document_formats_from_application_languages() {
    let html = detect(
        r#"<html><head><title>React and WebAssembly</title>
        <script type="application/ld+json">{"text":"WebAssembly.instantiate()"}</script>
        <script type="application/json" src="/react.js">{"cmd":"fetch('app.wasm')"}</script>
        <script type="text/plain">ReactDOM.createRoot()</script>
        <script>  </script></head><body>
        <template><script src="/_next/react.js"></script><div data-astro-cid-x></div></template>
        <textarea><script src="vue.js"></script></textarea>
        <a href="/blog/example.wasm">Rust with Topcoat</a><p>We moved from WordPress.</p>
        <div id="root" class="flex items-center">React</div></body></html>"#,
    );
    assert_eq!(html.formats, ["HTML".to_owned()].into());
    assert!(html.frameworks.is_empty());
    assert!(html.css.is_empty());
    assert!(html.cms.is_empty());
    assert!(html.runtimes.is_empty());
    let wasm = detect(
        r#"<link rel="preload" as="fetch" href="/assets/module.WASM?x=1">
        <style>body{display:grid}</style><script type=module src="client.js"></script>"#,
    );
    assert_eq!(
        wasm.formats,
        ["HTML", "CSS", "JavaScript", "WebAssembly"]
            .map(str::to_owned)
            .into()
    );
    assert!(wasm.runtimes.is_empty());
    assert!(wasm.frameworks.is_empty());
    for html in [
        "<script>WebAssembly.instantiateStreaming(fetch('/binary'))</script>",
        r#"<script type="module">await init("./app_bg.wasm#v1");</script>"#,
        r#"<script type="module">let url = new URL(`./math.wasm`,import.meta.url)</script>"#,
        r#"<link rel="preload" href="/binary" as=fetch type="application/wasm">"#,
    ] {
        let tech = detect(html);
        assert!(tech.formats.contains("WebAssembly"), "{html}");
        assert!(tech.runtimes.is_empty(), "{html}");
    }
}

#[test]
fn ignores_technology_names_inside_script_data_and_patterns() {
    let tech = detect(
        r#"<script>
        const title = "WebAssembly.compile React.createElement";
        const matcher = /React.createElement|WebAssembly.instantiate/gi;
        const escaped = /[a/b]\/Vue.createApp/;
        function search() { return /ReactDOM.render/.test(title); }
        // WebAssembly.instantiateStreaming(fetch("example.wasm"))
        /* import React from "react" */
        const ratio = count / 2;
        window.__NUXT__ = {};
        </script>"#,
    );
    assert_eq!(
        tech.formats,
        ["HTML", "JavaScript"].map(str::to_owned).into()
    );
    assert_eq!(
        tech.frameworks,
        ["Nuxt", "Vue.js"].map(str::to_owned).into()
    );
    assert!(
        detect("<script>const r = /[a/b]\\/Vue.createApp/;</script>")
            .frameworks
            .is_empty()
    );
}

#[test]
fn identifies_hydration_toolchains_without_guessing_from_wasm_alone() {
    for (html, framework, language, wasm) in [
        (
            r#"<script type=module src="/assets/topcoat-a1.js" data-topcoat-usize-bits="64"></script>"#,
            "Topcoat",
            "Rust",
            false,
        ),
        (
            r#"<button data-topcoat-on:click="1">Add</button>"#,
            "Topcoat",
            "Rust",
            false,
        ),
        ("<!--::topcoat::expr::0-->", "Topcoat", "Rust", false),
        ("<leptos-island></leptos-island>", "Leptos", "Rust", false),
        ("<div data-dioxus-id=0></div>", "Dioxus", "Rust", false),
        (
            r#"<script src="/_framework/blazor.webassembly.abcd.js"></script>"#,
            "Blazor",
            ".NET",
            true,
        ),
        (
            r#"<script src="/_framework/blazor.web.js"></script>"#,
            "Blazor",
            ".NET",
            false,
        ),
        (
            r#"<script src="/flutter_bootstrap.js"></script>"#,
            "Flutter",
            "Dart",
            false,
        ),
        (r#"<div wire:snapshot="{}"></div>"#, "Laravel", "PHP", false),
    ] {
        let tech = detect(html);
        assert!(tech.frameworks.contains(framework), "{html}");
        assert!(tech.runtimes.contains(language), "{html}");
        assert_eq!(tech.formats.contains("WebAssembly"), wasm, "{html}");
    }
    let css = detect(r#"<link rel="stylesheet" href="topcoat-mobile-light.min.css">"#);
    assert!(css.frameworks.is_empty());
    assert!(css.runtimes.is_empty());
    for (script, language) in [("wasm_exec.js", "Go"), ("wasm-bindgen.js", "Rust")] {
        let tech = detect(&format!("<script src='{script}'></script>"));
        assert!(tech.runtimes.contains(language));
        assert!(tech.formats.contains("WebAssembly"));
    }
}

#[test]
fn recognizes_wasm_bindgen_options_and_trunk_startup() {
    let tech = detect(
        r#"<script type="module">
        import init, * as bindings from './client.js';
        const wasm = await init({ module_or_path: "./client_bg.wasm?v=1" });
        window.dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail:{wasm}}));
        </script>"#,
    );
    assert!(tech.formats.contains("WebAssembly"));
    assert_eq!(
        tech.tooling,
        ["Trunk", "wasm-bindgen"].map(str::to_owned).into()
    );
    assert_eq!(tech.runtimes, ["Rust".to_owned()].into());
    assert!(tech.frameworks.is_empty());

    let tech = detect(
        r#"<script type=module>
        const sample = {module_or_path: "example.wasm"};
        init({ module_or_path: "example.json" });
        </script>"#,
    );
    assert!(!tech.formats.contains("WebAssembly"));
    assert!(tech.tooling.is_empty());
    assert!(tech.runtimes.is_empty());
}

#[test]
fn recognizes_frameworks_and_packages_in_the_document_body() {
    for (html, framework) in [
        ("<html data-astro-cid-qrxs>", "Astro"),
        ("<astro-island></astro-island>", "Astro"),
        ("<div data-reactroot></div>", "React"),
        ("<script src=/js/react.production.min.js></script>", "React"),
        (
            "<script type=module>import {createRoot} from 'react-dom/client';</script>",
            "React",
        ),
        (
            "<script id=__NEXT_DATA__ type=application/json>{}</script>",
            "Next.js",
        ),
        ("<script src=/_nuxt/app.js></script>", "Vue.js"),
        ("<main data-v-f3f3eg91 data-v-7f2ab306>", "Vue.js"),
        ("<app-root ng-version=21></app-root>", "Angular"),
        ("<main data-sveltekit-preload-data=hover>", "SvelteKit"),
        ("<div class=svelte-12f3b4>", "Svelte"),
        ("<div x-data='{}'>", "Alpine.js"),
        ("<div id=___gatsby>", "Gatsby"),
        (
            "<script type=module src='https://cdn.test/npm/preact@10/dist/index.js'></script>",
            "Preact",
        ),
        (
            "<script src='https://cdn.test/npm/vue/dist/vue.global.prod.js'></script>",
            "Vue.js",
        ),
    ] {
        let tech = detect(&format!("<head></head><body>{html}"));
        assert!(tech.frameworks.contains(framework), "{html}");
    }
    let tech = detect(
        r#"<script type="importmap">{"imports":{"preact/hooks":"https://esm.sh/preact/hooks"}}</script>"#,
    );
    assert!(tech.frameworks.contains("Preact"));
    assert!(!tech.formats.contains("JavaScript"));
    assert!(
        detect("<div data-v-user data-v-abcdefgh data-v-202609 data-version=2>")
            .frameworks
            .is_empty()
    );
    let tech = detect(
        r#"<script src="/jquery-3.7.1.min.js"></script><script src="/js/jquery.min.js?123"></script>
        <script src="/assets/three.module.js"></script><div hx-get="/api"></div>"#,
    );
    assert_eq!(
        tech.libraries,
        ["jQuery", "Three.js", "htmx"].map(str::to_owned).into()
    );
    let packages = detect(
        r#"<script src="/jquery-3.7.1"></script>
        <script type=module>import debounce from 'lodash.debounce'</script>"#,
    );
    assert_eq!(
        packages.libraries,
        ["jQuery", "Lodash"].map(str::to_owned).into()
    );
}

#[test]
fn recognizes_framework_names_inside_bundle_filenames() {
    for (html, framework) in [
        (
            "<script src='/js/vendor-react-D8f3.js?v=1#app'></script>",
            "React",
        ),
        (
            "<link rel=modulepreload href='//cdn.test/React-DOM_a1.mjs'>",
            "React",
        ),
        (
            "<script type=module>import('./chunk~react-dom.123.js')</script>",
            "React",
        ),
        (
            "<script type=module>import 'vendor-astro.A1.js?from=/app'</script>",
            "Astro",
        ),
        (
            "<link rel=preload as=script href='/react_jsx-runtime-A1.js'>",
            "React",
        ),
        (
            "<script src='/js/vendor.ReactDOM.D8f3.cjs'></script>",
            "React",
        ),
        (
            "<script src='/build/astro-runtime-D8f3.js'></script>",
            "Astro",
        ),
        (
            "<script src='Header.astro_astro_type_script_index_0_lang.A1.js'></script>",
            "Astro",
        ),
        (
            "<link rel=stylesheet href='/styles/Layout.Astro.D8f3.css'>",
            "Astro",
        ),
    ] {
        assert_eq!(
            detect(html).frameworks,
            [framework.to_owned()].into(),
            "{html}"
        );
    }
    for html in [
        "<astro-island renderer-url='/js/react-client.abc.js'></astro-island>",
        "<astro-island component-url='/js/cart.react.abc.js'></astro-island>",
        "<script src='/js/vendor.astro-react.abc.js'></script>",
    ] {
        let tech = detect(html);
        assert_eq!(
            tech.frameworks,
            ["Astro", "React"].map(str::to_owned).into(),
            "{html}"
        );
        assert!(tech.formats.contains("JavaScript"), "{html}");
    }
}

#[test]
fn island_modules_only_contribute_filenames() {
    let tech = detect(
        r#"<astro-island renderer-url="https://cdn.example.com/wp-content/cache/vendor-react.A1.js?token=hidden"></astro-island>"#,
    );
    assert!(tech.external_services.is_empty());
    assert!(tech.cms.is_empty());
    assert!(tech.frameworks.contains("React"));

    let tech = detect(
        r#"<astro-island component-url="https://user:pass@cdn.example.com/react.js"
            renderer-url="/index.js?name=react-dom.js"></astro-island>"#,
    );
    assert_eq!(tech.frameworks, ["Astro".to_owned()].into());
}

#[test]
fn accepts_a_standalone_filename_but_not_prose_or_unrelated_assets() {
    assert!(
        detect("  wp-emoji-release.min.js\n")
            .cms
            .contains("WordPress")
    );
    let js = detect("vendor-react-D8f3.JS");
    assert!(js.frameworks.contains("React"));
    assert!(js.formats.contains("JavaScript"));
    let css = detect("Layout.astro.A1.css");
    assert!(css.frameworks.contains("Astro"));
    assert!(css.formats.contains("CSS"));
    for html in [
        "See vendor-react-D8f3.js or Layout.astro.A1.css",
        "React",
        "<p>Example: vendor-react-D8f3.js</p>",
        "<script src='/js/vendor-preact-reactive-astronomy.js'></script>",
        "<script src='/react/astro/index.js?source=vendor-react.js#astro.js'></script>",
        "<script src='/js/vendor-react.js.map'></script>",
        "<script src='/js/react.js.map'></script>",
        "<script type=module>import 'react.js.map'</script>",
        "<script src='/styles/react.css'></script>",
        "<script src='/react@18/styles.css'></script>",
        "<link rel=stylesheet href='/js/vendor-react.js'>",
        "<img src='/images/vendor-react.js'><a href='/astro-runtime.js'>Download</a>",
        "<script>const text = 'vendor-react.js';</script>",
    ] {
        assert!(detect(html).frameworks.is_empty(), "{html}");
    }
}

#[test]
fn tailwind_needs_distinct_utility_families_or_an_explicit_marker() {
    for html in [
        r#"<div class="flex items-center justify-between bg-white text-sm px-4 py-2 rounded-lg max-w-7xl grid gap-4">"#,
        r#"<div class="sm:grid-cols-2 md:flex"><p class="dark:bg-slate-950 text-xs font-semibold px-4">"#,
        r#"<script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>"#,
        r#"<script src="https://cdn.tailwindcss.com"></script>"#,
        "<style>/*! tailwindcss v4.1 */</style>",
    ] {
        let tech = detect(html);
        assert!(tech.css.contains("Tailwind CSS"), "{html}");
        assert!(tech.formats.contains("CSS"), "{html}");
    }
    for html in [
        r#"<div class="py-2 px-2 py-4 px-4 px-5 px-10 items-center">"#,
        r#"<div class="d-flex justify-content-center bg-primary text-light p-2 mb-4 rounded shadow">"#,
        r#"<a href="/tailwind.css">Tailwind</a>"#,
        r#"<link rel="stylesheet" href="bootstrap.min.css">"#,
    ] {
        assert!(!detect(html).css.contains("Tailwind CSS"), "{html}");
    }
}

#[test]
fn recognizes_cms_and_distinct_wordpress_plugins_regardless_of_order() {
    let tech = detect(
        r#"<!-- This site is optimized with the Yoast SEO plugin -->
        <div class="elementor-kit-123 wpcf7-form"></div>
        <link rel="stylesheet" href="/wp-content/plugins/elementor/assets/main.css">
        <script src="/wp-content/plugins/woocommerce/public/app.js?token=hidden"></script>
        <script src="/wp-content/plugins/my-local-plugin/front.js"></script>
        <script src="/wp-content/mu-plugins/another_plugin/front.js"></script>
        <script src="/wp-content/plugins/invalid%2Fname/front.js"></script>
        <link rel=stylesheet href="/wp-content/themes/not-a-plugin/style.css">"#,
    );
    assert_eq!(tech.cms, ["WordPress".to_owned()].into());
    assert_eq!(
        tech.plugins,
        [
            "Elementor",
            "Contact Form 7",
            "Yoast SEO",
            "WooCommerce",
            "my-local-plugin",
            "another_plugin"
        ]
        .map(str::to_owned)
        .into()
    );
    let unrelated = detect(r#"<div class="woocommerce gfield elementor-foo"></div>"#);
    assert!(unrelated.plugins.is_empty());
    for (html, cms) in [
        (
            "<meta name=generator content='WordPress 6.7.0'>",
            "WordPress",
        ),
        (
            "<link rel='https://api.w.org/' href='/wp-json/'>",
            "WordPress",
        ),
        (
            "<script src='wp-emoji-release.min.js'></script>",
            "WordPress",
        ),
        (
            "<script src='//cdn.shopify.com/shop/app.js'></script>",
            "Shopify",
        ),
        (
            "<img src='https://static.wixstatic.com/media/a.png'>",
            "Wix",
        ),
        ("<html data-wf-site=123>", "Webflow"),
        ("<meta content='Ghost 6.0' name=Generator>", "Ghost"),
        ("<meta name=generator content='Joomla!'>", "Joomla"),
        ("<div data-mage-init='{}'></div>", "Magento"),
        ("<img src='/_emdash/api/media/file/example.webp'>", "EmDash"),
        (
            "<img src='/_image?href=%2F_emdash%2Fapi%2Fmedia&amp;w=320'>",
            "EmDash",
        ),
        ("<script>var prestashop = {};</script>", "PrestaShop"),
        ("<meta name=generator content='Hugo 0.13'>", "Hugo"),
    ] {
        assert!(detect(html).cms.contains(cms), "{html}");
    }
}

#[test]
fn distinguishes_wordpress_specific_markers_from_generic_plugin_paths() {
    for (html, plugin) in [
        ("<script id=wc-cart-fragments-js></script>", "WooCommerce"),
        (
            "<!-- This site is optimized with the Yoast SEO plugin -->",
            "Yoast SEO",
        ),
        (
            "<!-- Search Engine Optimization by Rank Math -->",
            "Rank Math",
        ),
        (
            "<script src='/app/plugins/elementor/js/frontend.js'></script><link rel=pingback href='/xmlrpc.php'>",
            "Elementor",
        ),
        (
            "<meta name=generator content=WordPress><div class='wc-block-grid'>",
            "WooCommerce",
        ),
    ] {
        let tech = detect(html);
        assert!(tech.cms.contains("WordPress"), "{html}");
        assert_eq!(tech.plugins, [plugin.to_owned()].into(), "{html}");
    }
    for html in [
        "<script src='/app/plugins/elementor/app.js'></script>",
        "<div class='wc-block-grid'>",
        "<p>wp-emoji-release.min.js</p>",
    ] {
        let non_wp = detect(html);
        assert!(non_wp.plugins.is_empty(), "{html}");
        assert!(non_wp.cms.is_empty(), "{html}");
    }
}

#[test]
fn limits_asset_metadata_and_discards_credentials_queries_and_subdomains() {
    let tech = detect(
        r#"<script src="//cdn.cedar.test/app.js"></script>
        <script src="https://secrets.cdn.example.co.uk/lib.js?auth=token#fragment"></script>
        <script src="https://other.example.co.uk/lib.js"></script>
        <script src="https://me:password@other.test/secret.js"></script>
        <script src="data:text/javascript,ReactDOM.render()"></script>
        <link rel="canonical" href="https://example.net/react.js">
        <link rel="alternate" hreflang="fr" href="https://fr.example.org/_next/about">
        <link rel="alternate" type="application/rss+xml" href="https://feed.test/wp-content/feed">
        <link rel=stylesheet href="https://styles.example.com/x.css?path=/wp-content/plugins/x/y">
        <a href="//other.net"></a>"#,
    );
    assert_eq!(
        tech.external_services,
        ["example.co.uk", "example.com"].map(str::to_owned).into()
    );
    assert!(tech.plugins.is_empty());
    assert!(tech.cms.is_empty());
    assert!(tech.frameworks.is_empty());
    let serialized = serde_json::to_string(&tech).expect("serialize");
    for secret in [
        "password", "token", "fragment", "secrets", "https:", "lib.js", "cedar",
    ] {
        assert!(!serialized.contains(secret), "{secret}");
    }
    let mut html = String::new();
    for i in 0..50 {
        use std::fmt::Write as _;
        write!(
            html,
            "<script src='https://site{i}.com/wp-content/plugins/local{i}/a.js'></script>"
        )
        .expect("fixture");
    }
    let tech = detect(&html);
    assert_eq!(tech.external_services.len(), 32);
    assert_eq!(tech.plugins.len(), 32);
}

#[test]
fn detects_frameworks_from_explicit_products_and_cookie_names_only() {
    for (header, value, framework, runtime) in [
        ("x-powered-by", "Express", "Express", "Node.js"),
        ("x-powered-by", "FastAPI", "FastAPI", "Python"),
        ("server", "Kestrel", "ASP.NET Core", ".NET"),
        ("set-cookie", "laravel_session=secret", "Laravel", "PHP"),
        ("set-cookie", "laravel-session=secret", "Laravel", "PHP"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(header, value.parse().expect("header"));
        let tech = WebTechnologies::from_response(&headers, &parse_cookies(&headers));
        assert!(tech.frameworks.contains(framework), "{value}");
        assert!(tech.runtimes.contains(runtime), "{value}");
        assert!(
            !serde_json::to_string(&tech)
                .expect("json")
                .contains("secret")
        );
    }
    let mut headers = HeaderMap::new();
    headers.insert("set-cookie", "session=laravel_session".parse().unwrap());
    headers.insert("server", "uvicorn".parse().unwrap());
    headers.insert("content-type", "application/wasm".parse().unwrap());
    headers.insert("cf-ray", "id".parse().unwrap());
    let tech = WebTechnologies::from_response(&headers, &parse_cookies(&headers));
    assert!(tech.infrastructure.contains("Cloudflare"));
    assert_eq!(tech.formats, ["WebAssembly".to_owned()].into());
    assert_eq!(tech.runtimes, ["Python".to_owned()].into());
    assert!(tech.frameworks.is_empty());
}
