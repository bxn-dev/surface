use super::WebTechnologies;

const MAX_PLUGINS: usize = 32;

impl WebTechnologies {
    pub(super) fn wordpress_asset(&mut self, path: &str, file: &str) {
        if path.contains("/wp-includes/")
            || path.contains("/wp-content/")
            || path.contains("/wp-json/")
            || matches!(file, "wp-emoji-release.min.js" | "wp-embed.min.js")
        {
            self.cms.insert("WordPress".to_owned());
        }
        for directory in [
            "/wp-content/plugins/",
            "/wp-content/mu-plugins/",
            "/app/plugins/",
        ] {
            if let Some((_, rest)) = path.split_once(directory)
                && let Some((slug, asset)) = rest.split_once('/')
                && !asset.is_empty()
            {
                self.plugin(slug);
            }
        }
    }

    pub(super) fn wordpress_class(&mut self, class: &str) {
        let slug = if class.starts_with("elementor-") {
            "elementor"
        } else if class.starts_with("wpcf7") {
            "contact-form-7"
        } else if class.starts_with("wc-block-") || class == "woocommerce" {
            "woocommerce"
        } else if class.starts_with("et_pb_") {
            "divi"
        } else if class.starts_with("brxe-") {
            "bricks"
        } else {
            match class {
                "gform_wrapper" | "gfield" => "gravityforms",
                "yoast-schema-graph" => "wordpress-seo",
                "fl-builder" | "fl-row" => "bb-plugin",
                "wpb_row" | "vc_row" => "js_composer",
                "ct-section" => "oxygen",
                "e-lazyloaded" => "elementor",
                "is-type-product" => "woocommerce",
                _ => return,
            }
        };
        self.plugin(slug);
    }

    pub(super) fn wordpress_comment(&mut self, comment: &str) {
        let comment = comment.to_ascii_lowercase();
        if comment.starts_with("wp:") {
            self.cms.insert("WordPress".to_owned());
        }
        for (marker, slug) in [
            ("this site is optimized with the yoast", "wordpress-seo"),
            (
                "search engine optimization by rank math",
                "seo-by-rank-math",
            ),
            ("this site is optimized with wp rocket", "wp-rocket"),
            ("the seo framework by sybre waaijer", "autodescription"),
            (
                "google tag manager for wordpress by gtm4wp",
                "duracelltomi-google-tag-manager",
            ),
            ("seopress", "wp-seopress"),
            ("autoptimize", "autoptimize"),
            ("wp super cache", "wp-super-cache"),
            ("wp fastest cache", "wp-fastest-cache"),
            ("w3 total cache", "w3-total-cache"),
        ] {
            if comment.starts_with(marker) {
                self.cms.insert("WordPress".to_owned());
                self.plugin(slug);
                break;
            }
        }
    }

    pub(super) fn plugin(&mut self, slug: &str) {
        if self.plugins.len() >= MAX_PLUGINS
            || slug.len() > 64
            || !slug.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !slug
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return;
        }
        let name = match slug {
            "advanced-custom-fields" => "ACF",
            "advanced-custom-fields-pro" => "ACF Pro",
            "akismet" => "Akismet",
            "all-in-one-seo-pack" => "All in One SEO",
            "autoptimize" => "Autoptimize",
            "bb-plugin" => "Beaver Builder",
            "bricks" => "Bricks",
            "contact-form-7" => "Contact Form 7",
            "et-core" | "divi" => "Divi",
            "elementor" => "Elementor",
            "elementor-pro" => "Elementor Pro",
            "flying-press" => "FlyingPress",
            "gp-premium" => "GeneratePress",
            "gravityforms" => "Gravity Forms",
            "duracelltomi-google-tag-manager" => "GTM4WP",
            "jetpack" => "Jetpack",
            "kadence-blocks" => "Kadence",
            "litespeed-cache" => "LiteSpeed Cache",
            "google-analytics-for-wordpress" => "MonsterInsights",
            "oxygen" => "Oxygen",
            "perfmatters" => "Perfmatters",
            "polylang" => "Polylang",
            "seo-by-rank-math" => "Rank Math",
            "redirection" => "Redirection",
            "wp-seopress" => "SEOPress",
            "slim-seo" => "Slim SEO",
            "sucuri-scanner" => "Sucuri",
            "autodescription" => "The SEO Framework",
            "w3-total-cache" => "W3 Total Cache",
            "woocommerce" => "WooCommerce",
            "wp-fastest-cache" => "WP Fastest Cache",
            "wp-rocket" => "WP Rocket",
            "wp-super-cache" => "WP Super Cache",
            "wp-optimize" => "WP-Optimize",
            "js_composer" => "WPBakery",
            "sitepress-multilingual-cms" => "WPML",
            "wordfence" => "Wordfence",
            "wordpress-seo" => "Yoast SEO",
            "wordpress-seo-premium" => "Yoast SEO Premium",
            _ => slug,
        };
        self.plugins.insert(name.to_owned());
    }
}
