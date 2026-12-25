//! The icons of the pages: `icons.svg` is compiled in, and each icon is written into the page as inline SVG, so no
//! request is needed to draw one.

use std::{collections::HashMap, fmt::Display, sync::LazyLock};

use askama::filters::HtmlSafeOutput;

const SPRITE: &str = include_str!("icons.svg");
/// Logos of technologies. They are filled shapes, unlike the stroked icons of `SPRITE`.
const LOGOS: &str = include_str!("logos.svg");

/// The shapes of every icon by its name.
static SHAPES: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| shapes_of(SPRITE));
static LOGO_SHAPES: LazyLock<HashMap<&'static str, &'static str>> =
    LazyLock::new(|| shapes_of(LOGOS));

fn shapes_of(sprite: &'static str) -> HashMap<&'static str, &'static str> {
    sprite
        .split("<symbol id=\"")
        .skip(1)
        .filter_map(|symbol| {
            let (name, rest) = symbol.split_once('"')?;
            let (_, shapes) = rest.split_once('>')?;
            Some((name, shapes.split_once("</symbol>")?.0))
        })
        .collect()
}

fn svg(name: &str) -> String {
    let shapes = SHAPES.get(name).copied();
    debug_assert!(shapes.is_some(), "there is no icon {name:?}");
    format!(
        "<svg class=\"icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">{}</svg>",
        shapes.unwrap_or_default()
    )
}

/// The icon called `name`, which templates write as it is: it holds only what is in `icons.svg`, never the name itself.
pub fn icon(name: impl Display) -> HtmlSafeOutput<String> {
    HtmlSafeOutput(svg(&name.to_string()))
}

/// The names scanners report, in lower case with words separated by one space, and the logo or icon of each.
const TECHNOLOGIES: &[(&str, &str)] = &[
    ("nginx", "nginx"),
    ("apache", "apache"),
    ("apache http server", "apache"),
    ("apache httpd", "apache"),
    ("httpd", "apache"),
    ("apache tomcat", "apachetomcat"),
    ("tomcat", "apachetomcat"),
    ("apache coyote", "apachetomcat"),
    ("caddy", "caddy"),
    ("traefik", "traefikproxy"),
    ("envoy", "envoyproxy"),
    ("php", "php"),
    ("python", "python"),
    ("node js", "nodedotjs"),
    ("nodejs", "nodedotjs"),
    ("java", "openjdk"),
    ("openjdk", "openjdk"),
    ("ruby", "ruby"),
    ("go", "go"),
    ("golang", "go"),
    ("rust", "rust"),
    ("net", "dotnet"),
    ("dotnet", "dotnet"),
    ("asp net", "dotnet"),
    ("microsoft asp net", "dotnet"),
    ("javascript", "javascript"),
    ("typescript", "typescript"),
    ("react", "react"),
    ("angular", "angular"),
    ("angularjs", "angular"),
    ("svelte", "svelte"),
    ("sveltekit", "svelte"),
    ("next js", "nextdotjs"),
    ("nextjs", "nextdotjs"),
    ("nuxt", "nuxt"),
    ("nuxt js", "nuxt"),
    ("jquery", "jquery"),
    ("bootstrap", "bootstrap"),
    ("tailwind", "tailwindcss"),
    ("tailwind css", "tailwindcss"),
    ("express", "express"),
    ("django", "django"),
    ("flask", "flask"),
    ("laravel", "laravel"),
    ("spring", "spring"),
    ("ruby on rails", "rubyonrails"),
    ("rails", "rubyonrails"),
    ("htmx", "htmx"),
    ("wordpress", "wordpress"),
    ("drupal", "drupal"),
    ("joomla", "joomla"),
    ("shopify", "shopify"),
    ("ghost", "ghost"),
    ("wix", "wix"),
    ("squarespace", "squarespace"),
    ("woocommerce", "woocommerce"),
    ("cloudflare", "cloudflare"),
    ("fastly", "fastly"),
    ("akamai", "akamai"),
    ("akamaighost", "akamai"),
    ("vercel", "vercel"),
    ("netlify", "netlify"),
    ("google cloud", "googlecloud"),
    ("gcp", "googlecloud"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("postgresql", "postgresql"),
    ("postgres", "postgresql"),
    ("mongodb", "mongodb"),
    ("mongo", "mongodb"),
    ("redis", "redis"),
    ("elasticsearch", "elasticsearch"),
    ("elastic", "elasticsearch"),
    ("sqlite", "sqlite"),
    ("linux", "linux"),
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("centos", "centos"),
    ("red hat", "redhat"),
    ("redhat", "redhat"),
    ("rhel", "redhat"),
    ("apple", "apple"),
    ("macos", "apple"),
    ("google analytics", "googleanalytics"),
    ("google tag manager", "googletagmanager"),
    ("matomo", "matomo"),
    ("hotjar", "hotjar"),
    ("lodash", "lodash"),
    ("docker", "docker"),
    ("kubernetes", "kubernetes"),
    ("grafana", "grafana"),
    ("gitlab", "gitlab"),
    ("jenkins", "jenkins"),
    ("openssl", "openssl"),
];

/// What an unknown name is by the words in it, for the generic icon. The first group with a match wins.
const CATEGORIES: &[(&str, &[&str])] = &[
    (
        "database",
        &["sql", "database", "db", "dynamodb", "cosmos", "oracle"],
    ),
    (
        "server",
        &[
            "server",
            "iis",
            "httpd",
            "proxy",
            "gateway",
            "litespeed",
            "openresty",
        ],
    ),
    (
        "cloud",
        &["cloud", "cloudfront", "azure", "aws", "amazon", "cdn"],
    ),
    ("code", &["framework", "script", "js"]),
];

/// The logo of the technology `name`, or a generic icon for its kind. The longest known start of the name counts, so
/// a version or a product suffix after it does not matter.
fn technology_svg(name: &str) -> String {
    let name = name.to_lowercase();
    let words: Vec<&str> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let logo = (1..=words.len().min(4)).rev().find_map(|length| {
        let start = words[..length].join(" ");
        TECHNOLOGIES
            .iter()
            .find(|(known, _)| *known == start)
            .and_then(|(_, logo)| LOGO_SHAPES.get(logo))
    });
    if let Some(shapes) = logo {
        return format!(
            "<svg class=\"icon logo tech\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">{shapes}</svg>"
        );
    }
    let kind = CATEGORIES
        .iter()
        .find(|(_, marks)| words.iter().any(|word| marks.contains(word)))
        .map_or("cpu", |(icon, _)| icon);
    svg(kind).replacen("class=\"icon\"", "class=\"icon tech\"", 1)
}

/// The icon beside the name of a technology. Like `icon`, it never writes the name itself into the page.
pub fn technology(name: impl Display) -> HtmlSafeOutput<String> {
    HtmlSafeOutput(technology_svg(&name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_has_shapes_and_nothing_that_runs() {
        assert_eq!(SHAPES.len(), SPRITE.matches("<symbol ").count());
        for (name, shapes) in SHAPES.iter() {
            assert!(shapes.starts_with('<'), "{name}");
            assert!(!shapes.contains("script") && !shapes.contains("style="));
        }
        assert!(svg("check").contains("M20 6 9 17l-5-5"));
    }

    fn logo(name: &str) -> &'static str {
        LOGO_SHAPES[name]
    }

    #[test]
    fn a_technology_has_its_logo_whatever_the_case_and_version() {
        for (name, expected) in [
            ("nginx", "nginx"),
            ("Nginx/1.18", "nginx"),
            ("NGINX:1.25.3", "nginx"),
            ("Apache HTTP Server:2.4", "apache"),
            ("Apache Tomcat", "apachetomcat"),
            ("Node.js", "nodedotjs"),
            ("Microsoft ASP.NET:4.0", "dotnet"),
            ("Ruby on Rails", "rubyonrails"),
            ("Google Tag Manager", "googletagmanager"),
            ("PHP/8.1", "php"),
        ] {
            assert!(technology_svg(name).contains(logo(expected)), "{name}");
        }
    }

    #[test]
    fn other_technologies_have_a_generic_icon_for_their_kind() {
        for (name, kind) in [
            ("azure front door", "cloud"),
            ("Amazon CloudFront", "cloud"),
            ("Microsoft SQL Server", "database"),
            ("Microsoft-IIS/10.0", "server"),
            ("Some Framework", "code"),
            ("HSTS", "cpu"),
            ("", "cpu"),
            ("<script>alert(1)</script>", "code"),
        ] {
            let drawn = technology_svg(name);
            assert!(drawn.contains(SHAPES[kind]), "{name}: {drawn}");
            assert!(!drawn.contains("alert"));
        }
    }

    #[test]
    fn every_logo_is_only_a_path_and_every_name_leads_to_one() {
        assert_eq!(LOGO_SHAPES.len(), LOGOS.matches("<symbol ").count());
        for (name, shapes) in LOGO_SHAPES.iter() {
            let data = shapes
                .strip_prefix("<path d=\"")
                .and_then(|rest| rest.strip_suffix("\" />"));
            assert!(
                data.is_some_and(|data| data
                    .chars()
                    .all(|c| c.is_ascii_digit() || "MmZzLlHhVvCcSsQqTtAaEe ,.-+".contains(c))),
                "{name}"
            );
            assert!(TECHNOLOGIES.iter().any(|(_, logo)| logo == name), "{name}");
        }
        for (known, logo) in TECHNOLOGIES {
            assert!(LOGO_SHAPES.contains_key(logo), "{known}");
        }
    }
}
