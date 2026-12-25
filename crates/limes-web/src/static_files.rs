//! The static assets, compiled into the binary so that an installed program needs no source tree. They are public.
//!
//! Each reply carries an `ETag` of the content, and no freshness lifetime, so a browser asks again and gets `304` until
//! an upgrade changes the file. The security headers are added by the router, as for every response.
//!
//! `app.css` is served with the stylesheet of each area (`styles/`) after it, joined when the program is compiled.

use axum::{
    extract::Path,
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CONTENT_TYPE, ETAG, IF_NONE_MATCH},
    },
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};

struct Asset {
    path: &'static str,
    content_type: &'static str,
    body: &'static [u8],
}

macro_rules! asset {
    ($path:literal, $content_type:literal) => {
        Asset {
            path: $path,
            content_type: $content_type,
            body: include_bytes!(concat!("../static/", $path)),
        }
    };
}

/// `static/app.css` followed by the stylesheet of each area.
const STYLESHEET: &str = concat!(
    include_str!("../static/app.css"),
    include_str!("../styles/shell.css"),
    include_str!("../styles/inventory.css"),
    include_str!("../styles/findings.css"),
    include_str!("../styles/operations.css"),
);

/// Every file of `static/`; a test fails when one is missing here.
const ASSETS: &[Asset] = &[
    asset!("README.md", "text/markdown; charset=utf-8"),
    Asset {
        path: "app.css",
        content_type: "text/css; charset=utf-8",
        body: STYLESHEET.as_bytes(),
    },
    asset!("app.js", "text/javascript; charset=utf-8"),
    asset!("archivo/LICENSE.txt", "text/plain; charset=utf-8"),
    asset!("archivo/archivo-latin-ext.woff2", "font/woff2"),
    asset!("archivo/archivo-latin.woff2", "font/woff2"),
    asset!("archivo/archivo-vietnamese.woff2", "font/woff2"),
    asset!("favicon.svg", "image/svg+xml"),
    asset!("htmx.min.js", "text/javascript; charset=utf-8"),
    asset!("inter/InterVariable.woff2", "font/woff2"),
    asset!("inter/LICENSE.txt", "text/plain; charset=utf-8"),
    asset!("lucide-LICENSE.txt", "text/plain; charset=utf-8"),
    asset!("simple-icons-LICENSE.txt", "text/plain; charset=utf-8"),
    asset!("map.js", "text/javascript; charset=utf-8"),
    asset!("rail.js", "text/javascript; charset=utf-8"),
];

/// The address of an asset for a page. It changes with the file, so a browser never styles a new page with an
/// old cached file.
pub(crate) fn url(path: &str) -> String {
    let body = ASSETS
        .iter()
        .find(|asset| asset.path == path)
        .map_or(&[][..], |asset| asset.body);
    let version = entity_tag(body);
    format!("/static/{path}?v={}", &version[1..13])
}

fn entity_tag(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    let hex: String = digest
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("\"{hex}\"")
}

/// Serves one asset by its exact path; the request never reaches the file system.
pub(crate) async fn serve(Path(path): Path<String>, request: HeaderMap) -> Response {
    let Some(asset) = ASSETS.iter().find(|asset| asset.path == path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tag = entity_tag(asset.body);
    let is_current = request
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|known| known.trim().trim_start_matches("W/") == tag)
        });
    let mut response = if is_current {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut response = asset.body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
        response
    };
    if let Ok(value) = HeaderValue::from_str(&tag) {
        response.headers_mut().insert(ETAG, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn files(directory: &std::path::Path, prefix: &str, found: &mut Vec<String>) {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.file_type().unwrap().is_dir() {
                files(&entry.path(), &format!("{name}/"), found);
            } else {
                found.push(name);
            }
        }
    }

    #[test]
    fn every_file_of_the_static_directory_is_embedded() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("static");
        let mut found = Vec::new();
        files(&directory, "", &mut found);
        found.sort();
        let mut embedded: Vec<String> = ASSETS.iter().map(|asset| asset.path.to_owned()).collect();
        embedded.sort();
        assert_eq!(found, embedded);
    }

    #[tokio::test]
    async fn assets_have_a_type_and_are_revalidated_by_tag() {
        let serve_path = |path: &str, headers| serve(Path(path.to_owned()), headers);
        let first = serve_path("app.css", HeaderMap::new()).await;
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.headers()[CONTENT_TYPE], "text/css; charset=utf-8");

        let mut conditional = HeaderMap::new();
        conditional.insert(IF_NONE_MATCH, first.headers()[ETAG].clone());
        let second = serve_path("app.css", conditional).await;
        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);

        for path in ["../Cargo.toml", "nothing.js", ""] {
            let response = serve_path(path, HeaderMap::new()).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
