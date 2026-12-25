//! The renderer service: `POST /capture {"url": ...}` answers with a PNG of that page. One browser process per
//! capture, with a fresh profile in a temporary directory that is removed afterwards.
//!
//! The browser is told (by a proxy auto-config) to load nothing but the host of the URL, through the egress proxy; a
//! redirect or a resource elsewhere fails. That is a rule for the pages, not a wall: the walls are the container's
//! network and the proxy.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use limes_exec::{Limits, Outcome, Redactor, RunSpec};
use limes_scanners::Hostname;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{HEIGHT, MAX_CAPTURE_BYTES, WIDTH};

/// Browsers running at once; the container limits are sized for this.
const CONCURRENT_CAPTURES: usize = 2;
/// When the browser takes the picture although the page is still loading.
const PAGE_TIMEOUT: Duration = Duration::from_secs(15);
/// When the browser is killed.
const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Renderer {
    browser: PathBuf,
    /// `host:port` of the egress proxy.
    proxy: String,
    slots: Semaphore,
}

impl Renderer {
    /// `None` when `proxy` is not a plain `host:port`.
    pub fn new(browser: PathBuf, proxy: &str) -> Option<Self> {
        let (host, port) = proxy.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        let plain = !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
        plain.then(|| Self {
            browser,
            proxy: proxy.to_owned(),
            slots: Semaphore::new(CONCURRENT_CAPTURES),
        })
    }
}

pub fn router(renderer: Renderer) -> Router {
    Router::new()
        .route("/capture", post(capture))
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(Arc::new(renderer))
}

#[derive(Deserialize)]
struct CaptureRequest {
    url: String,
}

/// The URL and its host, if it is an http(s) URL of a host name with no credentials.
fn page_url(raw: &str) -> Option<(Url, Hostname)> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = Hostname::parse(url.host_str()?).ok()?;
    Some((url, host))
}

/// The arguments of one capture. `host` is a validated host name, so it is safe inside the script.
fn browser_args(
    proxy: &str,
    host: &Hostname,
    url: &Url,
    profile: &str,
    image: &str,
) -> Vec<OsString> {
    let script = format!(
        "function FindProxyForURL(url, host) {{ return host === \"{}\" ? \"PROXY {proxy}\" : \"PROXY 0.0.0.0:1\"; }}",
        host.as_str()
    );
    let mut args: Vec<String> = [
        "--headless",
        // The kernel features of the browser's own sandbox are not available in an unprivileged container; the
        // container is the sandbox.
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--disable-breakpad",
        "--no-first-run",
        "--mute-audio",
        "--hide-scrollbars",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    args.push(format!("--user-data-dir={profile}"));
    args.push(format!(
        "--proxy-pac-url=data:application/x-ns-proxy-autoconfig,{}",
        percent_encode(&script)
    ));
    args.push(format!("--window-size={WIDTH},{HEIGHT}"));
    args.push(format!("--timeout={}", PAGE_TIMEOUT.as_millis()));
    args.push(format!("--screenshot={image}"));
    args.push(url.as_str().to_owned());
    args.into_iter().map(OsString::from).collect()
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-_.".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

async fn capture(
    State(renderer): State<Arc<Renderer>>,
    // `Json` requires the JSON content type, so a page in the browser cannot post here without a preflight.
    Json(request): Json<CaptureRequest>,
) -> Response {
    let Some((url, host)) = page_url(&request.url) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match run(&renderer, &url, &host).await {
        Some(png) => ([(CONTENT_TYPE, "image/png")], png).into_response(),
        None => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    }
}

/// `None` when the page did not load or the browser did not finish.
async fn run(renderer: &Renderer, url: &Url, host: &Hostname) -> Option<Vec<u8>> {
    let _slot = renderer.slots.acquire().await.ok()?;
    let dir = tempfile::tempdir().ok()?;
    let image = dir.path().join("page.png");
    let profile = dir.path().join("profile");
    let spec = RunSpec {
        program: renderer.browser.clone(),
        args: browser_args(
            &renderer.proxy,
            host,
            url,
            profile.to_str()?,
            image.to_str()?,
        ),
        job_dir: dir.path().to_path_buf(),
        env: vec![("HOME".into(), dir.path().into())],
        limits: Limits {
            grace: Duration::from_secs(2),
            max_output_bytes: 64 * 1024,
            ..Limits::new(PROCESS_TIMEOUT)
        },
    };
    let redactor = Arc::new(Redactor::new(std::iter::empty::<&str>()).ok()?);
    let result = limes_exec::run(&spec, redactor, None, &CancellationToken::new())
        .await
        .inspect_err(|error| tracing::error!(%error, "the browser could not be run"))
        .ok()?;
    // A page that failed to load leaves no file, although the browser exits with success.
    let size = tokio::fs::metadata(&image)
        .await
        .ok()
        .map(|meta| meta.len());
    match size {
        Some(size)
            if result.outcome == Outcome::Exited(0)
                && usize::try_from(size).is_ok_and(|size| size <= MAX_CAPTURE_BYTES) =>
        {
            tokio::fs::read(&image).await.ok()
        }
        _ => {
            tracing::info!(host = host.as_str(), outcome = ?result.outcome, "no screenshot");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_web_urls_of_host_names_are_rendered() {
        assert!(page_url("https://www.example.com:8443/").is_some());
        for raw in [
            "file:///etc/passwd",
            "chrome://version",
            "data:text/html,x",
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://user:pw@example.com/",
            "--remote-debugging-port=1",
        ] {
            assert!(page_url(raw).is_none(), "{raw}");
        }
    }

    #[test]
    fn the_browser_loads_only_the_host_through_the_proxy() {
        let (url, host) = page_url("https://www.example.com/").unwrap();
        let args = browser_args("egress:3128", &host, &url, "/p", "/s.png");
        let pac = args
            .iter()
            .filter_map(|arg| arg.to_str())
            .find(|arg| arg.starts_with("--proxy-pac-url="))
            .unwrap();
        assert!(
            pac.contains("www.example.com") && pac.contains("egress%3A3128"),
            "{pac}"
        );
        assert_eq!(args.last().unwrap(), "https://www.example.com/");
        assert!(Renderer::new("x".into(), "egress:3128\"; evil(); //:1").is_none());
    }
}
