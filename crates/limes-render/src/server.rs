//! The renderer service: `POST /capture {"url": ...}` answers with a PNG of that page. One browser process (Obscura)
//! per capture, with a temporary directory that is removed afterwards.
//!
//! The browser's only proxy is a relay on loopback that passes requests for the host of the URL on to the egress proxy
//! and drops everything else, so a redirect or a resource elsewhere fails. That is a rule for the pages, not a wall:
//! the walls are the container's network and the egress proxy.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use limes_exec::{Limits, Outcome, Redactor, RunResult, RunSpec};
use limes_scanners::Hostname;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::MAX_CAPTURE_BYTES;
use crate::proxy::{self, Allowed};

/// Browsers running at once; the container limits are sized for this.
pub(crate) const CONCURRENT_CAPTURES: usize = 2;
/// When the browser is killed.
pub(crate) const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);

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
    /// The addresses the worker's scope gate vetted; nothing else is reached.
    addresses: Vec<IpAddr>,
}

/// The URL and its host, if it is an http(s) URL of a host name with no credentials.
pub(crate) fn page_url(raw: &str) -> Option<(Url, Hostname)> {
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

/// The arguments of one capture: everything goes to the proxy on the loopback `port`. `url` comes from
/// [`page_url`], so it starts with its scheme and cannot be read as a flag.
pub(crate) fn browser_args(port: u16, url: &Url, image: &str) -> Vec<OsString> {
    [
        "--proxy",
        &format!("http://127.0.0.1:{port}"),
        "fetch",
        url.as_str(),
        "--screenshot",
        image,
        // Seconds the page may take to load.
        "--timeout",
        "15",
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

async fn capture(
    State(renderer): State<Arc<Renderer>>,
    // `Json` requires the JSON content type, so a page in the browser cannot post here without a preflight.
    Json(request): Json<CaptureRequest>,
) -> Response {
    let page = page_url(&request.url).filter(|_| !request.addresses.is_empty());
    let Some((url, host)) = page else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(_slot) = renderer.slots.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match run(&renderer, &url, &host, &request.addresses).await {
        Some(png) => ([(CONTENT_TYPE, "image/png")], png).into_response(),
        None => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    }
}

/// `None` when the page did not load or the browser did not finish. The child gets a fresh home and a cleared
/// environment, and its process group is killed after [`PROCESS_TIMEOUT`].
async fn run(
    renderer: &Renderer,
    url: &Url,
    host: &Hostname,
    addresses: &[IpAddr],
) -> Option<Vec<u8>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.ok()?;
    let port = listener.local_addr().ok()?.port();
    // Dropping the set stops the relay.
    let mut tasks = JoinSet::new();
    tasks.spawn(proxy::relay(
        listener,
        Arc::from(renderer.proxy.as_str()),
        Arc::new(Allowed::new(
            host.as_str(),
            url.port_or_known_default()?,
            addresses,
        )),
    ));
    let dir = tempfile::tempdir().ok()?;
    let image = dir.path().join("page.png");
    let spec = RunSpec {
        program: renderer.browser.clone(),
        args: browser_args(port, url, image.to_str()?),
        job_dir: dir.path().to_path_buf(),
        env: vec![("HOME".into(), dir.path().into())],
        limits: limits(PROCESS_TIMEOUT),
    };
    let result = execute(&spec).await?;
    // A page that failed to load leaves no file.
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

pub(crate) fn limits(timeout: Duration) -> Limits {
    Limits {
        grace: Duration::from_secs(2),
        max_output_bytes: 64 * 1024,
        ..Limits::new(timeout)
    }
}

/// Runs the child; `None`, with the reason logged, when it could not be started.
pub(crate) async fn execute(spec: &RunSpec) -> Option<RunResult> {
    let redactor = Arc::new(Redactor::new(std::iter::empty::<&str>()).ok()?);
    limes_exec::run(spec, redactor, None, &CancellationToken::new())
        .await
        .inspect_err(|error| tracing::error!(%error, "the browser could not be run"))
        .ok()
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
    fn the_browser_gets_one_proxy_and_the_url_as_given() {
        let (url, _) = page_url("https://www.example.com/").unwrap();
        let args = browser_args(4000, &url, "/s.png");
        assert_eq!(args[..2], ["--proxy", "http://127.0.0.1:4000"]);
        assert!(args.iter().any(|arg| arg == "https://www.example.com/"));
        assert!(
            !args
                .iter()
                .any(|arg| arg.to_string_lossy().contains("private"))
        );
        assert!(Renderer::new("x".into(), "egress:3128\"; evil(); //:1").is_none());
    }
}
