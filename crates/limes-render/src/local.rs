//! Screenshots without the renderer container, for a native install: the browser runs as a child of the worker inside
//! the [`crate::sandbox`]. Its only way out is a unix socket served by this process for one capture, which applies the
//! address rules of [`crate::proxy`] and reaches the page's own host only.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use limes_exec::{Outcome, RunSpec};
use limes_net::{Resolve, SystemResolver};
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::MAX_CAPTURE_BYTES;
use crate::client::CaptureError;
use crate::proxy::{self, Allowed, Dial, SystemDialer};
use crate::sandbox::{self, Mounts};
use crate::server;

pub struct LocalRenderer<R = SystemResolver, D = SystemDialer> {
    browser: PathBuf,
    helper: PathBuf,
    bwrap: PathBuf,
    read_only: Vec<PathBuf>,
    network: Arc<(R, D)>,
    slots: Semaphore,
    timeout: Duration,
}

impl LocalRenderer {
    /// `helper` is the `limes` program, which runs the sandboxed half.
    pub fn new(browser: PathBuf, helper: PathBuf) -> Self {
        Self::over(browser, helper, SystemResolver, SystemDialer)
    }
}

impl<R, D> LocalRenderer<R, D>
where
    R: Resolve + Send + Sync + 'static,
    D: Dial,
{
    /// [`LocalRenderer::new`] with another resolver and dialer, for tests.
    #[doc(hidden)]
    pub fn over(browser: PathBuf, helper: PathBuf, resolver: R, dialer: D) -> Self {
        Self {
            browser,
            helper,
            bwrap: PathBuf::from("/usr/bin/bwrap"),
            read_only: Vec::new(),
            network: Arc::new((resolver, dialer)),
            slots: Semaphore::new(server::CONCURRENT_CAPTURES),
            timeout: server::PROCESS_TIMEOUT,
        }
    }

    /// Makes one more path visible in the sandbox, for tests.
    #[doc(hidden)]
    #[must_use]
    pub fn with_read_only(mut self, path: PathBuf) -> Self {
        self.read_only.push(path);
        self
    }

    /// Another bubblewrap and time limit, for tests.
    #[doc(hidden)]
    #[must_use]
    pub fn with_limits(mut self, bwrap: PathBuf, timeout: Duration) -> Self {
        self.bwrap = bwrap;
        self.timeout = timeout;
        self
    }

    /// A picture of `url`, reaching only `addresses` (those the scope gate vetted).
    pub async fn capture(&self, url: &str, addresses: &[IpAddr]) -> Result<Vec<u8>, CaptureError> {
        let (url, host) = server::page_url(url).ok_or(CaptureError::PageFailed)?;
        let _slot = self
            .slots
            .acquire()
            .await
            .map_err(|_| CaptureError::Unavailable)?;
        if !self.browser.is_file() || !self.bwrap.is_file() {
            tracing::error!(
                "no screenshot: LIMES_SCREENSHOT_BROWSER and bubblewrap (/usr/bin/bwrap) must both exist"
            );
            return Err(CaptureError::Unavailable);
        }
        let unavailable = |_| CaptureError::Unavailable;
        // Only the sockets, on the host's side of the sandbox.
        let dir = tempfile::tempdir().map_err(unavailable)?;
        let proxy_socket = dir.path().join("proxy.sock");
        let result_socket = dir.path().join("result.sock");
        // Dropping the set stops the proxy and the reader.
        let mut tasks = JoinSet::new();
        tasks.spawn(proxy::serve_shared(
            UnixListener::bind(&proxy_socket).map_err(unavailable)?,
            Arc::clone(&self.network),
            Some(Arc::new(Allowed::new(
                host.as_str(),
                url.port_or_known_default()
                    .ok_or(CaptureError::PageFailed)?,
                addresses,
            ))),
        ));
        let results = UnixListener::bind(&result_socket).map_err(unavailable)?;
        let picture = tokio::spawn(async move {
            let (stream, _) = results.accept().await?;
            let mut image = Vec::new();
            let limit = MAX_CAPTURE_BYTES as u64 + 1;
            stream.take(limit).read_to_end(&mut image).await?;
            Ok::<_, std::io::Error>(image)
        });
        let mounts = Mounts {
            browser: &self.browser,
            helper: &self.helper,
            proxy_socket: &proxy_socket,
            result_socket: &result_socket,
            extra: &self.read_only,
        };
        let args = server::browser_args(sandbox::PROXY_PORT, &url, sandbox::IMAGE);
        let spec = RunSpec {
            program: self.bwrap.clone(),
            args: sandbox::bwrap_args(&mounts, args),
            job_dir: dir.path().to_path_buf(),
            env: Vec::new(),
            limits: server::limits(self.timeout),
        };
        let result = server::execute(&spec)
            .await
            .ok_or(CaptureError::Unavailable)?;
        if result.outcome != Outcome::Exited(0) {
            picture.abort();
            tracing::warn!(
                host = host.as_str(),
                outcome = ?result.outcome,
                stderr = %result.stderr_tail,
                "no screenshot"
            );
            return Err(CaptureError::PageFailed);
        }
        // The helper connected and wrote before it ended, so this does not wait on the sandbox.
        match tokio::time::timeout(Duration::from_secs(5), picture).await {
            Ok(Ok(Ok(image))) if image.len() <= MAX_CAPTURE_BYTES => Ok(image),
            _ => Err(CaptureError::PageFailed),
        }
    }
}
