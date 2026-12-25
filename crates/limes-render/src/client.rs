//! The worker's side: asks the renderer for one capture. The renderer's address is set by the operator and is inside
//! the deployment, so this is deliberately not the guarded client; it follows no redirect and reads a capped answer.

use std::net::IpAddr;
use std::time::Duration;

use reqwest::{Client, StatusCode, Url, header::CONTENT_TYPE, redirect::Policy};

use crate::MAX_CAPTURE_BYTES;

/// Longer than the renderer's own limit plus the wait for a free browser.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CaptureError {
    #[error("the page could not be loaded")]
    PageFailed,
    #[error("the renderer did not answer")]
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct RendererClient {
    client: Client,
    endpoint: Url,
}

impl RendererClient {
    /// `base` is `http://host:port`.
    pub fn new(base: &str) -> Option<Self> {
        let base = Url::parse(base).ok()?;
        if base.scheme() != "http" || base.host_str().is_none() || !base.username().is_empty() {
            return None;
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .ok()?;
        Some(Self {
            client,
            endpoint: base.join("/capture").ok()?,
        })
    }

    pub async fn capture(&self, url: &str, addresses: &[IpAddr]) -> Result<Vec<u8>, CaptureError> {
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "url": url, "addresses": addresses }).to_string())
            .send()
            .await
            .map_err(|_| CaptureError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNPROCESSABLE_ENTITY => return Err(CaptureError::PageFailed),
            _ => return Err(CaptureError::Unavailable),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| CaptureError::Unavailable)?
        {
            if body.len() + chunk.len() > MAX_CAPTURE_BYTES {
                return Err(CaptureError::PageFailed);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}
