/// Why an outbound request was refused or failed. Messages are safe to log; they never contain header values.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("url refused: {0}")]
    UrlRefused(&'static str),
    #[error("host is not on the allowlist")]
    NotAllowlisted,
    #[error("host refused: {0}")]
    HostRefused(&'static str),
    #[error("dns lookup failed or timed out")]
    DnsFailure,
    #[error("request failed: {0}")]
    Request(String),
    #[error("response body exceeds {limit} bytes")]
    BodyTooLarge { limit: usize },
}
