use limes_net::{FetchLimits, NetError, pinned_get, pinned_post};
use openidconnect::http::{Method, Request, Response, StatusCode};
use std::time::Duration;

/// Largest response we accept from the identity provider (discovery, JWKS and token documents are small).
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024;
const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("identity provider request refused: {0}")]
    Refused(&'static str),
    #[error("identity provider response exceeds {MAX_RESPONSE_BYTES} bytes")]
    TooLarge,
    #[error(transparent)]
    Net(#[from] NetError),
}

/// How the OIDC flow reaches the identity provider. Tests supply canned responses instead of a network.
pub trait HttpTransport: Sync {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, TransportError>> + Send;
}

/// The production transport: https only, public addresses only, pinned connection, no redirects, size cap and
/// deadline, all enforced by `limes-net`.
#[derive(Clone)]
pub struct GuardedTransport {
    limits: FetchLimits,
}

impl GuardedTransport {
    pub fn new() -> Self {
        Self {
            limits: FetchLimits {
                deadline: DEADLINE,
                max_body_bytes: MAX_RESPONSE_BYTES,
            },
        }
    }
}

impl Default for GuardedTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransport for GuardedTransport {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, TransportError> {
        let (parts, body) = request.into_parts();
        if parts.uri.scheme_str() != Some("https") {
            return Err(TransportError::Refused("only https is allowed"));
        }
        let url = parts.uri.to_string();
        let headers = parts
            .headers
            .iter()
            .map(|(name, value)| {
                value
                    .to_str()
                    .map(|value| (name.as_str(), value))
                    .map_err(|_| TransportError::Refused("header is not text"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let fetched = match parts.method {
            Method::GET => pinned_get(&url, &self.limits, &headers).await?,
            Method::POST => pinned_post(&url, &self.limits, &headers, &body).await?,
            _ => return Err(TransportError::Refused("only GET and POST are allowed")),
        };
        let status = StatusCode::from_u16(fetched.status)
            .map_err(|_| TransportError::Refused("invalid status code"))?;
        let mut response = Response::new(fetched.body);
        *response.status_mut() = status;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send(method: Method, uri: &str) -> Result<Response<Vec<u8>>, TransportError> {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Vec::new())
            .unwrap();
        GuardedTransport::new().send(request).await
    }

    #[tokio::test]
    async fn cleartext_http_is_refused() {
        let result = send(
            Method::GET,
            "http://idp.example.com/.well-known/openid-configuration",
        )
        .await;
        assert!(matches!(result, Err(TransportError::Refused(_))));
    }

    #[tokio::test]
    async fn private_and_loopback_addresses_are_refused() {
        for uri in [
            "https://127.0.0.1/",
            "https://localhost/",
            "https://10.0.0.5/jwks",
            "https://192.168.1.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
        ] {
            for method in [Method::GET, Method::POST] {
                let result = send(method, uri).await;
                assert!(matches!(result, Err(TransportError::Net(_))), "{uri}");
            }
        }
    }

    #[tokio::test]
    async fn other_methods_are_refused() {
        let result = send(Method::PUT, "https://idp.example.com/").await;
        assert!(matches!(result, Err(TransportError::Refused(_))));
    }
}
