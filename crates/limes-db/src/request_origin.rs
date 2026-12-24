//! Where the current request came from, kept for the audit trail. A middleware puts it around the handling of a
//! request with [`with_origin`]; [`crate::record_audit_event`] reads it, so no call site has to pass it on. Work
//! spawned onto another task does not inherit it.

use std::{future::Future, net::IpAddr};

/// The longest `User-Agent` kept, in characters.
pub const MAX_AUDIT_USER_AGENT_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOrigin {
    client_ip: IpAddr,
    user_agent: Option<String>,
}

impl RequestOrigin {
    /// `client_ip` must already be resolved against the trusted proxies. The `User-Agent` is whatever the client
    /// sent: control characters are dropped and it is cut to length.
    pub fn new(client_ip: IpAddr, user_agent: Option<&str>) -> Self {
        let user_agent = user_agent
            .map(|text| {
                text.chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_AUDIT_USER_AGENT_CHARS)
                    .collect::<String>()
            })
            .filter(|text| !text.is_empty());
        Self {
            client_ip: client_ip.to_canonical(),
            user_agent,
        }
    }

    pub fn client_ip(&self) -> IpAddr {
        self.client_ip
    }

    pub fn user_agent(&self) -> Option<&str> {
        self.user_agent.as_deref()
    }
}

tokio::task_local! {
    static ORIGIN: RequestOrigin;
}

/// Runs `work` with `origin` attached to every audit event it records.
pub async fn with_origin<F: Future>(origin: RequestOrigin, work: F) -> F::Output {
    ORIGIN.scope(origin, work).await
}

pub(crate) fn current() -> Option<RequestOrigin> {
    ORIGIN.try_with(Clone::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_agent_is_cleaned_and_cut() {
        let ip = "::ffff:192.0.2.1".parse().unwrap();
        let origin = RequestOrigin::new(ip, Some(&format!("a\r\n\u{0}{}", "b".repeat(400))));
        assert_eq!(origin.client_ip().to_string(), "192.0.2.1");
        let agent = origin.user_agent().unwrap();
        assert!(agent.starts_with("ab") && agent.chars().count() == MAX_AUDIT_USER_AGENT_CHARS);
        assert_eq!(RequestOrigin::new(ip, Some("\n")).user_agent(), None);
    }
}
