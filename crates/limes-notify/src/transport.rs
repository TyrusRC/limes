//! The two ways a message leaves the process, as traits so tests can inject a recorder (and, in tests only, a
//! loopback target) without any exception in the production path.

use crate::{SendError, SmtpConfig};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message as Mail, Tokio1Executor};
use limes_net::{FetchLimits, NetError};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const HTTP_DEADLINE: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// A page of a tracker's issues, with their descriptions.
const MAX_LISTING_BYTES: usize = 4 * 1024 * 1024;
const SMTP_TIMEOUT: Duration = Duration::from_secs(20);

pub trait HttpTransport: Send + Sync {
    /// POSTs `body` and returns the HTTP status. Redirects are never followed.
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<u16, SendError>>;

    /// A GET, or a POST when there is a body, that returns the status and the reply. Only issue trackers need it.
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        _headers: &'a [(&'a str, &'a str)],
        _body: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), SendError>> {
        Box::pin(async { Err(SendError::permanent("not_supported")) })
    }
}

pub trait MailTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        recipients: &'a [String],
        subject: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>>;
}

/// Production HTTP: `limes_net::pinned_post` (public hosts only, https only for bodies, pinned address, no
/// redirects, bounded time and size).
pub struct GuardedHttp;

fn net_error_code(error: &NetError) -> SendError {
    match error {
        NetError::UrlRefused(_) => SendError::permanent("url_refused"),
        NetError::NotAllowlisted => SendError::permanent("host_not_allowed"),
        NetError::HostRefused(_) => SendError::permanent("host_refused"),
        NetError::DnsFailure => SendError::transient("dns_failure"),
        NetError::BodyTooLarge { .. } => SendError::permanent("response_too_large"),
        NetError::Request(_) => SendError::transient("request_failed"),
    }
}

impl HttpTransport for GuardedHttp {
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<u16, SendError>> {
        Box::pin(async move {
            let limits = FetchLimits {
                deadline: HTTP_DEADLINE,
                max_body_bytes: MAX_RESPONSE_BYTES,
            };
            limes_net::pinned_post(url, &limits, headers, body)
                .await
                .map(|fetched| fetched.status)
                .map_err(|error| net_error_code(&error))
        })
    }

    fn exchange<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), SendError>> {
        Box::pin(async move {
            let limits = FetchLimits {
                deadline: HTTP_DEADLINE,
                max_body_bytes: MAX_LISTING_BYTES,
            };
            let fetched = match body {
                Some(body) => limes_net::pinned_post(url, &limits, headers, body).await,
                None => limes_net::pinned_get(url, &limits, headers).await,
            };
            fetched
                .map(|fetched| (fetched.status, fetched.body))
                .map_err(|error| net_error_code(&error))
        })
    }
}

/// Production mail: the operator's relay over TLS (STARTTLS, or implicit TLS on port 465); never plaintext.
pub struct SmtpMailer {
    config: SmtpConfig,
}

impl SmtpMailer {
    pub fn new(config: SmtpConfig) -> Self {
        Self { config }
    }
}

fn build_mail(
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
) -> Result<Mail, SendError> {
    let from: Mailbox = from
        .parse()
        .map_err(|_| SendError::permanent("email_not_configured"))?;
    let mut builder = Mail::builder().from(from).subject(subject).message_id(None);
    for recipient in recipients {
        let to: Mailbox = recipient
            .parse()
            .map_err(|_| SendError::permanent("bad_recipient"))?;
        builder = builder.to(to);
    }
    // The charset is declared: titles may hold any language, and readers guess wrongly without it.
    builder
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_owned())
        .map_err(|_| SendError::permanent("bad_message"))
}

fn smtp_error_code(error: &lettre::transport::smtp::Error) -> SendError {
    // 530 to 538 are the authentication replies (RFC 4954): wrong credentials, or sign-in switched off at the relay.
    let is_auth_reply = error
        .status()
        .is_some_and(|code| (530..=538).contains(&u16::from(code)));
    if is_auth_reply {
        SendError::permanent("smtp_auth_failed")
    } else if error.is_permanent() {
        SendError::permanent("smtp_rejected")
    } else {
        SendError::transient("smtp_failed")
    }
}

impl MailTransport for SmtpMailer {
    fn send<'a>(
        &'a self,
        recipients: &'a [String],
        subject: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            let config = &self.config;
            let mail = build_mail(&config.from, recipients, subject, body)?;
            let relay = if config.uses_implicit_tls() {
                AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
            } else {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
            }
            .map_err(|_| SendError::permanent("email_not_configured"))?;
            let mut relay = relay.port(config.port).timeout(Some(SMTP_TIMEOUT));
            if let (Some(user), Some(password)) = (&config.username, &config.password) {
                relay = relay.credentials(Credentials::new(user.clone(), password.clone()));
            }
            relay
                .build()
                .send(mail)
                .await
                .map(|_| ())
                .map_err(|error| smtp_error_code(&error))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_declares_its_charset_and_carries_an_id() {
        let to = ["ops@example.com".to_owned()];
        let mail = build_mail(
            "Limes <limes@example.com>",
            &to,
            "[Limes] c\u{1ea3}nh b\u{e1}o",
            "c\u{1ea3}nh b\u{e1}o\n",
        )
        .unwrap();
        let raw = String::from_utf8(mail.formatted()).unwrap();
        assert!(
            raw.contains("Content-Type: text/plain; charset=utf-8\r\n"),
            "{raw}"
        );
        assert!(raw.contains("Message-ID: <") && raw.contains("Date: "));
        assert!(raw.contains("=?utf-8?"), "{raw}");
    }
}
