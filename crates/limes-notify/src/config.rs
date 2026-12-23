use lettre::message::Mailbox;
use std::fmt;

const DEFAULT_SMTP_PORT: u16 = 587;
const IMPLICIT_TLS_PORT: u16 = 465;

/// The operator's mail relay, from the environment. The relay is trusted configuration, not user input, so it is
/// the one host that is not vetted as "public"; TLS is always required.
#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: String,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("password", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl SmtpConfig {
    pub fn uses_implicit_tls(&self) -> bool {
        self.port == IMPLICIT_TLS_PORT
    }

    /// `LIMES_SMTP_HOST` (unset: email is off), `LIMES_SMTP_PORT`, `LIMES_SMTP_USERNAME`, `LIMES_SMTP_FROM`, and
    /// `LIMES_SMTP_PASSWORD_FILE` or `LIMES_SMTP_PASSWORD` (looked at only when there is a username).
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::load(
            |name| std::env::var(name).ok(),
            |path| std::fs::read_to_string(path).ok(),
        )
    }

    pub fn load(
        lookup: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, String> {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let Some(host) = get("LIMES_SMTP_HOST") else {
            return Ok(None);
        };
        let is_plain_host = host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
        if !is_plain_host {
            return Err("LIMES_SMTP_HOST must be a plain host name".into());
        }
        let port = match get("LIMES_SMTP_PORT") {
            None => DEFAULT_SMTP_PORT,
            Some(text) => text
                .parse()
                .map_err(|_| "LIMES_SMTP_PORT must be a port number".to_owned())?,
        };
        let from =
            get("LIMES_SMTP_FROM").ok_or("LIMES_SMTP_FROM is required with LIMES_SMTP_HOST")?;
        if from.parse::<Mailbox>().is_err() {
            return Err("LIMES_SMTP_FROM must be an email address".into());
        }
        let username = get("LIMES_SMTP_USERNAME");
        let password = match (&username, get("LIMES_SMTP_PASSWORD")) {
            (None, _) => None,
            (Some(_), Some(password)) => Some(password),
            (Some(_), None) => {
                let path = get("LIMES_SMTP_PASSWORD_FILE")
                    .ok_or("LIMES_SMTP_PASSWORD_FILE is required with LIMES_SMTP_USERNAME")?;
                let text = read_file(&path)
                    .map(|text| text.trim().to_owned())
                    .filter(|text| !text.is_empty())
                    .ok_or("LIMES_SMTP_PASSWORD_FILE: cannot read the file or it is empty")?;
                Some(text)
            }
        };
        Ok(Some(Self {
            host,
            port,
            username,
            password,
            from,
        }))
    }
}

/// `LIMES_PUBLIC_URL`: https, or http only for a loopback host (local development). No credentials, query or
/// fragment: the value is the prefix of links in messages. Anything else is refused.
pub fn parse_public_url(text: &str) -> Option<String> {
    let url = url::Url::parse(text.trim()).ok()?;
    let is_loopback = match url.host()? {
        url::Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(address) => address.is_loopback(),
        url::Host::Ipv6(address) => address.is_loopback(),
    };
    let is_allowed_scheme = url.scheme() == "https" || (url.scheme() == "http" && is_loopback);
    let is_plain = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    (is_allowed_scheme && is_plain).then(|| url.as_str().trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &'static [(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn the_public_url_is_https_unless_it_is_loopback() {
        assert_eq!(
            parse_public_url("https://limes.example.com/").as_deref(),
            Some("https://limes.example.com")
        );
        assert!(parse_public_url("http://localhost:8080").is_some());
        assert!(parse_public_url("http://127.0.0.1:8080").is_some());
        for bad in [
            "http://limes.example.com",
            "ftp://limes.example.com",
            "https://u:p@limes.example.com",
            "https://limes.example.com/?x=1",
            "limes.example.com",
        ] {
            assert!(parse_public_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn unset_host_turns_email_off() {
        assert!(SmtpConfig::load(env(&[]), no_file).unwrap().is_none());
    }

    fn no_file(_: &str) -> Option<String> {
        None
    }

    /// `compose.yaml` always names the password file; it is empty for users without mail.
    #[test]
    fn the_password_file_matters_only_for_a_relay_with_a_username() {
        const FILE: (&str, &str) = ("LIMES_SMTP_PASSWORD_FILE", "/run/pw");
        const HOST: (&str, &str) = ("LIMES_SMTP_HOST", "smtp.example.com");
        const FROM: (&str, &str) = ("LIMES_SMTP_FROM", "Limes <limes@example.com>");
        const USER: (&str, &str) = ("LIMES_SMTP_USERNAME", "limes");
        let empty = |_: &str| Some(String::new());
        assert!(SmtpConfig::load(env(&[FILE]), empty).unwrap().is_none());
        let without_login = SmtpConfig::load(env(&[HOST, FROM, FILE]), empty)
            .unwrap()
            .unwrap();
        assert_eq!(without_login.password, None);
        assert!(SmtpConfig::load(env(&[HOST, FROM, USER, FILE]), empty).is_err());
        assert!(SmtpConfig::load(env(&[HOST, FROM, USER, FILE]), no_file).is_err());
        assert!(SmtpConfig::load(env(&[HOST, FROM, USER]), empty).is_err());
        let config = SmtpConfig::load(env(&[HOST, FROM, USER, FILE]), |path| {
            (path == FILE.1).then(|| "from-file\n".to_owned())
        })
        .unwrap()
        .unwrap();
        assert_eq!(config.password.as_deref(), Some("from-file"));
    }

    #[test]
    fn host_needs_a_sender_and_a_plain_name() {
        for bad in [
            env(&[("LIMES_SMTP_HOST", "smtp.example.com")]),
            env(&[
                ("LIMES_SMTP_HOST", "a b"),
                ("LIMES_SMTP_FROM", "x@example.com"),
            ]),
            env(&[
                ("LIMES_SMTP_HOST", "smtp.example.com"),
                ("LIMES_SMTP_FROM", "not an address"),
            ]),
        ] {
            assert!(SmtpConfig::load(bad, no_file).is_err());
        }
        let good = env(&[
            ("LIMES_SMTP_HOST", "smtp.example.com"),
            ("LIMES_SMTP_FROM", "limes@example.com"),
            ("LIMES_SMTP_USERNAME", "limes"),
            ("LIMES_SMTP_PASSWORD", "hunter2"),
        ]);
        let config = SmtpConfig::load(good, no_file).unwrap().unwrap();
        assert_eq!(config.port, 587);
        assert_eq!(config.password.as_deref(), Some("hunter2"));
        assert!(!format!("{config:?}").contains("hunter2"));
    }
}
