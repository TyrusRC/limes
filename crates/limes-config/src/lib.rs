//! Process configuration, read from environment variables and secret files, validated at start-up.
//!
//! The process refuses to start on a missing or placeholder secret, a wildcard allowed host, or a malformed value
//! (fail closed). Nothing secret is ever shown by `Debug`.

use limes_crypto::{KEY_LEN, Key, LoginTokenSigner, SecretBoxError};
use secrecy::{ExposeSecret, SecretString};
use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const DEFAULT_BIND: &str = "127.0.0.1:8080";
/// The key id of the first secret key; a rotation adds higher ids.
const FIRST_KEY_ID: u8 = 1;
const PLACEHOLDERS: &[&str] = &[
    "change-me",
    "changeme",
    "change_me",
    "replace-me",
    "example",
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} is invalid: {1}")]
    Invalid(&'static str, &'static str),
    #[error("{0} still holds a placeholder value")]
    Placeholder(&'static str),
}

pub struct Config {
    pub database_url: SecretString,
    pub bind: SocketAddr,
    pub allowed_hosts: Vec<String>,
    /// Whether the session cookie carries `Secure` (and the `__Host-` prefix). On unless the server listens on a
    /// loopback address; `LIMES_COOKIE_SECURE=true|false` overrides.
    pub cookie_secure: bool,
    /// Reverse-proxy addresses or ranges (`LIMES_TRUSTED_PROXIES`, comma separated) whose `X-Real-IP` is believed.
    /// Syntax is checked by the web server at start-up.
    pub trusted_proxies: Vec<String>,
    secret_key: SecretString,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Config")
            .field("database_url", &"[redacted]")
            .field("bind", &self.bind)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("cookie_secure", &self.cookie_secure)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("secret_key", &"[redacted]")
            .finish()
    }
}

impl Config {
    /// Reads the real environment and the key file it names.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(
            |name| std::env::var(name).ok(),
            |path| std::fs::read_to_string(path).ok(),
        )
    }

    /// `lookup` returns an environment variable; `read_file` returns the text of a file. Both are injected so the
    /// rules can be tested without touching the process environment or the disk.
    pub fn load(
        lookup: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let required = |name: &'static str| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .ok_or(ConfigError::Missing(name))
        };

        let database_url = match lookup("DATABASE_URL").filter(|value| !value.trim().is_empty()) {
            Some(value) => value.trim().to_owned(),
            None => {
                let path = required("DATABASE_URL_FILE")
                    .map_err(|_| ConfigError::Missing("DATABASE_URL"))?;
                read_file(&path)
                    .map(|text| text.trim().to_owned())
                    .filter(|text| !text.is_empty())
                    .ok_or(ConfigError::Invalid(
                        "DATABASE_URL_FILE",
                        "cannot read the file or it is empty",
                    ))?
            }
        };
        reject_placeholder("DATABASE_URL", &database_url)?;

        let bind = lookup("LIMES_BIND").unwrap_or_else(|| DEFAULT_BIND.to_owned());
        let bind: SocketAddr = bind
            .trim()
            .parse()
            .map_err(|_| ConfigError::Invalid("LIMES_BIND", "expected host:port"))?;

        let allowed_hosts = parse_allowed_hosts(&required("LIMES_ALLOWED_HOSTS")?)?;
        let cookie_secure = match lookup("LIMES_COOKIE_SECURE").as_deref().map(str::trim) {
            None | Some("") => !bind.ip().is_loopback(),
            Some("true") => true,
            Some("false") => false,
            Some(_) => {
                return Err(ConfigError::Invalid(
                    "LIMES_COOKIE_SECURE",
                    "expected true or false",
                ));
            }
        };
        let trusted_proxies = lookup("LIMES_TRUSTED_PROXIES")
            .map(|text| {
                text.split(',')
                    .map(|entry| entry.trim().to_owned())
                    .filter(|entry| !entry.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let key_path = required("LIMES_SECRET_KEY_FILE")?;
        let key_text = read_file(&key_path).ok_or(ConfigError::Invalid(
            "LIMES_SECRET_KEY_FILE",
            "cannot read the file",
        ))?;
        let secret_key = key_text.trim().to_owned();
        reject_placeholder("LIMES_SECRET_KEY_FILE", &secret_key)?;
        decode_key(&secret_key)?; // validate now so a bad key stops start-up, not the first request

        Ok(Self {
            database_url: SecretString::from(database_url),
            bind,
            allowed_hosts,
            cookie_secure,
            trusted_proxies,
            secret_key: SecretString::from(secret_key),
        })
    }

    /// The secret-box key. The key bytes are decoded on demand and not stored in the clear.
    pub fn secret_box_key(&self) -> Result<Key, SecretBoxError> {
        let bytes = decode_key(self.secret_key.expose_secret())
            .map_err(|_| SecretBoxError::InvalidKeyLength)?;
        Key::new(FIRST_KEY_ID, &bytes)
    }
}

impl Config {
    /// Signer for the anonymous login form's CSRF tokens, keyed from the secret key by a separate derivation.
    pub fn login_token_signer(&self) -> Result<LoginTokenSigner, SecretBoxError> {
        let bytes = decode_key(self.secret_key.expose_secret())
            .map_err(|_| SecretBoxError::InvalidKeyLength)?;
        Ok(LoginTokenSigner::new(&bytes))
    }
}

fn reject_placeholder(name: &'static str, value: &str) -> Result<(), ConfigError> {
    let lowered = value.to_ascii_lowercase();
    if PLACEHOLDERS
        .iter()
        .any(|placeholder| lowered.contains(placeholder))
    {
        return Err(ConfigError::Placeholder(name));
    }
    Ok(())
}

fn decode_key(text: &str) -> Result<Vec<u8>, ConfigError> {
    let bytes = STANDARD
        .decode(text)
        .map_err(|_| ConfigError::Invalid("LIMES_SECRET_KEY_FILE", "expected base64"))?;
    if bytes.len() != KEY_LEN {
        return Err(ConfigError::Invalid(
            "LIMES_SECRET_KEY_FILE",
            "expected 32 bytes of key material",
        ));
    }
    if bytes.iter().all(|byte| *byte == bytes[0]) {
        return Err(ConfigError::Invalid(
            "LIMES_SECRET_KEY_FILE",
            "key material is not random",
        ));
    }
    Ok(bytes)
}

fn parse_allowed_hosts(text: &str) -> Result<Vec<String>, ConfigError> {
    let hosts: Vec<String> = text
        .split(',')
        .map(|host| host.trim().to_ascii_lowercase())
        .collect();
    let is_valid = |host: &String| {
        !host.is_empty()
            && !host.contains('*')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    };
    if hosts.is_empty() || !hosts.iter().all(is_valid) {
        return Err(ConfigError::Invalid(
            "LIMES_ALLOWED_HOSTS",
            "list of plain host names, no wildcard",
        ));
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const GOOD_KEY: &str = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq8w="; // 32 non-uniform bytes

    fn env(pairs: &[(&'static str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn good() -> Vec<(&'static str, &'static str)> {
        vec![
            ("DATABASE_URL", "postgres://limes:s3cr3tpw@db/limes"),
            ("LIMES_ALLOWED_HOSTS", "limes.example.org, localhost"),
            ("LIMES_SECRET_KEY_FILE", "/run/secrets/key"),
        ]
    }

    fn key_file(content: &'static str) -> impl Fn(&str) -> Option<String> {
        move |_| Some(content.to_owned())
    }

    fn load(pairs: &[(&'static str, &str)], key: &'static str) -> Result<Config, ConfigError> {
        Config::load(env(pairs), key_file(key))
    }

    #[test]
    fn a_complete_configuration_loads_with_defaults() {
        let config = load(&good(), GOOD_KEY).unwrap();
        assert_eq!(config.bind.to_string(), "127.0.0.1:8080");
        assert_eq!(config.allowed_hosts, ["limes.example.org", "localhost"]);
        assert!(config.secret_box_key().is_ok());
        assert!(config.login_token_signer().is_ok());
    }

    #[test]
    fn the_database_url_can_come_from_a_file() {
        let pairs: Vec<_> = good()
            .into_iter()
            .filter(|(key, _)| *key != "DATABASE_URL")
            .chain([("DATABASE_URL_FILE", "/run/secrets/database_url")])
            .collect();
        let read_file = |path: &str| match path {
            "/run/secrets/database_url" => Some("postgres://limes:s3cr3tpw@db/limes\n".to_owned()),
            _ => Some(GOOD_KEY.to_owned()),
        };
        assert!(Config::load(env(&pairs), read_file).is_ok());
        let unreadable =
            |path: &str| (path != "/run/secrets/database_url").then(|| GOOD_KEY.to_owned());
        assert_eq!(
            Config::load(env(&pairs), unreadable).unwrap_err(),
            ConfigError::Invalid("DATABASE_URL_FILE", "cannot read the file or it is empty")
        );
    }

    #[test]
    fn the_cookie_is_secure_unless_the_server_is_loopback_only() {
        assert!(!load(&good(), GOOD_KEY).unwrap().cookie_secure);
        let mut public = good();
        public.push(("LIMES_BIND", "0.0.0.0:8080"));
        assert!(load(&public, GOOD_KEY).unwrap().cookie_secure);
        public.push(("LIMES_COOKIE_SECURE", "false"));
        assert!(!load(&public, GOOD_KEY).unwrap().cookie_secure);
        let mut bad = good();
        bad.push(("LIMES_COOKIE_SECURE", "maybe"));
        assert!(load(&bad, GOOD_KEY).is_err());
    }

    #[test]
    fn trusted_proxies_are_listed_and_default_to_none() {
        assert!(load(&good(), GOOD_KEY).unwrap().trusted_proxies.is_empty());
        let mut proxied = good();
        proxied.push(("LIMES_TRUSTED_PROXIES", "10.0.0.0/8, 127.0.0.1"));
        assert_eq!(
            load(&proxied, GOOD_KEY).unwrap().trusted_proxies,
            ["10.0.0.0/8", "127.0.0.1"]
        );
    }

    #[test]
    fn missing_required_values_stop_start_up() {
        for name in [
            "DATABASE_URL",
            "LIMES_ALLOWED_HOSTS",
            "LIMES_SECRET_KEY_FILE",
        ] {
            let pairs: Vec<_> = good().into_iter().filter(|(key, _)| *key != name).collect();
            assert!(
                matches!(load(&pairs, GOOD_KEY), Err(ConfigError::Missing(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn placeholders_are_refused() {
        let mut pairs = good();
        pairs[0] = ("DATABASE_URL", "postgres://limes:change-me@db/limes");
        assert_eq!(
            load(&pairs, GOOD_KEY).unwrap_err(),
            ConfigError::Placeholder("DATABASE_URL")
        );
        assert_eq!(
            load(&good(), "change-me").unwrap_err(),
            ConfigError::Placeholder("LIMES_SECRET_KEY_FILE")
        );
    }

    #[test]
    fn weak_or_malformed_keys_are_refused() {
        for key in [
            "",
            "not base64!",
            "AAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ] {
            assert!(
                matches!(
                    load(&good(), key),
                    Err(ConfigError::Invalid(..) | ConfigError::Missing(_))
                ),
                "{key:?}"
            );
        }
    }

    #[test]
    fn wildcard_and_odd_allowed_hosts_are_refused() {
        for hosts in [
            "*",
            "*.example.org",
            "a.example.org,*",
            "",
            "a b",
            "http://a.example.org",
            "a.example.org,,b.example.org",
        ] {
            let mut pairs = good();
            pairs[1] = ("LIMES_ALLOWED_HOSTS", hosts);
            assert!(load(&pairs, GOOD_KEY).is_err(), "{hosts:?}");
        }
    }

    #[test]
    fn a_bad_bind_address_is_refused() {
        let mut pairs = good();
        pairs.push(("LIMES_BIND", "everywhere"));
        assert_eq!(
            load(&pairs, GOOD_KEY).unwrap_err(),
            ConfigError::Invalid("LIMES_BIND", "expected host:port")
        );
    }

    #[test]
    fn debug_output_hides_secrets() {
        let shown = format!("{:?}", load(&good(), GOOD_KEY).unwrap());
        for secret in ["s3cr3tpw", GOOD_KEY, "postgres://"] {
            assert!(!shown.contains(secret), "{secret}");
        }
    }
}
