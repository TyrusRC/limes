//! Process configuration, read from environment variables and secret files, validated at start-up.
//!
//! The process refuses to start on a missing or placeholder secret, a wildcard allowed host, or a malformed value
//! (fail closed). Nothing secret is ever shown by `Debug`.

mod sso;

pub use sso::{CALLBACK_PATH, GroupsConfig, OidcConfig, oidc_from};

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

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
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
    /// OpenID Connect sign-in; `None` when `LIMES_OIDC_ISSUER` is not set.
    pub oidc: Option<OidcConfig>,
    /// Whether the password form works (`LIMES_LOCAL_LOGIN`, default true). Only `false` together with SSO.
    pub local_login: bool,
    /// Whether `limes serve` mounts `/mcp` (`LIMES_MCP_ENABLED`, default false).
    pub mcp_enabled: bool,
    /// Whether `read_write` tokens may call the MCP write tools (`LIMES_MCP_WRITES_ENABLED`, default false).
    pub mcp_writes_enabled: bool,
    /// Whether `limes serve` mounts the JSON API at `/api/v1` (`LIMES_API_ENABLED`, default false).
    pub api_enabled: bool,
    /// Whether `limes serve` lets enrolled remote workers connect at `/worker/v1` (`LIMES_REMOTE_WORKERS`, default
    /// false). Needs the secure cookie profile, which says that the server is behind TLS.
    pub remote_workers: bool,
    /// Whether `read_write` tokens may start and stop scans through the API (`LIMES_API_WRITES_ENABLED`, default
    /// false).
    pub api_writes_enabled: bool,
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
            .field("oidc", &self.oidc)
            .field("local_login", &self.local_login)
            .field("mcp_enabled", &self.mcp_enabled)
            .field("mcp_writes_enabled", &self.mcp_writes_enabled)
            .field("api_enabled", &self.api_enabled)
            .field("remote_workers", &self.remote_workers)
            .field("api_writes_enabled", &self.api_writes_enabled)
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

        let oidc = sso::load(&lookup, &read_file)?;
        let local_login = sso::parse_bool("LIMES_LOCAL_LOGIN", lookup("LIMES_LOCAL_LOGIN"), true)?;
        if !local_login && oidc.is_none() {
            return Err(ConfigError::Invalid(
                "LIMES_LOCAL_LOGIN",
                "cannot be false without OIDC, nobody could sign in",
            ));
        }
        let mcp_enabled = sso::parse_bool("LIMES_MCP_ENABLED", lookup("LIMES_MCP_ENABLED"), false)?;
        let mcp_writes_enabled = sso::parse_bool(
            "LIMES_MCP_WRITES_ENABLED",
            lookup("LIMES_MCP_WRITES_ENABLED"),
            false,
        )?;
        if mcp_writes_enabled && !mcp_enabled {
            return Err(ConfigError::Invalid(
                "LIMES_MCP_WRITES_ENABLED",
                "needs LIMES_MCP_ENABLED=true",
            ));
        }
        let api_enabled = sso::parse_bool("LIMES_API_ENABLED", lookup("LIMES_API_ENABLED"), false)?;
        let api_writes_enabled = sso::parse_bool(
            "LIMES_API_WRITES_ENABLED",
            lookup("LIMES_API_WRITES_ENABLED"),
            false,
        )?;
        if api_writes_enabled && !api_enabled {
            return Err(ConfigError::Invalid(
                "LIMES_API_WRITES_ENABLED",
                "needs LIMES_API_ENABLED=true",
            ));
        }

        let remote_workers = sso::parse_bool(
            "LIMES_REMOTE_WORKERS",
            lookup("LIMES_REMOTE_WORKERS"),
            false,
        )?;
        if remote_workers && !cookie_secure {
            return Err(ConfigError::Invalid(
                "LIMES_REMOTE_WORKERS",
                "needs TLS in front of the server and LIMES_COOKIE_SECURE=true",
            ));
        }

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
            oidc,
            local_login,
            mcp_enabled,
            mcp_writes_enabled,
            api_enabled,
            remote_workers,
            api_writes_enabled,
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
    // A port never belongs here (the Host check compares the name only); `:` is allowed solely inside `[v6]`.
    let is_valid = |host: &String| {
        !host.is_empty()
            && !host.contains('*')
            && (host.starts_with('[') || !host.contains(':'))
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
    use limes_core::role::Role;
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
            "127.0.0.1:18080",
            "limes.example.org:8443",
        ] {
            let mut pairs = good();
            pairs[1] = ("LIMES_ALLOWED_HOSTS", hosts);
            assert!(load(&pairs, GOOD_KEY).is_err(), "{hosts:?}");
        }
    }

    #[test]
    fn an_ipv6_literal_in_brackets_is_still_accepted() {
        let mut pairs = good();
        pairs[1] = ("LIMES_ALLOWED_HOSTS", "[::1], localhost");
        assert!(load(&pairs, GOOD_KEY).is_ok());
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

    fn oidc_env() -> Vec<(&'static str, &'static str)> {
        let mut pairs = good();
        pairs.extend([
            ("LIMES_OIDC_ISSUER", "https://idp.example.org"),
            ("LIMES_OIDC_CLIENT_ID", "limes"),
            (
                "LIMES_OIDC_REDIRECT_URL",
                "https://limes.example.org/login/oidc/callback",
            ),
        ]);
        pairs
    }

    #[test]
    fn sso_is_off_by_default_and_local_login_cannot_be_the_only_thing_removed() {
        let config = load(&good(), GOOD_KEY).unwrap();
        assert!(config.oidc.is_none() && config.local_login);
        assert!(!config.mcp_enabled && !config.mcp_writes_enabled);
        assert!(!config.api_enabled && !config.api_writes_enabled);
        let mut locked_out = good();
        locked_out.push(("LIMES_LOCAL_LOGIN", "false"));
        assert!(load(&locked_out, GOOD_KEY).is_err());
        let mut sso_only = oidc_env();
        sso_only.push(("LIMES_LOCAL_LOGIN", "false"));
        assert!(!load(&sso_only, GOOD_KEY).unwrap().local_login);
    }

    #[test]
    fn a_complete_oidc_configuration_loads_with_safe_defaults() {
        let oidc = load(&oidc_env(), GOOD_KEY).unwrap().oidc.unwrap();
        assert_eq!(oidc.client_id, "limes");
        assert!(oidc.client_secret.is_none());
        assert!(!oidc.link_by_email && !oidc.auto_provision);
        assert!(oidc.allowed_email_domains.is_empty());
    }

    #[test]
    fn the_groups_mapping_is_off_unless_it_is_complete() {
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut pairs = oidc_env();
            pairs.extend_from_slice(extra);
            load(&pairs, GOOD_KEY).map(|config| config.oidc.unwrap())
        };
        assert!(with(&[]).unwrap().groups.is_none());
        let oidc = with(&[
            ("LIMES_OIDC_GROUPS_CLAIM", "groups"),
            (
                "LIMES_OIDC_ADMIN_GROUPS",
                "limes-admins; CN=Sec,DC=example,DC=org",
            ),
            (
                "LIMES_OIDC_PROJECT_GROUPS",
                "ops=alpha:admin;CN=Dev,DC=org=beta:read_only",
            ),
            ("LIMES_OIDC_EXTRA_SCOPES", "openid email groups"),
        ])
        .unwrap();
        assert_eq!(oidc.extra_scopes, ["email", "groups"]);
        assert_eq!(
            oidc.groups.unwrap(),
            GroupsConfig {
                claim: "groups".into(),
                admin_groups: vec!["limes-admins".into(), "CN=Sec,DC=example,DC=org".into()],
                project_roles: vec![
                    ("ops".into(), "alpha".into(), Role::Admin),
                    ("CN=Dev,DC=org".into(), "beta".into(), Role::ReadOnly),
                ],
            }
        );
        assert!(with(&[("LIMES_OIDC_GROUPS_CLAIM", "groups")]).is_err());
        assert!(with(&[("LIMES_OIDC_ADMIN_GROUPS", "a")]).is_err());
        for bad in [
            "ops",
            "ops=alpha",
            "ops=alpha:owner",
            "=alpha:admin",
            "ops=A b:admin",
        ] {
            let result = with(&[
                ("LIMES_OIDC_GROUPS_CLAIM", "groups"),
                ("LIMES_OIDC_PROJECT_GROUPS", bad),
            ]);
            assert!(result.is_err(), "{bad}");
        }
    }

    #[test]
    fn oidc_needs_its_required_values_and_a_https_callback() {
        for name in ["LIMES_OIDC_CLIENT_ID", "LIMES_OIDC_REDIRECT_URL"] {
            let pairs: Vec<_> = oidc_env()
                .into_iter()
                .filter(|(key, _)| *key != name)
                .collect();
            assert!(
                matches!(load(&pairs, GOOD_KEY), Err(ConfigError::Missing(_))),
                "{name}"
            );
        }
        for (name, value) in [
            ("LIMES_OIDC_ISSUER", "http://idp.example.org"),
            ("LIMES_OIDC_ISSUER", "https://user@idp.example.org"),
            ("LIMES_OIDC_ISSUER", "idp.example.org"),
            (
                "LIMES_OIDC_REDIRECT_URL",
                "http://limes.example.org/login/oidc/callback",
            ),
            ("LIMES_OIDC_REDIRECT_URL", "https://limes.example.org/other"),
            (
                "LIMES_OIDC_REDIRECT_URL",
                "https://limes.example.org/login/oidc/callback/x",
            ),
        ] {
            let mut pairs = oidc_env();
            pairs.push((name, value));
            // The later duplicate wins in the helper map, which is what a real environment would hold.
            assert!(load(&pairs, GOOD_KEY).is_err(), "{name}={value}");
        }
        let mut loopback = oidc_env();
        loopback.push((
            "LIMES_OIDC_REDIRECT_URL",
            "http://127.0.0.1:8080/login/oidc/callback",
        ));
        assert!(load(&loopback, GOOD_KEY).is_ok());
    }

    #[test]
    fn the_client_secret_comes_from_a_file_or_a_named_variable_and_stays_hidden() {
        let mut from_file = oidc_env();
        from_file.push(("LIMES_OIDC_CLIENT_SECRET_FILE", "/run/secrets/idp"));
        let config = Config::load(env(&from_file), |path| {
            Some(if path == "/run/secrets/idp" {
                "idp-secret-value\n".to_owned()
            } else {
                GOOD_KEY.to_owned()
            })
        })
        .unwrap();
        let secret = config
            .oidc
            .as_ref()
            .unwrap()
            .client_secret
            .as_ref()
            .unwrap();
        assert_eq!(
            secrecy::ExposeSecret::expose_secret(secret),
            "idp-secret-value"
        );
        assert!(!format!("{config:?}").contains("idp-secret-value"));

        let mut from_variable = oidc_env();
        from_variable.push(("LIMES_OIDC_CLIENT_SECRET_ENV", "MY_IDP_SECRET"));
        assert!(load(&from_variable, GOOD_KEY).is_err());
        from_variable.push(("MY_IDP_SECRET", "variable-secret-value"));
        assert!(load(&from_variable, GOOD_KEY).is_ok());

        let mut both = from_file;
        both.push(("LIMES_OIDC_CLIENT_SECRET_ENV", "MY_IDP_SECRET"));
        assert!(load(&both, GOOD_KEY).is_err());
    }

    #[test]
    fn email_domains_and_switches_are_validated() {
        let mut pairs = oidc_env();
        pairs.push((
            "LIMES_OIDC_ALLOWED_EMAIL_DOMAINS",
            "Example.org, corp.example.com",
        ));
        pairs.push(("LIMES_OIDC_LINK_BY_EMAIL", "true"));
        pairs.push(("LIMES_OIDC_AUTO_PROVISION", "true"));
        let oidc = load(&pairs, GOOD_KEY).unwrap().oidc.unwrap();
        assert_eq!(
            oidc.allowed_email_domains,
            ["example.org", "corp.example.com"]
        );
        assert!(oidc.link_by_email && oidc.auto_provision);
        for bad in ["*.example.org", "localhost", "a b.org", ".org"] {
            let mut pairs = oidc_env();
            pairs.push(("LIMES_OIDC_ALLOWED_EMAIL_DOMAINS", bad));
            assert!(load(&pairs, GOOD_KEY).is_err(), "{bad}");
        }
        let mut maybe = oidc_env();
        maybe.push(("LIMES_OIDC_AUTO_PROVISION", "maybe"));
        assert!(load(&maybe, GOOD_KEY).is_err());
    }

    #[test]
    fn mcp_writes_need_mcp() {
        let mut pairs = good();
        pairs.push(("LIMES_MCP_WRITES_ENABLED", "true"));
        assert!(load(&pairs, GOOD_KEY).is_err());
        pairs.push(("LIMES_MCP_ENABLED", "true"));
        let config = load(&pairs, GOOD_KEY).unwrap();
        assert!(config.mcp_enabled && config.mcp_writes_enabled);
    }

    #[test]
    fn remote_workers_are_off_by_default_and_need_the_secure_profile() {
        assert!(!load(&good(), GOOD_KEY).unwrap().remote_workers);
        for (secure, is_accepted) in [("false", false), ("true", true)] {
            let mut pairs = good();
            pairs.push(("LIMES_REMOTE_WORKERS", "true"));
            pairs.push(("LIMES_COOKIE_SECURE", secure));
            assert_eq!(load(&pairs, GOOD_KEY).is_ok(), is_accepted);
        }
    }

    #[test]
    fn api_writes_need_the_api() {
        let mut pairs = good();
        pairs.push(("LIMES_API_WRITES_ENABLED", "true"));
        assert!(load(&pairs, GOOD_KEY).is_err());
        pairs.push(("LIMES_API_ENABLED", "true"));
        let config = load(&pairs, GOOD_KEY).unwrap();
        assert!(config.api_enabled && config.api_writes_enabled);
    }
}
