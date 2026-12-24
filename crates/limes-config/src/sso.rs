//! OpenID Connect sign-in settings. SSO is off unless `LIMES_OIDC_ISSUER` is set; then the client id and the
//! redirect URL are required too. The client secret comes from a file (`LIMES_OIDC_CLIENT_SECRET_FILE`) or from
//! the environment variable *named* by `LIMES_OIDC_CLIENT_SECRET_ENV`, never from a plain value in the config.

use limes_core::role::Role;
use secrecy::SecretString;

use crate::{ConfigError, reject_placeholder};

/// The only path the callback route answers on; the redirect URL must end with it.
pub const CALLBACK_PATH: &str = "/login/oidc/callback";
const MAX_URL_CHARS: usize = 500;
const MAX_CLIENT_ID_CHARS: usize = 255;

pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    /// `None` for a public client (PKCE only).
    pub client_secret: Option<SecretString>,
    pub redirect_url: String,
    /// Lowercase domains; empty means any.
    pub allowed_email_domains: Vec<String>,
    pub link_by_email: bool,
    pub auto_provision: bool,
    /// Scopes to ask for on top of `openid`.
    pub extra_scopes: Vec<String>,
    /// Rights from the provider's groups; `None` (the default) is off.
    pub groups: Option<GroupsConfig>,
}

/// Which ID-token claim lists the groups, and what each group gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupsConfig {
    pub claim: String,
    pub admin_groups: Vec<String>,
    /// (group, project slug, role)
    pub project_roles: Vec<(String, String, Role)>,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("redirect_url", &self.redirect_url)
            .field("allowed_email_domains", &self.allowed_email_domains)
            .field("link_by_email", &self.link_by_email)
            .field("auto_provision", &self.auto_provision)
            .field("extra_scopes", &self.extra_scopes)
            .field("groups", &self.groups)
            .finish()
    }
}

pub(crate) fn parse_bool(
    name: &'static str,
    value: Option<String>,
    default: bool,
) -> Result<bool, ConfigError> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(ConfigError::Invalid(name, "expected true or false")),
    }
}

fn http_url(
    name: &'static str,
    text: &str,
    allow_cleartext_loopback: bool,
) -> Result<(), ConfigError> {
    let invalid = ConfigError::Invalid(name, "expected an https URL");
    if text.len() > MAX_URL_CHARS
        || text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(invalid);
    }
    let rest = if let Some(rest) = text.strip_prefix("https://") {
        rest
    } else if let Some(rest) = text.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or_default();
        if !(allow_cleartext_loopback && matches!(host, "localhost" | "127.0.0.1")) {
            return Err(invalid);
        }
        rest
    } else {
        return Err(invalid);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid);
    }
    Ok(())
}

fn parse_domains(text: &str) -> Result<Vec<String>, ConfigError> {
    let invalid = ConfigError::Invalid("LIMES_OIDC_ALLOWED_EMAIL_DOMAINS", "list of plain domains");
    text.split(',')
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .map(|domain| {
            let valid = !domain.starts_with('.')
                && !domain.ends_with('.')
                && domain.contains('.')
                && domain
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            valid
                .then(|| domain.to_ascii_lowercase())
                .ok_or(invalid.clone())
        })
        .collect()
}

const MAX_CLAIM_CHARS: usize = 200;

/// Items separated by `;`, because group names such as LDAP distinguished names contain commas.
fn semicolon_list(text: &str) -> impl Iterator<Item = &str> {
    text.split(';')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// `group=project:role`. The group may contain `=` and `:` itself, so the text is read from its end.
fn parse_project_role(item: &str) -> Option<(String, String, Role)> {
    let (group, grant) = item.rsplit_once('=')?;
    let (slug, role) = grant.split_once(':')?;
    let (group, slug) = (group.trim(), slug.trim());
    let is_slug = !slug.is_empty()
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let role = role.trim().parse().ok()?;
    (!group.is_empty() && is_slug).then(|| (group.to_owned(), slug.to_owned(), role))
}

fn parse_groups(
    present: &impl Fn(&str) -> Option<String>,
) -> Result<Option<GroupsConfig>, ConfigError> {
    let claim = present("LIMES_OIDC_GROUPS_CLAIM");
    let admin_groups: Vec<String> = present("LIMES_OIDC_ADMIN_GROUPS")
        .map(|text| semicolon_list(&text).map(str::to_owned).collect())
        .unwrap_or_default();
    let project_roles = present("LIMES_OIDC_PROJECT_GROUPS")
        .map(|text| {
            semicolon_list(&text)
                .map(parse_project_role)
                .collect::<Option<Vec<_>>>()
                .ok_or(ConfigError::Invalid(
                    "LIMES_OIDC_PROJECT_GROUPS",
                    "expected group=project:role; ..., with role read_only, standard or admin",
                ))
        })
        .transpose()?
        .unwrap_or_default();
    let has_mapping = !admin_groups.is_empty() || !project_roles.is_empty();
    match claim {
        None if has_mapping => Err(ConfigError::Missing("LIMES_OIDC_GROUPS_CLAIM")),
        None => Ok(None),
        Some(_) if !has_mapping => Err(ConfigError::Invalid(
            "LIMES_OIDC_GROUPS_CLAIM",
            "needs LIMES_OIDC_ADMIN_GROUPS or LIMES_OIDC_PROJECT_GROUPS",
        )),
        Some(claim)
            if claim.chars().count() > MAX_CLAIM_CHARS || claim.chars().any(char::is_control) =>
        {
            Err(ConfigError::Invalid(
                "LIMES_OIDC_GROUPS_CLAIM",
                "too long or has control characters",
            ))
        }
        Some(claim) => Ok(Some(GroupsConfig {
            claim,
            admin_groups,
            project_roles,
        })),
    }
}

/// Scope names separated by spaces (RFC 6749: printable ASCII without quotes and backslashes).
fn parse_scopes(text: &str) -> Result<Vec<String>, ConfigError> {
    let is_valid = |scope: &str| {
        scope
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
    };
    if !text.split_whitespace().all(is_valid) {
        return Err(ConfigError::Invalid(
            "LIMES_OIDC_EXTRA_SCOPES",
            "expected scope names separated by spaces",
        ));
    }
    Ok(text
        .split_whitespace()
        .filter(|scope| *scope != "openid")
        .map(str::to_owned)
        .collect())
}

/// The same checks as for the `LIMES_OIDC_*` variables, for settings that come from somewhere else (the web
/// pages): `lookup` answers to the variable names. `None` when it gives no issuer.
pub fn oidc_from(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<OidcConfig>, ConfigError> {
    load(&lookup, &|_| None)
}

pub(crate) fn load(
    lookup: &impl Fn(&str) -> Option<String>,
    read_file: &impl Fn(&str) -> Option<String>,
) -> Result<Option<OidcConfig>, ConfigError> {
    let present = |name: &str| {
        lookup(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let Some(issuer) = present("LIMES_OIDC_ISSUER") else {
        return Ok(None);
    };
    http_url("LIMES_OIDC_ISSUER", &issuer, false)?;
    let client_id =
        present("LIMES_OIDC_CLIENT_ID").ok_or(ConfigError::Missing("LIMES_OIDC_CLIENT_ID"))?;
    if client_id.chars().count() > MAX_CLIENT_ID_CHARS || client_id.chars().any(char::is_control) {
        return Err(ConfigError::Invalid(
            "LIMES_OIDC_CLIENT_ID",
            "too long or has control characters",
        ));
    }
    let redirect_url = present("LIMES_OIDC_REDIRECT_URL")
        .ok_or(ConfigError::Missing("LIMES_OIDC_REDIRECT_URL"))?;
    http_url("LIMES_OIDC_REDIRECT_URL", &redirect_url, true)?;
    let path_end = redirect_url.find(['?', '#']).unwrap_or(redirect_url.len());
    if !redirect_url[..path_end].ends_with(CALLBACK_PATH) {
        return Err(ConfigError::Invalid(
            "LIMES_OIDC_REDIRECT_URL",
            "must end with /login/oidc/callback",
        ));
    }

    let client_secret = match (
        present("LIMES_OIDC_CLIENT_SECRET_FILE"),
        present("LIMES_OIDC_CLIENT_SECRET_ENV"),
    ) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::Invalid(
                "LIMES_OIDC_CLIENT_SECRET_FILE",
                "set either the file or the variable name, not both",
            ));
        }
        (Some(path), None) => Some(
            read_file(&path)
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty())
                .ok_or(ConfigError::Invalid(
                    "LIMES_OIDC_CLIENT_SECRET_FILE",
                    "cannot read the file or it is empty",
                ))?,
        ),
        (None, Some(variable)) => Some(present(&variable).ok_or(ConfigError::Invalid(
            "LIMES_OIDC_CLIENT_SECRET_ENV",
            "the named variable is not set",
        ))?),
        (None, None) => None,
    };
    if let Some(secret) = &client_secret {
        reject_placeholder("LIMES_OIDC_CLIENT_SECRET_FILE", secret)?;
    }

    Ok(Some(OidcConfig {
        issuer,
        client_id,
        client_secret: client_secret.map(SecretString::from),
        redirect_url,
        allowed_email_domains: parse_domains(
            &lookup("LIMES_OIDC_ALLOWED_EMAIL_DOMAINS").unwrap_or_default(),
        )?,
        link_by_email: parse_bool(
            "LIMES_OIDC_LINK_BY_EMAIL",
            lookup("LIMES_OIDC_LINK_BY_EMAIL"),
            false,
        )?,
        auto_provision: parse_bool(
            "LIMES_OIDC_AUTO_PROVISION",
            lookup("LIMES_OIDC_AUTO_PROVISION"),
            false,
        )?,
        extra_scopes: parse_scopes(&lookup("LIMES_OIDC_EXTRA_SCOPES").unwrap_or_default())?,
        groups: parse_groups(&present)?,
    }))
}
