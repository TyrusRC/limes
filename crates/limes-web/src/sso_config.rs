//! Which single sign-on is in force. A provider saved in the web pages replaces the `LIMES_OIDC_*` settings,
//! whether it is enabled or not; without one those apply. The row is read at each use, so every web process follows
//! a change at once; the connection (and its discovery cache) is rebuilt only when the row's version moved.

use std::sync::Arc;

use limes_auth::{
    ClaimMapping, OidcSettings,
    groups::{GroupMapping, ProjectGrant},
    sso::{SsoConnector, SsoPolicy},
};
use limes_config::{ConfigError, OidcConfig, oidc_from};
use limes_db::oidc_providers::{self, Provider};
use secrecy::{ExposeSecret, SecretString};

use crate::{AppState, SsoSetup, error::AppError};

/// What the sealed client secret is bound to.
pub(crate) const SECRET_CONTEXT: &str = "oidc_providers:1:client_secret";
/// The button says "Sign in with ..." and this, for a provider set up by environment variables.
const ENVIRONMENT_LABEL: &str = "single sign-on";

/// The sign-in setup made from checked settings, however they were given.
pub fn sso_setup(
    connector: &dyn SsoConnector,
    config: &OidcConfig,
    claims: ClaimMapping,
    local_login: bool,
) -> SsoSetup {
    let settings = OidcSettings {
        issuer: config.issuer.clone(),
        client_id: config.client_id.clone(),
        client_secret: config
            .client_secret
            .as_ref()
            .map(|secret| secret.expose_secret().to_owned()),
        redirect_url: config.redirect_url.clone(),
        extra_scopes: config.extra_scopes.clone(),
        groups_claim: config.groups.as_ref().map(|groups| groups.claim.clone()),
        claims,
    };
    SsoSetup {
        flow: connector.connect(settings),
        policy: SsoPolicy {
            link_by_email: config.link_by_email,
            auto_provision: config.auto_provision,
            allowed_email_domains: config.allowed_email_domains.clone(),
            groups: config.groups.as_ref().map(|groups| GroupMapping {
                admin_groups: groups.admin_groups.clone(),
                project_grants: groups
                    .project_roles
                    .iter()
                    .map(|(group, slug, role)| ProjectGrant {
                        group: group.clone(),
                        slug: slug.clone(),
                        role: *role,
                    })
                    .collect(),
            }),
        },
        local_login,
        label: ENVIRONMENT_LABEL.to_owned(),
    }
}

/// Runs a saved provider through the checks of the environment settings. `secret` is only checked and carried.
pub(crate) fn config_of(
    provider: &Provider,
    secret: Option<&SecretString>,
) -> Result<OidcConfig, ConfigError> {
    const SECRET_VARIABLE: &str = "SAVED_CLIENT_SECRET";
    // Group entries may be written one per line.
    let entries = |text: &str| text.replace(['\r', '\n'], ";");
    let lookup = |name: &str| {
        Some(match name {
            "LIMES_OIDC_ISSUER" => provider.issuer_url.clone(),
            "LIMES_OIDC_CLIENT_ID" => provider.client_id.clone(),
            "LIMES_OIDC_REDIRECT_URL" => provider.redirect_url.clone(),
            "LIMES_OIDC_CLIENT_SECRET_ENV" => secret.map(|_| SECRET_VARIABLE.to_owned())?,
            SECRET_VARIABLE => secret?.expose_secret().to_owned(),
            "LIMES_OIDC_EXTRA_SCOPES" => provider.scopes.clone(),
            "LIMES_OIDC_GROUPS_CLAIM" => provider.groups_claim.clone(),
            "LIMES_OIDC_ADMIN_GROUPS" => entries(&provider.admin_groups),
            "LIMES_OIDC_PROJECT_GROUPS" => entries(&provider.project_groups),
            "LIMES_OIDC_ALLOWED_EMAIL_DOMAINS" => {
                entries(&provider.allowed_email_domains).replace(';', ",")
            }
            "LIMES_OIDC_LINK_BY_EMAIL" => provider.link_by_email.to_string(),
            "LIMES_OIDC_AUTO_PROVISION" => provider.auto_provision.to_string(),
            _ => return None,
        })
    };
    oidc_from(lookup)?.ok_or(ConfigError::Missing("LIMES_OIDC_ISSUER"))
}

pub(crate) fn claims_of(provider: &Provider) -> ClaimMapping {
    let named = |text: &str| Some(text.to_owned()).filter(|text| !text.is_empty());
    ClaimMapping {
        email: named(&provider.email_claim),
        name: named(&provider.name_claim),
        trust_email: provider.trust_email_claim,
    }
}

impl AppState {
    /// The single sign-on to use now, if any. A saved provider that cannot be used (for example after the secret
    /// key changed) means no single sign-on, never a quiet return to the environment settings.
    pub(crate) async fn active_sso(&self) -> Result<Option<Arc<SsoSetup>>, AppError> {
        let Some(provider) = oidc_providers::get(&self.pool).await? else {
            return Ok(self.sso.clone());
        };
        if !provider.enabled {
            return Ok(None);
        }
        let mut cache = self.sso_cache.lock().await;
        if let Some((version, setup)) = cache.as_ref()
            && *version == provider.version
        {
            return Ok(Some(setup.clone()));
        }
        match self.saved_setup(&provider) {
            Ok(setup) => {
                let setup = Arc::new(setup);
                *cache = Some((provider.version, setup.clone()));
                Ok(Some(setup))
            }
            Err(reason) => {
                tracing::error!(reason, "the saved single sign-on settings cannot be used");
                Ok(None)
            }
        }
    }

    fn saved_setup(&self, provider: &Provider) -> Result<SsoSetup, &'static str> {
        let secret = match &provider.client_secret_sealed {
            None => None,
            Some(sealed) => {
                let secrets = self.secrets.as_ref().ok_or("no secret key")?;
                let plain = secrets
                    .decrypt(sealed, SECRET_CONTEXT)
                    .map_err(|_| "the client secret cannot be decrypted")?;
                let text =
                    std::str::from_utf8(&plain).map_err(|_| "the client secret is not text")?;
                Some(SecretString::from(text.to_owned()))
            }
        };
        let config =
            config_of(provider, secret.as_ref()).map_err(|_| "the settings are not valid")?;
        let mut setup = sso_setup(
            self.connector.as_ref(),
            &config,
            claims_of(provider),
            self.has_local_login(),
        );
        setup.label.clone_from(&provider.display_name);
        Ok(setup)
    }
}
