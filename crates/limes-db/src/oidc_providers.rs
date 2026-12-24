//! The one OpenID Connect provider set up in the web pages. The client secret is SecretBox ciphertext: nothing
//! here sees it in the clear, and [`Provider`] has no `Debug` output of it.

use sqlx::PgExecutor;

use crate::DbError;

#[derive(Clone, sqlx::FromRow)]
pub struct Provider {
    /// Set by the database on every save; ignored by [`save`].
    pub version: i64,
    pub enabled: bool,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    /// `None` for a public client.
    pub client_secret_sealed: Option<String>,
    pub redirect_url: String,
    pub scopes: String,
    pub email_claim: String,
    pub name_claim: String,
    pub groups_claim: String,
    pub trust_email_claim: bool,
    pub admin_groups: String,
    pub project_groups: String,
    pub allowed_email_domains: String,
    pub link_by_email: bool,
    pub auto_provision: bool,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
}

pub async fn get(executor: impl PgExecutor<'_>) -> Result<Option<Provider>, DbError> {
    Ok(sqlx::query_as(
        "SELECT version, enabled, display_name, issuer_url, client_id, client_secret_sealed, redirect_url,
                scopes, email_claim, name_claim, groups_claim, trust_email_claim, admin_groups, project_groups,
                allowed_email_domains, link_by_email, auto_provision, authorization_endpoint, token_endpoint,
                jwks_uri, userinfo_endpoint
         FROM oidc_providers WHERE id = 1",
    )
    .fetch_optional(executor)
    .await?)
}

/// Creates or replaces the provider.
pub async fn save(executor: impl PgExecutor<'_>, provider: &Provider) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO oidc_providers (id, enabled, display_name, issuer_url, client_id, client_secret_sealed,
             redirect_url, scopes, email_claim, name_claim, groups_claim, trust_email_claim, admin_groups,
             project_groups, allowed_email_domains, link_by_email, auto_provision, authorization_endpoint,
             token_endpoint, jwks_uri, userinfo_endpoint)
         VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
         ON CONFLICT (id) DO UPDATE SET
             version = excluded.version, enabled = excluded.enabled, display_name = excluded.display_name,
             issuer_url = excluded.issuer_url, client_id = excluded.client_id,
             client_secret_sealed = excluded.client_secret_sealed, redirect_url = excluded.redirect_url,
             scopes = excluded.scopes, email_claim = excluded.email_claim, name_claim = excluded.name_claim,
             groups_claim = excluded.groups_claim, trust_email_claim = excluded.trust_email_claim,
             admin_groups = excluded.admin_groups, project_groups = excluded.project_groups,
             allowed_email_domains = excluded.allowed_email_domains, link_by_email = excluded.link_by_email,
             auto_provision = excluded.auto_provision,
             authorization_endpoint = excluded.authorization_endpoint, token_endpoint = excluded.token_endpoint,
             jwks_uri = excluded.jwks_uri, userinfo_endpoint = excluded.userinfo_endpoint, updated_at = now()",
    )
    .bind(provider.enabled)
    .bind(&provider.display_name)
    .bind(&provider.issuer_url)
    .bind(&provider.client_id)
    .bind(&provider.client_secret_sealed)
    .bind(&provider.redirect_url)
    .bind(&provider.scopes)
    .bind(&provider.email_claim)
    .bind(&provider.name_claim)
    .bind(&provider.groups_claim)
    .bind(provider.trust_email_claim)
    .bind(&provider.admin_groups)
    .bind(&provider.project_groups)
    .bind(&provider.allowed_email_domains)
    .bind(provider.link_by_email)
    .bind(provider.auto_provision)
    .bind(&provider.authorization_endpoint)
    .bind(&provider.token_endpoint)
    .bind(&provider.jwks_uri)
    .bind(&provider.userinfo_endpoint)
    .execute(executor)
    .await?;
    Ok(())
}

/// Removes the provider, so the environment settings apply again; false when there was none.
pub async fn delete(executor: impl PgExecutor<'_>) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM oidc_providers")
        .execute(executor)
        .await?;
    Ok(result.rows_affected() == 1)
}
