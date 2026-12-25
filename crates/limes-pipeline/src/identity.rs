//! The database-backed [`IdentityProvider`]: opens the sealed header values of `scan_identity_headers`.

use crate::plan::OobServer;
use crate::sink::{BoxFuture, IdentityError, IdentityHeader, IdentityProvider};
use limes_crypto::SecretBox;
use limes_db::oob;
use limes_db::scan_identity::{self, StoredHeader, seal_context};
use limes_exec::MIN_SECRET_LEN;
use sqlx::PgPool;
use std::sync::Arc;

const USER_AGENT: &str = "User-Agent";

/// Reads the project's scan identity and the asset's overrides. Without a secret key, a project that has secret
/// headers fails its jobs (fail closed, rather than scanning unauthenticated by surprise); plain headers still work.
pub struct DatabaseIdentity {
    pool: PgPool,
    secrets: Option<Arc<SecretBox>>,
}

impl DatabaseIdentity {
    pub fn new(pool: PgPool, secrets: Option<Arc<SecretBox>>) -> Self {
        Self { pool, secrets }
    }

    fn open(&self, project_id: i64, stored: StoredHeader) -> Result<IdentityHeader, IdentityError> {
        if let Some(value) = stored.plain_value {
            return Ok(IdentityHeader {
                name: stored.name,
                value,
                is_secret: false,
            });
        }
        let (Some(sealed), Some(secrets)) = (stored.sealed_value, self.secrets.as_ref()) else {
            return Err(IdentityError);
        };
        let sealed = String::from_utf8(sealed).map_err(|_| IdentityError)?;
        let opened = secrets
            .decrypt(&sealed, &seal_context(project_id, stored.id))
            .map_err(|_| IdentityError)?;
        let value = String::from_utf8(opened.to_vec()).map_err(|_| IdentityError)?;
        Ok(IdentityHeader {
            name: stored.name,
            value,
            is_secret: true,
        })
    }
}

impl IdentityProvider for DatabaseIdentity {
    fn oob_server<'a>(
        &'a self,
        project_id: i64,
    ) -> BoxFuture<'a, Result<Option<OobServer>, IdentityError>> {
        Box::pin(async move {
            let Some(stored) = oob::get(&self.pool, project_id)
                .await
                .map_err(|_| IdentityError)?
            else {
                return Ok(None);
            };
            let token = match stored.sealed_token {
                None => None,
                Some(sealed) => {
                    let secrets = self.secrets.as_ref().ok_or(IdentityError)?;
                    let opened = secrets
                        .decrypt(&sealed, &oob::seal_context(project_id))
                        .map_err(|_| IdentityError)?;
                    let token = String::from_utf8(opened.to_vec()).map_err(|_| IdentityError)?;
                    // Too short to redact: left out rather than failing the stage.
                    Some(token).filter(|token| token.len() >= MIN_SECRET_LEN)
                }
            };
            Ok(Some(OobServer {
                url: stored.url,
                token,
            }))
        })
    }

    fn headers<'a>(
        &'a self,
        project_id: i64,
        asset_id: i64,
    ) -> BoxFuture<'a, Result<Vec<IdentityHeader>, IdentityError>> {
        Box::pin(async move {
            let effective = scan_identity::load_effective(&self.pool, project_id, asset_id)
                .await
                .map_err(|_| IdentityError)?;
            let mut headers = Vec::new();
            let overrides_user_agent = effective
                .headers
                .iter()
                .any(|stored| stored.name.eq_ignore_ascii_case(USER_AGENT));
            if let Some(user_agent) = effective.user_agent.filter(|_| !overrides_user_agent) {
                headers.push(IdentityHeader {
                    name: USER_AGENT.to_owned(),
                    value: user_agent,
                    is_secret: false,
                });
            }
            for stored in effective.headers {
                headers.push(self.open(project_id, stored)?);
            }
            Ok(headers)
        })
    }
}
