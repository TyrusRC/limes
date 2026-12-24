//! `limes serve`: the web server.

use limes_auth::client_ip::Cidr;
use limes_auth::{
    GuardedTransport, OidcSettings,
    groups::{GroupMapping, ProjectGrant},
    sso::{OidcService, SsoPolicy},
};
use limes_config::Config;
use limes_mcp::McpContext;
use limes_web::geo::GeoIp;
use limes_web::{AppState, SsoSetup, WebConfig};
use secrecy::ExposeSecret;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use limes_db::sessions;
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

/// Connections of the web server's pool.
const WEB_POOL_CONNECTIONS: u32 = 10;
/// How often expired sessions are deleted.
const SESSION_PURGE_INTERVAL: Duration = Duration::from_secs(10 * 60);

pub async fn run() -> Result<(), String> {
    let config = Config::from_env().map_err(|error| error.to_string())?;
    let trusted_proxies = config
        .trusted_proxies
        .iter()
        .map(|entry| {
            entry
                .parse::<Cidr>()
                .map_err(|_| format!("LIMES_TRUSTED_PROXIES: {entry:?} is not an address or range"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let pool = crate::connect_with(&config, WEB_POOL_CONNECTIONS).await?;
    let login_tokens = config
        .login_token_signer()
        .map_err(|_| "the secret key cannot be used".to_owned())?;
    let (stop_sender, stop_receiver) = watch::channel(false);
    let purger = tokio::spawn(purge_expired_sessions(
        pool.clone(),
        SESSION_PURGE_INTERVAL,
        stop_receiver,
    ));
    let mcp_pool = pool.clone();
    let api_pool = pool.clone();
    let mut state = AppState::new(
        pool,
        WebConfig {
            allowed_hosts: config.allowed_hosts.clone(),
            cookie_secure: config.cookie_secure,
            trusted_proxies: trusted_proxies.clone(),
        },
        login_tokens,
    );
    let secrets = config
        .secret_box_key()
        .ok()
        .and_then(|key| limes_crypto::SecretBox::new(vec![key]).ok())
        .ok_or_else(|| "the secret key cannot be used".to_owned())?;
    state = state.with_secrets(secrets);
    if let Some(directory) = std::env::var_os("LIMES_GEOIP_DIR").filter(|value| !value.is_empty()) {
        let (geo, problems) = GeoIp::load(std::path::Path::new(&directory));
        for problem in problems {
            tracing::warn!(%problem, "a location database could not be read");
        }
        tracing::info!(loaded = geo.is_loaded(), "location databases");
        state = state.with_geoip(geo);
    }
    if let Some(oidc) = &config.oidc {
        // The provider is reached only through the guarded transport (https, public addresses, pinned, no redirects).
        let settings = OidcSettings {
            issuer: oidc.issuer.clone(),
            client_id: oidc.client_id.clone(),
            client_secret: oidc
                .client_secret
                .as_ref()
                .map(|secret| secret.expose_secret().to_owned()),
            redirect_url: oidc.redirect_url.clone(),
            extra_scopes: oidc.extra_scopes.clone(),
            groups_claim: oidc.groups.as_ref().map(|groups| groups.claim.clone()),
        };
        state = state.with_sso(SsoSetup {
            flow: Arc::new(OidcService::new(GuardedTransport::new(), settings)),
            policy: SsoPolicy {
                link_by_email: oidc.link_by_email,
                auto_provision: oidc.auto_provision,
                allowed_email_domains: oidc.allowed_email_domains.clone(),
                groups: oidc.groups.as_ref().map(|groups| GroupMapping {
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
            local_login: config.local_login,
        });
    }
    let mut app = limes_web::router(state);
    // One set of limits for both machine interfaces: a token has a single budget, whichever one it calls.
    let shared = limes_query::Shared::new(limes_query::LimitConfig::default());
    if config.mcp_enabled {
        let context = McpContext::with_shared(mcp_pool, config.mcp_writes_enabled, shared.clone());
        app = app.merge(limes_mcp::router(
            context,
            config.allowed_hosts.clone(),
            trusted_proxies.clone(),
        ));
    }
    if config.api_enabled {
        let context =
            limes_api::ApiContext::with_shared(api_pool, config.api_writes_enabled, shared);
        app = app.merge(limes_api::router(
            context,
            config.allowed_hosts.clone(),
            trusted_proxies,
        ));
    }
    let listener = TcpListener::bind(config.bind)
        .await
        .map_err(|error| format!("cannot listen on {}: {error}", config.bind))?;
    tracing::info!(bind = %config.bind, secure_cookie = config.cookie_secure, "serving");
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;
    stop_purger(stop_sender, purger).await;
    served.map_err(|error| format!("server error: {error}"))
}

async fn stop_purger(stop: watch::Sender<bool>, purger: JoinHandle<()>) {
    // The task may already be gone; either way there is nothing left to wait for.
    let _ = stop.send(true);
    let _ = purger.await;
}

/// Deletes expired and idle sessions every `period` until `stop` turns true. A failed purge is logged and retried
/// at the next tick; it never stops the server.
pub async fn purge_expired_sessions(
    pool: PgPool,
    period: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => match sessions::purge_expired(&pool).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "purged expired sessions"),
                Err(error) => tracing::error!(%error, "purging expired sessions failed"),
            },
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
        }
    }
}

async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        () = terminate => {},
    }
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn the_purge_task_removes_expired_sessions_and_stops_on_request(pool: PgPool) {
        sessions::create(&pool, &[1u8; 32], None, "live")
            .await
            .unwrap();
        sessions::create(&pool, &[2u8; 32], None, "expired")
            .await
            .unwrap();
        sqlx::query(
            "UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE id_hash = $1",
        )
        .bind([2u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();

        let (stop_sender, stop_receiver) = watch::channel(false);
        let task = tokio::spawn(purge_expired_sessions(
            pool.clone(),
            Duration::from_millis(20),
            stop_receiver,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop_purger(stop_sender, task).await;

        let remaining: Vec<Vec<u8>> = sqlx::query_scalar("SELECT id_hash FROM sessions")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(remaining, vec![vec![1u8; 32]]);
    }
}
