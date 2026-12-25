//! `limes serve`: the web server.

use limes_auth::GuardedTransport;
use limes_auth::client_ip::Cidr;
use limes_config::Config;
use limes_mcp::McpContext;
use limes_web::geo::GeoIp;
use limes_web::{AppState, WebConfig};
use std::net::SocketAddr;
use std::time::Duration;

use limes_db::sessions;
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

/// Connections of the web server's pool.
const WEB_POOL_CONNECTIONS: u32 = 10;
/// How often expired sessions are deleted.
const SESSION_PURGE_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// How often jobs of workers that disappeared are given back.
const REAP_INTERVAL: Duration = Duration::from_secs(30);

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
    let remote_pool = pool.clone();
    let mut state = AppState::new(
        pool,
        WebConfig {
            allowed_hosts: config.allowed_hosts.clone(),
            cookie_secure: config.cookie_secure,
            trusted_proxies: trusted_proxies.clone(),
            remote_workers: config.remote_workers,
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
        state = state.with_sso(limes_web::sso_setup(
            &GuardedTransport::new(),
            oidc,
            Default::default(),
            config.local_login,
        ));
    }
    let mut machines = axum::Router::new();
    // One set of limits for both machine interfaces: a token has a single budget, whichever one it calls.
    let shared = limes_query::Shared::new(limes_query::LimitConfig::default())
        .with_remote_workers(config.remote_workers);
    if config.mcp_enabled {
        let context = McpContext::with_shared(mcp_pool, config.mcp_writes_enabled, shared.clone());
        machines = machines.merge(limes_mcp::router(
            context,
            config.allowed_hosts.clone(),
            trusted_proxies.clone(),
        ));
    }
    if config.api_enabled {
        let context =
            limes_api::ApiContext::with_shared(api_pool, config.api_writes_enabled, shared);
        machines = machines.merge(limes_api::router(
            context,
            config.allowed_hosts.clone(),
            trusted_proxies.clone(),
        ));
    }
    // Also with remote workers off: they may have been switched off while one held a job, and a server without a worker of
    // its own has nobody else to give it back.
    let reaper = tokio::spawn(reap_leases(
        remote_pool.clone(),
        REAP_INTERVAL,
        stop_sender.subscribe(),
    ));
    if config.remote_workers {
        let ports = std::env::var("LIMES_GROMA_PORTS").ok();
        let ports = ports
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty());
        let gateway = limes_pipeline::remote::Gateway::new(remote_pool, ports)
            .map_err(|_| "LIMES_GROMA_PORTS: expected nmap-style ports such as 1-1024,8080")?;
        machines = machines.merge(limes_remote::server::router(
            gateway,
            config.allowed_hosts.clone(),
            trusted_proxies,
        ));
        tracing::info!("remote workers can connect at /worker/v1");
    }
    let app = with_pages(machines, limes_web::router(state));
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
    let _ = reaper.await;
    served.map_err(|error| format!("server error: {error}"))
}

/// Adds the web pages to the machine interfaces. The pages go in last so that their fallback answers unknown URLs:
/// the other order hands every mistyped address to a machine interface, which answers 401 to whoever is signed in.
fn with_pages(machines: axum::Router, pages: axum::Router) -> axum::Router {
    machines.merge(pages)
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

/// Gives back the jobs whose lease ran out every `period` until `stop` turns true. Workers of the instance do the same;
/// doing it twice is harmless.
async fn reap_leases(pool: PgPool, period: Duration, mut stop: watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if let Err(error) = limes_pipeline::reap_expired_leases(&pool).await {
                    tracing::error!(%error, "reaping expired leases failed");
                }
            }
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
        }
    }
}

pub async fn shutdown_signal() {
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
    async fn the_server_gives_back_the_job_of_a_worker_that_disappeared(pool: PgPool) {
        let job: i64 = sqlx::query_scalar(
            "WITH p AS (INSERT INTO projects (slug, name) VALUES ('a', 'a') RETURNING id)
             INSERT INTO jobs (queue, kind, project_id, payload, status, worker_id, attempts, lease_until)
             SELECT 'remote', 'zone.scan:1', id, '{}', 'running', 'remote:x', 1, now() - interval '1 second' FROM p
             RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (stop_sender, stop_receiver) = watch::channel(false);
        let task = tokio::spawn(reap_leases(
            pool.clone(),
            Duration::from_millis(20),
            stop_receiver,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop_purger(stop_sender, task).await;
        let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(job)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "queued");
    }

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

    #[tokio::test]
    async fn an_unknown_address_is_not_found_even_with_the_machine_interfaces_on() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Never connected: none of these requests gets as far as the database.
        let pool = sqlx::PgPool::connect_lazy("postgres://localhost/unused").unwrap();
        let shared = limes_query::Shared::new(limes_query::LimitConfig::default());
        let hosts = vec!["localhost".to_owned()];
        let mcp = limes_mcp::McpContext::with_shared(pool.clone(), false, shared.clone());
        let api = limes_api::ApiContext::with_shared(pool, false, shared);
        let machines = limes_mcp::router(mcp, hosts.clone(), Vec::new()).merge(limes_api::router(
            api,
            hosts,
            Vec::new(),
        ));
        let pages = axum::Router::new().route("/", axum::routing::get(|| async { "page" }));
        let app = super::with_pages(machines, pages);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
        });
        for (path, status) in [("/no-such-page", "404"), ("/api/v1/no-such-thing", "401")] {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{path}: {response}"
            );
        }
    }
}
