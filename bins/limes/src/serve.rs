//! `limes serve`: the web server.

use std::net::SocketAddr;

use limes_auth::client_ip::Cidr;
use limes_config::Config;
use limes_web::{AppState, WebConfig};
use tokio::net::TcpListener;

/// Connections of the web server's pool.
const WEB_POOL_CONNECTIONS: u32 = 10;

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
    let state = AppState::new(
        pool,
        WebConfig {
            allowed_hosts: config.allowed_hosts.clone(),
            cookie_secure: config.cookie_secure,
            trusted_proxies,
        },
    );
    let listener = TcpListener::bind(config.bind)
        .await
        .map_err(|error| format!("cannot listen on {}: {error}", config.bind))?;
    tracing::info!(bind = %config.bind, secure_cookie = config.cookie_secure, "serving");
    axum::serve(
        listener,
        limes_web::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|error| format!("server error: {error}"))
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
