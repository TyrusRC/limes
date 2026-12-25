//! `limes renderer`, `limes egress-proxy` and the hidden `limes render-sandbox`. None reads the configuration of the application: they must run with
//! no database address and no secret.

use std::path::PathBuf;

use limes_net::SystemResolver;
use limes_render::proxy::{self, SystemDialer};
use limes_render::server::{self, Renderer};
use tokio::net::TcpListener;

fn setting(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

async fn listen(name: &str, default: &str) -> Result<TcpListener, String> {
    let address = setting(name, default);
    let listener = TcpListener::bind(&address)
        .await
        .map_err(|error| format!("cannot listen on {name}: {error}"))?;
    tracing::info!(%address, "listening");
    Ok(listener)
}

pub async fn renderer() -> Result<(), String> {
    let browser = PathBuf::from(setting("LIMES_BROWSER", "/opt/obscura/obscura"));
    if !browser.is_file() {
        return Err("LIMES_BROWSER does not name a file".to_owned());
    }
    let proxy = setting("LIMES_RENDERER_PROXY", "egress:3128");
    let renderer =
        Renderer::new(browser, &proxy).ok_or("LIMES_RENDERER_PROXY: expected host:port")?;
    let listener = listen("LIMES_RENDERER_BIND", "0.0.0.0:3000").await?;
    axum::serve(listener, server::router(renderer))
        .await
        .map_err(|error| error.to_string())
}

pub async fn sandbox(command: Vec<std::ffi::OsString>) -> Result<(), String> {
    limes_render::sandbox::run_inside(&command)
        .await
        .map_err(|error| format!("the screenshot failed in the sandbox: {error}"))
}

pub async fn egress_proxy() -> Result<(), String> {
    let listener = listen("LIMES_PROXY_BIND", "0.0.0.0:3128").await?;
    proxy::serve(listener, SystemResolver, SystemDialer)
        .await
        .map_err(|error| error.to_string())
}
