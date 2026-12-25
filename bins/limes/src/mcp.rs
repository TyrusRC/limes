//! `limes mcp`: the MCP tool server on stdin and stdout, running as the owner of one API token.

use limes_mcp::{McpContext, serve_stdio};
use secrecy::{ExposeSecret, SecretString};

/// The token comes from the environment, never from an argument (arguments show up in process listings).
const TOKEN_ENV: &str = "LIMES_MCP_TOKEN";

pub async fn run() -> Result<(), String> {
    let config = limes_config::Config::from_env().map_err(|error| error.to_string())?;
    if !config.mcp_enabled {
        return Err("MCP is off: set LIMES_MCP_ENABLED=true".to_owned());
    }
    let token = std::env::var(TOKEN_ENV)
        .ok()
        .map(SecretString::from)
        .ok_or_else(|| format!("{TOKEN_ENV} is required"))?;
    let pool = crate::connect_with(&config, crate::CLI_POOL_CONNECTIONS).await?;
    let context = McpContext::with_shared(
        pool,
        config.mcp_writes_enabled,
        limes_query::Shared::new(limes_query::LimitConfig::default())
            .with_remote_workers(config.remote_workers),
    );
    serve_stdio(context, token.expose_secret())
        .await
        .map_err(|error| error.to_string())
}
