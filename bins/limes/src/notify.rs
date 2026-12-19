//! Runs the alert delivery worker next to the scan worker. Alerts need the instance secret key (to open channel
//! secrets); when the configuration is incomplete the scan worker still runs and alerts stay off.

use limes_config::Config;
use limes_crypto::SecretBox;
use limes_notify::{DEFAULT_HOURLY_CAP, Deps, GuardedHttp, SmtpConfig, SmtpMailer};
use secrecy::ExposeSecret;
use std::future::Future;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Connections for the delivery worker: one claim at a time plus the listener and the digest tick.
const NOTIFY_POOL_CONNECTIONS: u32 = 4;
/// What the worker says when no relay is configured; every email delivery then fails with this code.
struct NoMail;

impl limes_notify::MailTransport for NoMail {
    fn send<'a>(
        &'a self,
        _recipients: &'a [String],
        _subject: &'a str,
        _body: &'a str,
    ) -> limes_notify::transport::BoxFuture<'a, Result<(), limes_notify::SendError>> {
        Box::pin(async { Err(limes_notify::SendError::permanent("email_not_configured")) })
    }
}

fn public_url() -> Option<String> {
    let value = std::env::var("LIMES_PUBLIC_URL").ok()?;
    let value = value.trim().trim_end_matches('/').to_owned();
    let is_valid = (value.starts_with("https://") || value.starts_with("http://"))
        && !value.contains(char::is_whitespace);
    if !is_valid {
        tracing::warn!("LIMES_PUBLIC_URL is not an http(s) address; alert messages carry no links");
        return None;
    }
    Some(value)
}

async fn build_deps() -> Result<Deps, String> {
    let config = Config::from_env().map_err(|error| error.to_string())?;
    let secrets = config
        .secret_box_key()
        .ok()
        .and_then(|key| SecretBox::new(vec![key]).ok())
        .ok_or("the secret key cannot be used")?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(NOTIFY_POOL_CONNECTIONS)
        .connect(config.database_url.expose_secret())
        .await
        .map_err(|_| "cannot connect to the database".to_owned())?;
    let mail: Arc<dyn limes_notify::MailTransport> =
        match SmtpConfig::load(|name| std::env::var(name).ok())? {
            Some(smtp) => Arc::new(SmtpMailer::new(smtp)),
            None => Arc::new(NoMail),
        };
    Ok(Deps {
        pool,
        secrets: Arc::new(secrets),
        http: Arc::new(GuardedHttp),
        mail,
        public_url: public_url(),
        hourly_cap: DEFAULT_HOURLY_CAP,
    })
}

/// Runs `scan_worker` and, beside it, the alert delivery worker until the scan worker returns.
pub async fn run_with_alerts<T>(scan_worker: impl Future<Output = T>) -> T {
    let shutdown = CancellationToken::new();
    let alerts = match build_deps().await {
        Ok(deps) => {
            let worker_id = format!("notify-{}", std::process::id());
            Some(tokio::spawn(limes_notify::run(
                deps,
                worker_id,
                shutdown.clone(),
            )))
        }
        Err(reason) => {
            tracing::warn!(%reason, "alert delivery is off");
            None
        }
    };
    let outcome = scan_worker.await;
    shutdown.cancel();
    if let Some(alerts) = alerts {
        let _ = alerts.await;
    }
    outcome
}
