//! Runs the alert delivery worker next to the scan worker. Alerts need the instance secret key (to open channel
//! secrets); when the configuration is incomplete the scan worker still runs and alerts stay off.

use limes_config::Config;
use limes_crypto::SecretBox;
use limes_notify::{DEFAULT_HOURLY_CAP, Deps, GuardedHttp, SmtpConfig, SmtpMailer};
use secrecy::ExposeSecret;
use std::future::Future;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Connections for the delivery worker: one claim at a time plus the listener, the digest tick and the SIEM
/// export.
const NOTIFY_POOL_CONNECTIONS: u32 = 5;
/// What the worker says when no usable relay is configured; every email delivery then fails with this code.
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
    let value = std::env::var("LIMES_PUBLIC_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())?;
    let parsed = limes_notify::parse_public_url(&value);
    if parsed.is_none() {
        tracing::warn!(
            "LIMES_PUBLIC_URL must be https (http only for localhost); alert messages carry no links"
        );
    }
    parsed
}

/// The instance secret box, or `None` when the key is missing or unusable.
pub fn secret_box_from_env() -> Option<SecretBox> {
    let config = Config::from_env().ok()?;
    let key = config.secret_box_key().ok()?;
    SecretBox::new(vec![key]).ok()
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
        // A mistake in the mail settings turns off email only, not the other channels.
        match SmtpConfig::from_env() {
            Ok(Some(smtp)) => Arc::new(SmtpMailer::new(smtp)),
            Ok(None) => Arc::new(NoMail),
            Err(reason) => {
                tracing::error!(%reason, "email alerts are off");
                Arc::new(NoMail)
            }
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
