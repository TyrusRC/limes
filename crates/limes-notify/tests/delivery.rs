//! End to end over a real Postgres: event -> outbox -> job -> channel, with recording transports.

use limes_crypto::{Key, SecretBox, sign_body};
use limes_db::alerts::{self, IntegrationKind, NewRule};
use limes_db::projects;
use limes_db::users::{self, NewUser};
use limes_notify::transport::BoxFuture;
use limes_notify::{
    DEFAULT_HOURLY_CAP, Deps, HttpTransport, MailTransport, Outcome, SendError, deliver,
    digest_tick, process_one, seal_secret,
};
use serde_json::json;
use sqlx::PgPool;
use std::sync::{Arc, Mutex};

type Request = (String, Vec<(String, String)>, String);

#[derive(Default)]
struct Recorder {
    requests: Mutex<Vec<Request>>,
    mails: Mutex<Vec<(Vec<String>, String, String)>>,
    statuses: Mutex<Vec<u16>>,
}

impl HttpTransport for Recorder {
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<u16, SendError>> {
        Box::pin(async move {
            self.requests.lock().unwrap().push((
                url.to_owned(),
                headers
                    .iter()
                    .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                    .collect(),
                String::from_utf8(body.to_vec()).unwrap(),
            ));
            let status = self.statuses.lock().unwrap().pop().unwrap_or(200);
            if status >= 500 {
                return Ok(status);
            }
            Ok(status)
        })
    }
}

impl MailTransport for Recorder {
    fn send<'a>(
        &'a self,
        recipients: &'a [String],
        subject: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            self.mails.lock().unwrap().push((
                recipients.to_vec(),
                subject.to_owned(),
                body.to_owned(),
            ));
            Ok(())
        })
    }
}

fn secrets() -> Arc<SecretBox> {
    Arc::new(SecretBox::new(vec![Key::new(1, &[9u8; 32]).unwrap()]).unwrap())
}

fn deps(pool: &PgPool, recorder: &Arc<Recorder>) -> Deps {
    Deps {
        pool: pool.clone(),
        secrets: secrets(),
        http: recorder.clone(),
        mail: recorder.clone(),
        public_url: Some("https://limes.example.com".into()),
        hourly_cap: DEFAULT_HOURLY_CAP,
    }
}

static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Setup {
    project: i64,
    user: i64,
}

async fn setup(pool: &PgPool) -> Setup {
    let user = users::create(
        pool,
        &NewUser {
            username: "u",
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id;
    let project = projects::create(pool, "alpha", "Alpha", user)
        .await
        .unwrap()
        .id;
    Setup { project, user }
}

async fn make_integration(
    pool: &PgPool,
    s: &Setup,
    kind: IntegrationKind,
    config: serde_json::Value,
    secret: Option<&str>,
) -> i64 {
    let mut connection = pool.acquire().await.unwrap();
    let id = alerts::create_integration(
        &mut connection,
        s.project,
        kind,
        &format!(
            "chan{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ),
        &config,
        s.user,
    )
    .await
    .unwrap();
    if let Some(secret) = secret {
        let (sealed, last4) = seal_secret(&secrets(), s.project, id, secret).unwrap();
        alerts::set_integration_secret(&mut connection, s.project, id, &sealed, &last4)
            .await
            .unwrap();
    }
    id
}

async fn rule_for(pool: &PgPool, s: &Setup, integration: i64, mode: &str) {
    let none: Vec<String> = vec![];
    alerts::create_rule(
        pool,
        s.project,
        &NewRule {
            name: "r",
            min_severity: 0,
            event_kinds: &none,
            integration_id: Some(integration),
            digest_mode: mode,
        },
        s.user,
    )
    .await
    .unwrap();
}

async fn secret_event(pool: &PgPool, project: i64) {
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, severity, title, detail)
         VALUES ($1, 'finding.new', 3, 'Open admin panel', '{\"evidence\": \"EVIDENCE-TOKEN-123\"}')",
    )
    .bind(project)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_signed_webhook_carries_titles_and_ids_but_never_evidence_or_secrets(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Webhook,
        json!({"url": "https://hooks.example.com/in"}),
        Some("signing-secret-1"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    secret_event(&pool, s.project).await;
    let recorder = Arc::new(Recorder::default());
    assert!(process_one(&deps(&pool, &recorder), "w").await.unwrap());
    let requests = recorder.requests.lock().unwrap().clone();
    let (url, headers, body) = &requests[0];
    assert_eq!(url, "https://hooks.example.com/in");
    let signature = &headers
        .iter()
        .find(|(n, _)| n == "x-limes-signature")
        .unwrap()
        .1;
    assert_eq!(signature, &sign_body(b"signing-secret-1", body.as_bytes()));
    assert!(body.contains("Open admin panel"));
    assert!(!body.contains("EVIDENCE-TOKEN-123") && !body.contains("signing-secret-1"));
    let status: String = sqlx::query_scalar("SELECT status FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "sent");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn slack_gets_an_escaped_message_and_is_pinned_to_hooks_slack_com(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Slack,
        json!({}),
        Some("https://hooks.slack.com/services/T0/B0/abcd"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'x', 2, '<!channel> & <http://evil|go>')")
        .bind(s.project).execute(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::default());
    process_one(&deps(&pool, &recorder), "w").await.unwrap();
    let requests = recorder.requests.lock().unwrap().clone();
    assert_eq!(requests[0].0, "https://hooks.slack.com/services/T0/B0/abcd");
    assert!(
        requests[0]
            .2
            .contains("&lt;!channel&gt; &amp; &lt;http://evil|go&gt;")
    );

    // A tampered integration pointing elsewhere is refused before anything is sent.
    let other = make_integration(
        &pool,
        &s,
        IntegrationKind::Slack,
        json!({}),
        Some("https://evil.example/services/x"),
    )
    .await;
    sqlx::query("UPDATE alert_integrations SET name = 'other' WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    let delivery: i64 = sqlx::query_scalar("INSERT INTO deliveries (project_id, integration_id, kind) VALUES ($1, $2, 'test') RETURNING id")
        .bind(s.project).bind(other).fetch_one(&pool).await.unwrap();
    let outcome = deliver(&deps(&pool, &recorder), delivery, false)
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Failed("host_not_allowed"));
    assert_eq!(recorder.requests.lock().unwrap().len(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn server_errors_retry_with_backoff_then_give_up_and_client_errors_fail_at_once(
    pool: PgPool,
) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Webhook,
        json!({"url": "https://hooks.example.com/in"}),
        None,
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    secret_event(&pool, s.project).await;
    let delivery: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    let recorder = Arc::new(Recorder::default());
    *recorder.statuses.lock().unwrap() = vec![404, 503, 503];
    let deps = deps(&pool, &recorder);
    assert_eq!(
        deliver(&deps, delivery, false).await.unwrap(),
        Outcome::Retry("http_5xx")
    );
    let (status, attempts, error): (String, i32, Option<String>) =
        sqlx::query_as("SELECT status, attempts, last_error_code FROM deliveries")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), attempts, error.as_deref()),
        ("retrying", 1, Some("http_5xx"))
    );
    // The last allowed attempt gives up instead of retrying.
    assert_eq!(
        deliver(&deps, delivery, true).await.unwrap(),
        Outcome::Failed("http_5xx")
    );
    let status: String = sqlx::query_scalar("SELECT status FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "failed");

    let second: i64 = sqlx::query_scalar("INSERT INTO deliveries (project_id, integration_id, kind) VALUES ($1, $2, 'test') RETURNING id")
        .bind(s.project).bind(id).fetch_one(&pool).await.unwrap();
    assert_eq!(
        deliver(&deps, second, false).await.unwrap(),
        Outcome::Failed("http_4xx")
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unreadable_secret_fails_closed_and_the_cap_defers(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Webhook,
        json!({"url": "https://hooks.example.com/in"}),
        Some("signing-secret-1"),
    )
    .await;
    // Move the ciphertext to a row it was not sealed for.
    sqlx::query("UPDATE alert_integrations SET secret = convert_to('v1.1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'UTF8')").execute(&pool).await.unwrap();
    let delivery: i64 = sqlx::query_scalar("INSERT INTO deliveries (project_id, integration_id, kind) VALUES ($1, $2, 'test') RETURNING id")
        .bind(s.project).bind(id).fetch_one(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::default());
    assert_eq!(
        deliver(&deps(&pool, &recorder), delivery, false)
            .await
            .unwrap(),
        Outcome::Failed("secret_unreadable")
    );
    assert!(recorder.requests.lock().unwrap().is_empty());

    let again: i64 = sqlx::query_scalar("INSERT INTO deliveries (project_id, integration_id, kind) VALUES ($1, $2, 'test') RETURNING id")
        .bind(s.project).bind(id).fetch_one(&pool).await.unwrap();
    let mut capped = deps(&pool, &recorder);
    capped.hourly_cap = 0;
    assert_eq!(
        deliver(&capped, again, false).await.unwrap(),
        Outcome::Deferred
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn email_and_the_daily_digest_use_the_same_path(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Email,
        json!({"recipients": ["ops@example.com"]}),
        None,
    )
    .await;
    rule_for(&pool, &s, id, "daily").await;
    secret_event(&pool, s.project).await;
    sqlx::query("UPDATE alert_rules SET last_digest_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE change_events SET created_at = now() - interval '1 day'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(digest_tick(&pool).await.unwrap(), 1);
    assert_eq!(digest_tick(&pool).await.unwrap(), 0);
    let recorder = Arc::new(Recorder::default());
    assert!(process_one(&deps(&pool, &recorder), "w").await.unwrap());
    let mails = recorder.mails.lock().unwrap().clone();
    assert_eq!(mails[0].0, ["ops@example.com"]);
    assert!(mails[0].2.contains("Open admin panel") && !mails[0].2.contains("EVIDENCE-TOKEN-123"));
}
