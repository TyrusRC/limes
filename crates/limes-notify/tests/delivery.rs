//! End to end over a real Postgres: event -> outbox -> job -> channel, with recording transports.

use limes_crypto::{Key, SecretBox, sign_body};
use limes_db::alerts::{self, IntegrationKind, NewRule};
use limes_db::projects;
use limes_db::users::{self, NewUser};
use limes_net::Fetched;
use limes_notify::transport::BoxFuture;
use limes_notify::{
    DEFAULT_HOURLY_CAP, Deps, HttpTransport, MailTransport, Outcome, SendError, deliver,
    digest_tick, process_one, seal_secret, webhook_storage,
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
    delay: std::time::Duration,
    /// Replies to tracker requests, last first.
    replies: Mutex<Vec<(u16, String)>>,
    /// Rate-limit headers of every tracker reply: retry-after and x-ratelimit-remaining.
    limit_headers: Mutex<(Option<u64>, Option<u64>)>,
}

const SIGNING: &str = "0123456789abcdef0123456789abcdef-signing";

impl HttpTransport for Recorder {
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<Fetched, SendError>> {
        Box::pin(async move {
            self.requests.lock().unwrap().push((
                url.to_owned(),
                headers
                    .iter()
                    .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                    .collect(),
                String::from_utf8(body.unwrap_or_default().to_vec()).unwrap(),
            ));
            let (status, reply) = self.replies.lock().unwrap().pop().expect("a reply");
            let (retry_after_seconds, rate_limit_remaining) = *self.limit_headers.lock().unwrap();
            Ok(Fetched {
                status,
                location: None,
                retry_after_seconds,
                rate_limit_remaining,
                rate_limit_reset: None,
                body: reply.into_bytes(),
            })
        })
    }

    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<u16, SendError>> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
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
        let (sealed_text, tail_source) = if kind == IntegrationKind::Webhook {
            let (plain, sealed) = webhook_storage(&config, secret).unwrap();
            sqlx::query("UPDATE alert_integrations SET config = $2 WHERE id = $1")
                .bind(id)
                .bind(&plain)
                .execute(&mut *connection)
                .await
                .unwrap();
            (sealed, Some(secret))
        } else {
            (secret.to_owned(), None)
        };
        let (sealed, tail) =
            seal_secret(&secrets(), s.project, id, &sealed_text, tail_source).unwrap();
        alerts::set_integration_secret(&mut connection, s.project, id, &sealed, tail.as_deref())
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
        Some(SIGNING),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    secret_event(&pool, s.project).await;
    let recorder = Arc::new(Recorder::default());
    assert!(process_one(&deps(&pool, &recorder), "w").await.unwrap());
    let requests = recorder.requests.lock().unwrap().clone();
    let (url, headers, body) = &requests[0];
    assert_eq!(url, "https://hooks.example.com/in");
    let header = |name: &str| headers.iter().find(|(n, _)| n == name).unwrap().1.clone();
    let delivery_id: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(header("x-limes-delivery"), delivery_id.to_string());
    let timestamp = header("x-limes-timestamp");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now.abs_diff(timestamp.parse().unwrap()) < 60);
    // The signature covers timestamp, delivery id and body, so none of them can be swapped in a replay.
    let signed = format!("{timestamp}.{delivery_id}.{body}");
    assert_eq!(
        header("x-limes-signature"),
        sign_body(SIGNING.as_bytes(), signed.as_bytes())
    );
    assert_ne!(
        header("x-limes-signature"),
        sign_body(SIGNING.as_bytes(), body.as_bytes())
    );
    assert!(body.contains("Open admin panel"));
    assert!(!body.contains("EVIDENCE-TOKEN-123") && !body.contains(SIGNING));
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

async fn send_test(pool: &PgPool, s: &Setup, integration: i64, recorder: &Arc<Recorder>) {
    let mut connection = pool.acquire().await.unwrap();
    alerts::enqueue_test_delivery(&mut connection, s.project, integration)
        .await
        .unwrap();
    assert!(process_one(&deps(pool, recorder), "w").await.unwrap());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn teams_gets_an_adaptive_card_and_is_pinned_to_power_automate(pool: PgPool) {
    let s = setup(&pool).await;
    let url = "https://default0.aa.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/w/triggers/manual/paths/invoke?api-version=1&sig=SIGTOKEN";
    let id = make_integration(&pool, &s, IntegrationKind::Teams, json!({}), Some(url)).await;
    rule_for(&pool, &s, id, "immediate").await;
    secret_event(&pool, s.project).await;
    let recorder = Arc::new(Recorder::default());
    // The trigger answers 202 Accepted.
    *recorder.statuses.lock().unwrap() = vec![202, 202];
    assert!(process_one(&deps(&pool, &recorder), "w").await.unwrap());
    send_test(&pool, &s, id, &recorder).await;
    let requests = recorder.requests.lock().unwrap().clone();
    assert_eq!(requests[0].0, url);
    let body: serde_json::Value = serde_json::from_str(&requests[0].2).unwrap();
    assert_eq!(
        body["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    let text = body.to_string();
    assert!(text.contains("Open admin panel"));
    assert!(!text.contains("EVIDENCE-TOKEN-123") && !text.contains("SIGTOKEN"));
    assert!(requests[1].2.contains("Test message from Limes"));
    let sent: i64 = sqlx::query_scalar("SELECT count(*) FROM deliveries WHERE status = 'sent'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sent, 2);

    // A stored URL that points elsewhere is refused before anything is sent.
    let other = make_integration(
        &pool,
        &s,
        IntegrationKind::Teams,
        json!({}),
        Some("https://evil.example/workflows/w?sig=x"),
    )
    .await;
    send_test(&pool, &s, other, &recorder).await;
    assert_eq!(recorder.requests.lock().unwrap().len(), 2);
    let code: String =
        sqlx::query_scalar("SELECT last_error_code FROM deliveries WHERE integration_id = $1")
            .bind(other)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(code, "host_not_allowed");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_test_button_sends_a_readable_email(pool: PgPool) {
    let s = setup(&pool).await;
    let config = json!({"recipients": ["ops@example.com"]});
    let id = make_integration(&pool, &s, IntegrationKind::Email, config, None).await;
    let recorder = Arc::new(Recorder::default());
    send_test(&pool, &s, id, &recorder).await;
    let mails = recorder.mails.lock().unwrap().clone();
    let (to, subject, body) = &mails[0];
    assert_eq!(to, &["ops@example.com"]);
    assert_eq!(subject, "[Limes] alpha: Test message from Limes");
    assert!(body.contains("Email alerts for project alpha reach this address."));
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
        Some(SIGNING),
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
        Some(SIGNING),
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
        Outcome::Deferred(300)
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

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn two_workers_never_send_the_same_delivery_twice(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Webhook,
        json!({"url": "https://hooks.example.com/in"}),
        Some(SIGNING),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    secret_event(&pool, s.project).await;
    let delivery: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    let recorder = Arc::new(Recorder {
        delay: std::time::Duration::from_millis(300),
        ..Recorder::default()
    });
    let (first, second) = (deps(&pool, &recorder), deps(&pool, &recorder));
    let (a, b) = tokio::join!(
        deliver(&first, delivery, false),
        deliver(&second, delivery, false)
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    assert!(
        outcomes.contains(&Outcome::Sent) && outcomes.contains(&Outcome::Skipped),
        "{outcomes:?}"
    );
    assert_eq!(recorder.requests.lock().unwrap().len(), 1);
    // A delivery that is already sent is skipped, never sent again.
    assert_eq!(
        deliver(&first, delivery, false).await.unwrap(),
        Outcome::Skipped
    );
    assert_eq!(recorder.requests.lock().unwrap().len(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deferred_deliveries_count_attempts_and_expire_after_a_day(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Webhook,
        json!({"url": "https://hooks.example.com/in"}),
        Some(SIGNING),
    )
    .await;
    let delivery: i64 = sqlx::query_scalar("INSERT INTO deliveries (project_id, integration_id, kind) VALUES ($1, $2, 'test') RETURNING id")
        .bind(s.project).bind(id).fetch_one(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::default());
    let mut capped = deps(&pool, &recorder);
    capped.hourly_cap = 0;
    assert_eq!(
        deliver(&capped, delivery, false).await.unwrap(),
        Outcome::Deferred(300)
    );
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 1);
    sqlx::query("UPDATE deliveries SET created_at = now() - interval '25 hours'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver(&capped, delivery, false).await.unwrap(),
        Outcome::Failed("expired")
    );
    let (status, code): (String, String) =
        sqlx::query_as("SELECT status, last_error_code FROM deliveries")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), code.as_str()), ("failed", "expired"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn jira_text_is_sent_as_plain_text_nodes_so_wiki_markup_stays_literal(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Jira,
        json!({"base_url": "https://acme.example.com", "project_key": "SEC", "issue_type": "Task"}),
        Some("me@example.com:token-value"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    let hostile = "[x|http://evil] {code}boom{code} *bold*";
    sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, $2)")
        .bind(s.project).bind(hostile).execute(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::default());
    process_one(&deps(&pool, &recorder), "w").await.unwrap();
    let requests = recorder.requests.lock().unwrap().clone();
    let (url, headers, body) = &requests[0];
    assert_eq!(url, "https://acme.example.com/rest/api/3/issue");
    assert!(
        headers
            .iter()
            .any(|(n, v)| n == "authorization" && v.starts_with("Basic "))
    );
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["fields"]["description"]["type"], "doc");
    let nodes = json["fields"]["description"]["content"].to_string();
    assert!(
        nodes.contains(hostile),
        "the text is carried verbatim in a text node: {nodes}"
    );
    assert_eq!(json["fields"]["summary"], hostile);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_flood_collapses_into_one_digest_and_the_events_are_neither_lost_nor_repeated(
    pool: PgPool,
) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Email,
        json!({"recipients": ["ops@example.com"]}),
        None,
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    for n in 0..33 {
        sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, $2)")
            .bind(s.project).bind(format!("event {n}")).execute(&pool).await.unwrap();
    }
    let sent_alone: i64 =
        sqlx::query_scalar("SELECT count(*) FROM deliveries WHERE kind = 'event'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sent_alone, 30, "the per-rule hourly cap");
    // Not due yet: the overflow interval has not passed.
    assert_eq!(digest_tick(&pool).await.unwrap(), 0);
    sqlx::query("UPDATE alert_rules SET last_digest_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(digest_tick(&pool).await.unwrap(), 1);
    assert_eq!(digest_tick(&pool).await.unwrap(), 0);
    let digested: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_rule_digested")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(digested, 3);
    let overlap: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_rule_digested g JOIN deliveries d ON d.event_id = g.event_id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(overlap, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_late_committing_event_is_still_in_the_next_digest(pool: PgPool) {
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
    sqlx::query("UPDATE alert_rules SET last_digest_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();
    // Transaction one gets the lower event id but commits after transaction two.
    let mut slow = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, 'slow')")
        .bind(s.project).execute(&mut *slow).await.unwrap();
    sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, 'fast')")
        .bind(s.project).execute(&pool).await.unwrap();
    assert_eq!(digest_tick(&pool).await.unwrap(), 1);
    slow.commit().await.unwrap();
    sqlx::query("UPDATE alert_rules SET last_digest_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        digest_tick(&pool).await.unwrap(),
        1,
        "the late event gets its own digest"
    );
    let titles: Vec<String> = sqlx::query_scalar(
        "SELECT e.title FROM alert_rule_digested g JOIN change_events e ON e.id = g.event_id ORDER BY e.title",
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(titles, ["fast", "slow"]);
}

/// A finding with its `finding.new` event, which has a hostile title.
async fn new_finding(pool: &PgPool, project: i64) -> i64 {
    let asset: i64 = sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier)
         VALUES ($1, 'root_domain', 'a.example.com', 'owned_root') RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO finding_definitions (id, source, title, default_severity, category)
         VALUES ('t', 'check', 'T', 3, 'network')
         ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    let finding: i64 = sqlx::query_scalar(
        "INSERT INTO findings (project_id, asset_id, definition_id, location, fingerprint, severity, confidence)
         VALUES ($1, $2, 't', '', sha256('t'), 3, 'verified') RETURNING id",
    )
    .bind(project)
    .bind(asset)
    .fetch_one(pool)
    .await
    .unwrap();
    finding_event(pool, project, finding, "finding.new").await;
    finding
}

async fn finding_event(pool: &PgPool, project: i64, finding: i64, kind: &str) {
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, finding_id, severity, title, detail)
         VALUES ($1, $2, $3, 3, 'Open panel @org/team', '{\"evidence\": \"EVIDENCE-TOKEN-123\"}')",
    )
    .bind(project)
    .bind(kind)
    .bind(finding)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_tracker_gets_one_issue_per_new_finding_even_when_a_reply_is_lost(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Github,
        json!({"base_url": "https://github.com", "repository": "acme/security"}),
        Some("ghp_token"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    let finding = new_finding(&pool, s.project).await;
    finding_event(&pool, s.project, finding, "finding.regressed").await;
    let delivery: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(&pool)
        .await
        .expect("only the new finding is queued");

    let recorder = Arc::new(Recorder::default());
    // The issue is created but the reply is unusable. A first attempt looks nothing up.
    *recorder.replies.lock().unwrap() = vec![(201, "garbled".into())];
    let deps = deps(&pool, &recorder);
    let first = deliver(&deps, delivery, false).await.unwrap();
    assert_eq!(first, Outcome::Retry("bad_reply"));
    let (url, headers, body) = recorder.requests.lock().unwrap()[0].clone();
    assert_eq!(url, "https://api.github.com/repos/acme/security/issues");
    assert!(headers.contains(&("authorization".into(), "Bearer ghp_token".into())));
    assert!(!body.contains("EVIDENCE") && !body.contains("ghp_token"));
    let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(!sent["body"].as_str().unwrap().contains("@org"));

    let listing = json!([{"number": 7, "body": sent["body"], "html_url": "https://evil.example/"}]);
    *recorder.replies.lock().unwrap() = vec![(200, listing.to_string())];
    assert_eq!(
        deliver(&deps, delivery, false).await.unwrap(),
        Outcome::Sent
    );
    let requests = recorder.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "no second POST");
    assert!(requests[1].0.contains("sort=created&direction=desc&since="));
    let urls = alerts::finding_issue_urls(&pool, s.project, finding)
        .await
        .unwrap();
    assert_eq!(urls, ["https://github.com/acme/security/issues/7"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_self_hosted_gitlab_project_gets_an_issue_and_the_test_opens_none(pool: PgPool) {
    let s = setup(&pool).await;
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Gitlab,
        json!({"base_url": "https://git.example.com", "repository": "sec/sub/alerts"}),
        Some("glpat-token"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    let finding = new_finding(&pool, s.project).await;
    let recorder = Arc::new(Recorder::default());
    *recorder.replies.lock().unwrap() = vec![(201, r#"{"iid": 3}"#.into())];
    let deps = deps(&pool, &recorder);
    assert!(process_one(&deps, "w").await.unwrap());
    assert_eq!(
        alerts::finding_issue_urls(&pool, s.project, finding)
            .await
            .unwrap(),
        ["https://git.example.com/sec/sub/alerts/-/issues/3"]
    );
    recorder.requests.lock().unwrap().clear();
    *recorder.replies.lock().unwrap() = vec![(200, "{}".into())];
    send_test(&pool, &s, id, &recorder).await;
    let requests = recorder.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].0,
        "https://git.example.com/api/v4/projects/sec%2Fsub%2Falerts"
    );
    assert!(requests[0].2.is_empty());
}

async fn github_delivery(pool: &PgPool, s: &Setup) -> (i64, i64) {
    let config = json!({"base_url": "https://github.com", "repository": "acme/security"});
    let id = make_integration(pool, s, IntegrationKind::Github, config, Some("ghp_token")).await;
    rule_for(pool, s, id, "immediate").await;
    let finding = new_finding(pool, s.project).await;
    let delivery: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(pool)
        .await
        .unwrap();
    (delivery, finding)
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_rate_limit_is_waited_out_without_using_an_attempt(pool: PgPool) {
    let s = setup(&pool).await;
    github_delivery(&pool, &s).await;
    let recorder = Arc::new(Recorder::default());
    *recorder.limit_headers.lock().unwrap() = (Some(900), None);
    *recorder.replies.lock().unwrap() = vec![(403, "{}".into())];
    assert!(process_one(&deps(&pool, &recorder), "w").await.unwrap());
    let (status, attempts, wait): (String, i32, i64) = sqlx::query_as(
        "SELECT status, attempts, extract(epoch FROM next_attempt_at - now())::bigint FROM deliveries",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((status.as_str(), attempts), ("retrying", 0));
    assert!((890..=900).contains(&wait), "{wait}");
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE status = 'queued' AND run_at > now() + interval '14 minutes'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(queued, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_403_without_rate_limit_headers_is_final(pool: PgPool) {
    let s = setup(&pool).await;
    let (delivery, finding) = github_delivery(&pool, &s).await;
    let recorder = Arc::new(Recorder::default());
    *recorder.limit_headers.lock().unwrap() = (None, Some(42));
    *recorder.replies.lock().unwrap() = vec![(403, "{}".into())];
    assert_eq!(
        deliver(&deps(&pool, &recorder), delivery, false)
            .await
            .unwrap(),
        Outcome::Failed("http_403")
    );
    let failed = alerts::failed_finding_issues(&pool, s.project, finding)
        .await
        .unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].1.as_deref(), Some("http_403"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_lookup_stops_at_issues_older_than_the_claim(pool: PgPool) {
    let s = setup(&pool).await;
    let (delivery, finding) = github_delivery(&pool, &s).await;
    let recorder = Arc::new(Recorder::default());
    let deps = deps(&pool, &recorder);
    *recorder.replies.lock().unwrap() = vec![(500, "{}".into())];
    deliver(&deps, delivery, false).await.unwrap();
    // A full page that reaches back past the claim: no further page is asked for.
    let old: Vec<_> = (0..30)
        .map(|n| json!({"number": n, "body": "x", "created_at": "2000-01-01T00:00:00Z"}))
        .collect();
    *recorder.replies.lock().unwrap() = vec![
        (201, r#"{"number": 9}"#.into()),
        (200, serde_json::Value::from(old).to_string()),
    ];
    assert_eq!(
        deliver(&deps, delivery, false).await.unwrap(),
        Outcome::Sent
    );
    assert_eq!(recorder.requests.lock().unwrap().len(), 3);
    assert_eq!(
        alerts::finding_issue_urls(&pool, s.project, finding)
            .await
            .unwrap(),
        ["https://github.com/acme/security/issues/9"]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_tracker_backlog_is_capped_and_deferred_by_position(pool: PgPool) {
    let s = setup(&pool).await;
    let config = json!({"base_url": "https://github.com", "repository": "acme/security"});
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::Github,
        config,
        Some("ghp_token"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    let finding = new_finding(&pool, s.project).await;
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, severity, title, finding_id)
         SELECT $1, 'finding.new', 3, 'flood', $2 FROM generate_series(1, 1500)",
    )
    .bind(s.project)
    .bind(finding)
    .execute(&pool)
    .await
    .unwrap();
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM deliveries ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids.len(), 1440);
    let recorder = Arc::new(Recorder::default());
    let mut capped = deps(&pool, &recorder);
    capped.hourly_cap = 0;
    // A cap of zero counts as one an hour: two ahead means two hours later.
    assert_eq!(
        deliver(&capped, ids[2], false).await.unwrap(),
        Outcome::Deferred(300 + 2 * 3600)
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn azure_devops_gets_one_work_item_per_new_finding_even_when_a_reply_is_lost(pool: PgPool) {
    let s = setup(&pool).await;
    let config = json!({"base_url": "https://dev.azure.com/acme", "project": "Web Shop",
        "work_item_type": "Bug", "area_path": "Web Shop\\Edge"});
    let config = limes_notify::validate_config(IntegrationKind::AzureDevops, &config).unwrap();
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::AzureDevops,
        config,
        Some("pat-token"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    let finding = new_finding(&pool, s.project).await;
    finding_event(&pool, s.project, finding, "finding.regressed").await;
    let delivery: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(&pool)
        .await
        .expect("only the new finding is queued");

    let recorder = Arc::new(Recorder::default());
    let deps = deps(&pool, &recorder);
    *recorder.replies.lock().unwrap() = vec![(200, "garbled".into())];
    let first = deliver(&deps, delivery, false).await.unwrap();
    assert_eq!(first, Outcome::Retry("bad_reply"));
    let (url, headers, body) = recorder.requests.lock().unwrap()[0].clone();
    assert_eq!(
        url,
        "https://dev.azure.com/acme/Web%20Shop/_apis/wit/workitems/$Bug?api-version=6.0"
    );
    assert!(headers.contains(&("content-type".into(), "application/json-patch+json".into())));
    // Base64 of ":pat-token".
    assert!(headers.contains(&("authorization".into(), "Basic OnBhdC10b2tlbg==".into())));
    assert!(!body.contains("EVIDENCE") && !body.contains("pat-token"));
    assert!(
        body.contains("System.AreaPath") && body.contains("Microsoft.VSTS.TCM.ReproSteps"),
        "{body}"
    );

    let listing = json!({"workItems": [{"id": 12, "url": "https://evil.example/"}]});
    *recorder.replies.lock().unwrap() = vec![(200, listing.to_string())];
    assert_eq!(
        deliver(&deps, delivery, false).await.unwrap(),
        Outcome::Sent
    );
    let requests = recorder.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "no second work item");
    assert_eq!(
        requests[1].0,
        "https://dev.azure.com/acme/Web%20Shop/_apis/wit/wiql?$top=1&api-version=6.0"
    );
    assert!(requests[1].2.contains("CONTAINS 'limes-ref:"));
    assert_eq!(
        alerts::finding_issue_urls(&pool, s.project, finding)
            .await
            .unwrap(),
        ["https://dev.azure.com/acme/Web%20Shop/_workitems/edit/12"]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn azure_devops_waits_out_a_rate_limit_and_stops_at_a_bad_token(pool: PgPool) {
    let s = setup(&pool).await;
    let config = json!({"base_url": "https://dev.azure.com/acme", "project": "Sec",
        "work_item_type": "Issue", "area_path": ""});
    let id = make_integration(
        &pool,
        &s,
        IntegrationKind::AzureDevops,
        config,
        Some("pat-token"),
    )
    .await;
    rule_for(&pool, &s, id, "immediate").await;
    new_finding(&pool, s.project).await;
    let delivery: i64 = sqlx::query_scalar("SELECT id FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    let recorder = Arc::new(Recorder::default());
    let deps = deps(&pool, &recorder);
    *recorder.limit_headers.lock().unwrap() = (Some(900), None);
    *recorder.replies.lock().unwrap() = vec![(429, "{}".into())];
    assert_eq!(
        deliver(&deps, delivery, false).await.unwrap(),
        Outcome::Deferred(900)
    );
    *recorder.limit_headers.lock().unwrap() = (None, None);
    // The lookup of the retry meets the sign-in page.
    *recorder.replies.lock().unwrap() = vec![(203, "<html>".into())];
    assert_eq!(
        deliver(&deps, delivery, false).await.unwrap(),
        Outcome::Failed("http_401")
    );
}
