//! SIEM export over a real Postgres: audit event -> outbox -> batch -> recording transport.

use limes_crypto::{Key, SecretBox};
use limes_db::{record_audit_event, siem};
use limes_net::Fetched;
use limes_notify::transport::BoxFuture;
use limes_notify::{
    DEFAULT_HOURLY_CAP, Deps, HttpTransport, MailTransport, SIEM_SECRET_CONTEXT, SendError,
    siem_tick,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Recorder {
    /// URL, authorization header, body.
    requests: Mutex<Vec<(String, String, String)>>,
    statuses: Mutex<Vec<u16>>,
}

impl Recorder {
    fn record(&self, url: &str, headers: &[(&str, &str)], body: &[u8]) {
        let authorization = headers
            .iter()
            .find(|(name, _)| *name == "authorization")
            .map_or("", |(_, value)| value);
        self.requests.lock().unwrap().push((
            url.to_owned(),
            authorization.to_owned(),
            String::from_utf8(body.to_vec()).unwrap(),
        ));
    }
}

impl HttpTransport for Recorder {
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<u16, SendError>> {
        Box::pin(async move {
            self.record(url, headers, body);
            Ok(self.statuses.lock().unwrap().pop().unwrap_or(200))
        })
    }

    fn exchange<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<Fetched, SendError>> {
        Box::pin(async move {
            self.record(url, headers, body.unwrap_or_default());
            Ok(Fetched {
                status: 200,
                location: None,
                retry_after_seconds: None,
                rate_limit_remaining: None,
                rate_limit_reset: None,
                body: br#"{"access_token":"tok"}"#.to_vec(),
            })
        })
    }
}

impl MailTransport for Recorder {
    fn send<'a>(
        &'a self,
        _recipients: &'a [String],
        _subject: &'a str,
        _body: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async { Ok(()) })
    }
}

fn deps(pool: &PgPool, http: Arc<Recorder>) -> Deps {
    Deps {
        pool: pool.clone(),
        secrets: Arc::new(SecretBox::new(vec![Key::new(1, &[7u8; 32]).unwrap()]).unwrap()),
        mail: http.clone(),
        http,
        public_url: None,
        hourly_cap: DEFAULT_HOURLY_CAP,
    }
}

async fn turn_on(deps: &Deps, kind: &str, config: Value) {
    let sealed = deps
        .secrets
        .encrypt(b"the-secret", SIEM_SECRET_CONTEXT)
        .unwrap();
    let mut connection = deps.pool.acquire().await.unwrap();
    siem::save(&mut connection, kind, &config, sealed.as_bytes())
        .await
        .unwrap();
}

async fn audit(pool: &PgPool, action: &str) {
    record_audit_event(pool, None, None, action, "x")
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn nothing_is_queued_while_off_and_a_failed_batch_is_sent_again(pool: PgPool) {
    let http = Arc::new(Recorder::default());
    let deps = deps(&pool, http.clone());
    audit(&pool, "before").await;
    assert_eq!(siem::pending(&pool).await.unwrap(), 0);

    turn_on(
        &deps,
        "hec",
        json!({ "url": "https://siem.example.com/hec" }),
    )
    .await;
    audit(&pool, "after").await;
    http.statuses.lock().unwrap().push(403);
    siem_tick(&deps).await.unwrap();
    assert_eq!(siem::pending(&pool).await.unwrap(), 1);
    let export = siem::get(&pool).await.unwrap().unwrap();
    assert_eq!(export.last_error_code.as_deref(), Some("http_4xx"));

    // Not due yet.
    siem_tick(&deps).await.unwrap();
    assert_eq!(http.requests.lock().unwrap().len(), 1);
    sqlx::query("UPDATE siem_export SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    siem_tick(&deps).await.unwrap();
    assert_eq!(siem::pending(&pool).await.unwrap(), 0);

    let requests = http.requests.lock().unwrap();
    assert_eq!(requests[0].2, requests[1].2, "same event ids on retry");
    assert_eq!(requests[1].1, "Splunk the-secret");
    let body: Value = serde_json::from_str(&requests[1].2).unwrap();
    assert_eq!(body["event"]["action"], "after");
    assert!(body["time"].as_f64().unwrap() > 1_700_000_000.0);
    assert!(
        body["event"]["event_id"]
            .as_str()
            .unwrap()
            .starts_with("limes-audit-")
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn sentinel_gets_a_token_then_a_json_array(pool: PgPool) {
    let http = Arc::new(Recorder::default());
    let deps = deps(&pool, http.clone());
    let config = json!({
        "endpoint": "https://a.westeurope-1.ingest.monitor.azure.com",
        "tenant_id": "11111111-1111-1111-1111-111111111111",
        "client_id": "22222222-2222-2222-2222-222222222222",
        "dcr_id": "dcr-0123abcd",
        "stream": "Custom-Limes",
    });
    turn_on(&deps, "sentinel", config).await;
    audit(&pool, "one").await;
    siem_tick(&deps).await.unwrap();

    let requests = http.requests.lock().unwrap();
    assert!(requests[0].0.ends_with("/oauth2/v2.0/token"));
    assert!(requests[0].2.contains("client_secret=the-secret"));
    assert_eq!(
        requests[1].0,
        "https://a.westeurope-1.ingest.monitor.azure.com/dataCollectionRules/dcr-0123abcd/streams/Custom-Limes?api-version=2023-01-01"
    );
    assert_eq!(requests[1].1, "Bearer tok");
    let rows: Value = serde_json::from_str(&requests[1].2).unwrap();
    assert_eq!(rows[0]["TimeGenerated"], rows[0]["time"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_finding_event_outlives_its_project_and_carries_no_detail(pool: PgPool) {
    let http = Arc::new(Recorder::default());
    let deps = deps(&pool, http.clone());
    turn_on(
        &deps,
        "hec",
        json!({ "url": "https://siem.example.com/hec" }),
    )
    .await;
    let project: i64 = sqlx::query_scalar(
        "INSERT INTO projects (slug, name) VALUES ('alpha', 'Alpha') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, severity, title, detail)
         VALUES ($1, 'finding.new', 3, 'Open port on a.example.com', '{\"evidence\":\"hunter2\"}')",
    )
    .bind(project)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project)
        .execute(&pool)
        .await
        .unwrap();
    siem_tick(&deps).await.unwrap();

    let requests = http.requests.lock().unwrap();
    assert!(!requests[0].2.contains("hunter2"));
    let body: Value = serde_json::from_str(&requests[0].2).unwrap();
    assert_eq!(body["event"]["project"], "alpha");
    assert_eq!(body["event"]["severity"], "high");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_ndjson_cursor_resumes_after_the_last_id(pool: PgPool) {
    audit(&pool, "one").await;
    audit(&pool, "two").await;
    record_audit_event(&pool, None, None, "login_failure", "hunter2")
        .await
        .unwrap();
    let first = siem::audit_events_after(&pool, 0, 1).await.unwrap();
    let rest = siem::audit_events_after(&pool, first[0]["id"].as_i64().unwrap(), 10)
        .await
        .unwrap();
    assert_eq!(rest.len(), 2);
    assert_eq!(rest[0]["action"], "two");
    assert_eq!(rest[1]["target"], "(not a known user)");
}

async fn tick_now(deps: &Deps) -> bool {
    sqlx::query("UPDATE siem_export SET next_attempt_at = now()")
        .execute(&deps.pool)
        .await
        .unwrap();
    siem_tick(deps).await.unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_refused_row_is_isolated_set_aside_and_counted(pool: PgPool) {
    let http = Arc::new(Recorder::default());
    let deps = deps(&pool, http.clone());
    turn_on(
        &deps,
        "hec",
        json!({ "url": "https://siem.example.com/hec" }),
    )
    .await;
    for action in ["bad", "b", "c", "d"] {
        audit(&pool, action).await;
    }
    // Popped from the end: 4 rows refused, 2 refused, the first alone refused, the rest accepted.
    *http.statuses.lock().unwrap() = vec![200, 413, 400, 400];
    assert!(siem_tick(&deps).await.unwrap());
    assert!(siem_tick(&deps).await.unwrap());
    assert!(!siem_tick(&deps).await.unwrap());
    let export = siem::get(&pool).await.unwrap().unwrap();
    assert_eq!((export.rejected, export.batch_size), (1, 200));
    assert_eq!(export.last_error_code.as_deref(), Some("http_413"));
    assert_eq!(siem::pending(&pool).await.unwrap(), 3);
    tick_now(&deps).await;
    assert_eq!(siem::pending(&pool).await.unwrap(), 0);
    let requests = http.requests.lock().unwrap();
    assert!(!requests[3].2.contains(r#""action":"bad""#));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_queue_is_capped_by_rows_and_age_and_counts_what_it_drops(pool: PgPool) {
    let http = Arc::new(Recorder::default());
    let deps = deps(&pool, http.clone());
    turn_on(
        &deps,
        "hec",
        json!({ "url": "https://siem.example.com/hec" }),
    )
    .await;
    for action in ["a", "b", "c", "d"] {
        audit(&pool, action).await;
    }
    let mut connection = pool.acquire().await.unwrap();
    assert_eq!(siem::trim(&mut connection, 3, 3600).await.unwrap(), 1);
    sqlx::query("UPDATE siem_outbox SET queued_at = now() - interval '8 days'")
        .execute(&pool)
        .await
        .unwrap();
    siem_tick(&deps).await.unwrap();
    assert_eq!(siem::get(&pool).await.unwrap().unwrap().dropped, 4);
    assert_eq!(siem::pending(&pool).await.unwrap(), 0);
    assert!(http.requests.lock().unwrap().is_empty());
}

#[test]
fn only_azure_monitor_gets_the_token() {
    for endpoint in [
        "https://evil.example",
        "https://a.ingest.monitor.azure.com.evil.example",
        "https://a.ingest.monitor.azure.com:8443",
        "http://a.ingest.monitor.azure.com",
    ] {
        let config = json!({
            "endpoint": endpoint,
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "dcr_id": "dcr-1", "stream": "Custom-Limes",
        });
        assert!(
            limes_notify::validate_siem_config("sentinel", &config).is_err(),
            "{endpoint}"
        );
    }
}
