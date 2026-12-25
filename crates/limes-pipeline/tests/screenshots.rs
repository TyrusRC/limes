//! Screenshot jobs: queued only for projects that switched them on, gated like a probe, and what comes back from the
//! renderer is checked before it is stored. The renderer is a fake.

mod support;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use limes_db::screenshots;
use limes_pipeline::{Capture, Worker, enqueue_due_screenshots};
use limes_render::client::CaptureError;
use sqlx::PgPool;
use support::{FakeResolver, Lab};

/// Records what it was asked for and answers every URL the same way.
struct Camera {
    asked: Mutex<Vec<String>>,
    answer: Result<Vec<u8>, CaptureError>,
}

impl Camera {
    fn new(answer: Result<Vec<u8>, CaptureError>) -> Arc<Self> {
        Arc::new(Self {
            asked: Mutex::default(),
            answer,
        })
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Capture for Camera {
    fn capture<'a>(
        &'a self,
        url: &'a str,
        addresses: &'a [std::net::IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, CaptureError>> + Send + 'a>> {
        assert!(!addresses.is_empty(), "no vetted address");
        self.asked.lock().unwrap().push(url.to_owned());
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}

fn pixel() -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&[1, 2, 3]).unwrap();
    writer.finish().unwrap();
    out
}

async fn web_service(lab: &Lab) {
    sqlx::query(
        "INSERT INTO asset_facts (project_id, asset_id, kind, key, value, value_hash, source)
         VALUES ($1, $2, 'http', 'https:8443', '{\"url\":\"https://evil.invalid/\"}', decode(repeat('00', 32), 'hex'),
                 'httpx')",
    )
    .bind(lab.project)
    .bind(lab.root)
    .execute(&lab.pool)
    .await
    .unwrap();
}

async fn switch(lab: &Lab, enabled: bool) {
    screenshots::set_enabled(&lab.pool, lab.project, "alice", lab.user, enabled)
        .await
        .unwrap();
}

fn worker(lab: &Lab, resolver: FakeResolver, camera: &Arc<Camera>) -> Worker<FakeResolver> {
    lab.worker(resolver).with_renderer(camera.clone())
}

/// `(has image, error)` of every stored row.
async fn stored(lab: &Lab) -> Vec<(bool, Option<String>)> {
    sqlx::query_as("SELECT png IS NOT NULL, error FROM screenshots ORDER BY id")
        .fetch_all(&lab.pool)
        .await
        .unwrap()
}

/// Makes the last attempt old enough to be repeated.
async fn age(lab: &Lab) {
    sqlx::query("UPDATE screenshots SET attempted_at = now() - interval '8 days'")
        .execute(&lab.pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_capture_is_queued_only_when_switched_on_and_built_from_the_asset_name(pool: PgPool) {
    let lab = Lab::new(pool).await;
    web_service(&lab).await;
    assert!(enqueue_due_screenshots(&lab.pool).await.unwrap().is_empty());

    switch(&lab, true).await;
    assert_eq!(enqueue_due_screenshots(&lab.pool).await.unwrap().len(), 1);
    let camera = Camera::new(Ok(pixel()));
    let worker = worker(&lab, FakeResolver::public(), &camera);
    assert!(worker.claim_and_process_one().await.unwrap());
    // Not the URL the server claimed for itself.
    assert_eq!(camera.asked(), ["https://example.com:8443/"]);
    assert_eq!(stored(&lab).await, [(true, None)]);
    // Fresh: nothing more to do.
    assert!(enqueue_due_screenshots(&lab.pool).await.unwrap().is_empty());

    // A later failure keeps the earlier picture.
    age(&lab).await;
    enqueue_due_screenshots(&lab.pool).await.unwrap();
    let broken = Camera::new(Ok(b"<svg onload=alert(1)>".to_vec()));
    assert!(
        self::worker(&lab, FakeResolver::public(), &broken)
            .claim_and_process_one()
            .await
            .unwrap()
    );
    assert_eq!(
        stored(&lab).await,
        [(true, Some("the image was refused".to_owned()))]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_scope_gate_and_the_switch_are_checked_when_the_job_runs(pool: PgPool) {
    let lab = Lab::new(pool).await;
    web_service(&lab).await;
    switch(&lab, true).await;
    let camera = Camera::new(Ok(pixel()));

    // The name moved to a private address.
    enqueue_due_screenshots(&lab.pool).await.unwrap();
    let inside = FakeResolver::public().with("example.com", &["93.184.216.34", "10.0.0.7"]);
    assert!(
        worker(&lab, inside, &camera)
            .claim_and_process_one()
            .await
            .unwrap()
    );
    assert_eq!(
        stored(&lab).await,
        [(false, Some("the scope gate refused the host".to_owned()))]
    );

    // Switched off after the job was queued.
    age(&lab).await;
    enqueue_due_screenshots(&lab.pool).await.unwrap();
    switch(&lab, false).await;
    assert!(
        worker(&lab, FakeResolver::public(), &camera)
            .claim_and_process_one()
            .await
            .unwrap()
    );
    assert!(camera.asked().is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_ninth_service_gets_its_turn_and_nothing_is_queued_forever(pool: PgPool) {
    let lab = Lab::new(pool).await;
    for port in 9001..=9009 {
        sqlx::query(
            "INSERT INTO asset_facts (project_id, asset_id, kind, key, value, value_hash, source)
             VALUES ($1, $2, 'http', $3, '{}', decode(repeat('00', 32), 'hex'), 'httpx')",
        )
        .bind(lab.project)
        .bind(lab.root)
        .bind(format!("https:{port}"))
        .execute(&lab.pool)
        .await
        .unwrap();
    }
    switch(&lab, true).await;
    let camera = Camera::new(Ok(pixel()));
    let worker = worker(&lab, FakeResolver::public(), &camera);
    for _ in 0..2 {
        assert_eq!(enqueue_due_screenshots(&lab.pool).await.unwrap().len(), 1);
        assert!(worker.claim_and_process_one().await.unwrap());
    }
    assert_eq!(camera.asked().len(), 9);
    assert!(enqueue_due_screenshots(&lab.pool).await.unwrap().is_empty());
}
