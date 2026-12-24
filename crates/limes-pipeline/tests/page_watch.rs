//! The page change watch through whole runs: the probe stage feeds it, and the checks stage that follows must not
//! close what it raised. httpx is a fake that prints what each step says.

mod support;

use limes_db::page_watch::{self, AcceptOutcome};
use limes_db::scans::RunMode;
use limes_pipeline::Worker;
use sqlx::PgPool;
use support::{FakeResolver, Lab};

const ORIGINAL: u64 = 0x0123_4567_89ab_cdef;
/// Every bit differs: an unrelated page. The top bit is set, so the stored signed number is covered too.
const REPLACED: u64 = !ORIGINAL;

/// One answer of `https://www.example.com`.
fn answer(status: u16, title: &str, simhash: u64, extra_header: &str) -> String {
    format!(
        r#"{{"url":"https://www.example.com:443","host_ip":"93.184.216.34","status_code":{status},"title":"{title}","header":{{"server":"nginx"{extra_header}}},"hash":{{"body_simhash":"{simhash}","header_simhash":"1"}},"failed":false}}"#
    )
}

async fn run_with(lab: &Lab, worker: &Worker<FakeResolver>, line: &str) {
    lab.tool("httpx", &format!("cat <<'LIMES_EOF'\n{line}\nLIMES_EOF"));
    let run = lab.start(RunMode::Asm).await;
    lab.drain(worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
}

/// `(id, status)` of the page change findings.
async fn page_findings(lab: &Lab) -> Vec<(i64, String)> {
    sqlx::query_as(
        "SELECT id, status FROM findings WHERE project_id = $1 AND definition_id = 'web.page_changed' ORDER BY id",
    )
    .bind(lab.project)
    .fetch_all(&lab.pool)
    .await
    .unwrap()
}

async fn statuses(lab: &Lab) -> Vec<String> {
    page_findings(lab)
        .await
        .into_iter()
        .map(|(_, status)| status)
        .collect()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_replaced_page_is_raised_and_only_proof_or_a_person_closes_it(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker(FakeResolver::public());
    let original = answer(200, "Acme", ORIGINAL, "");
    let replaced = answer(200, "Hacked", REPLACED, "");

    run_with(&lab, &worker, &original).await;
    assert!(
        statuses(&lab).await.is_empty(),
        "the first page is the baseline"
    );

    // An update (new title, nearly the same body), a refusal, a challenge and no answer raise nothing.
    for quiet in [
        answer(200, "Acme - winter", ORIGINAL ^ 0b111, ""),
        answer(403, "Access denied", REPLACED, ""),
        answer(
            200,
            "Just a moment",
            REPLACED,
            r#","cf_mitigated":"challenge""#,
        ),
        r#"{"url":"https://www.example.com:443","failed":true}"#.to_owned(),
    ] {
        run_with(&lab, &worker, &quiet).await;
        assert!(statuses(&lab).await.is_empty(), "{quiet}");
    }

    run_with(&lab, &worker, &replaced).await;
    assert_eq!(statuses(&lab).await, ["open"]);

    // A refusal does not prove the page is back, and the checks stage leaves the finding alone.
    run_with(&lab, &worker, &answer(503, "Unavailable", ORIGINAL, "")).await;
    assert_eq!(statuses(&lab).await, ["open"]);

    // The accepted title over the replaced body proves nothing.
    run_with(&lab, &worker, &answer(200, "Acme", REPLACED, "")).await;
    assert_eq!(statuses(&lab).await, ["open"]);

    run_with(&lab, &worker, &original).await;
    assert_eq!(statuses(&lab).await, ["fixed"]);

    run_with(&lab, &worker, &replaced).await;
    assert_eq!(statuses(&lab).await, ["regressed"]);

    let finding = page_findings(&lab).await[0].0;
    let user: i64 = sqlx::query_scalar("SELECT id FROM users LIMIT 1")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let accept = |seen| page_watch::accept(&lab.pool, lab.project, finding, user, seen);
    assert_eq!(accept(ORIGINAL).await.unwrap(), AcceptOutcome::Changed);
    assert_eq!(accept(REPLACED).await.unwrap(), AcceptOutcome::Accepted);
    assert_eq!(accept(REPLACED).await.unwrap(), AcceptOutcome::NotOpen);

    // The new page is the baseline now.
    run_with(&lab, &worker, &replaced).await;
    assert_eq!(statuses(&lab).await, ["fixed"]);
    run_with(&lab, &worker, &original).await;
    assert_eq!(statuses(&lab).await, ["regressed"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_vanished_service_closes_its_finding_but_keeps_its_baseline(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker(FakeResolver::public());
    run_with(&lab, &worker, &answer(200, "Acme", ORIGINAL, "")).await;
    run_with(&lab, &worker, &answer(200, "Hacked", REPLACED, "")).await;
    assert_eq!(statuses(&lab).await, ["open"]);

    // Another port answers, so the probe succeeded and the `http` fact of 443 is removed.
    let elsewhere = answer(200, "Other", ORIGINAL, "").replace(":443", ":8443");
    run_with(&lab, &worker, &elsewhere).await;
    assert_eq!(statuses(&lab).await, ["fixed"]);
    // The baseline of the vanished service stays, but no finding is linked to it any more.
    let linked: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT finding_id FROM page_watch WHERE project_id = $1 AND service = 'https:443'",
    )
    .bind(lab.project)
    .fetch_optional(&lab.pool)
    .await
    .unwrap();
    assert_eq!(linked, Some(None));
}
