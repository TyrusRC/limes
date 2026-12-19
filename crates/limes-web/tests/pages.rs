//! The project pages through the real router: filters, forms, decisions, escaping and the shell.

mod support;

use axum::http::StatusCode;
use limes_core::role::Role;
use sqlx::PgPool;
use support::*;

const HOSTILE: &str = "<script>alert(1)</script>";
const HOSTILE_IMG: &str = "<img src=x onerror=alert(2)>";

struct Lab {
    app: TestApp,
    pool: PgPool,
    project: i64,
    ids: SeededIds,
    other: SeededIds,
    admin: Client,
    standard: Client,
    reader: Client,
}

async fn lab(pool: PgPool) -> Lab {
    let admin = user_without_password(&pool, "admin", false).await;
    let standard = user_without_password(&pool, "standard", false).await;
    let reader = user_without_password(&pool, "reader", false).await;
    let other_admin = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    member(&pool, alpha, standard, Role::Standard).await;
    member(&pool, alpha, reader, Role::ReadOnly).await;
    let beta = project(&pool, "beta", "Beta", other_admin).await;
    let ids = seed_project(&pool, alpha, admin).await;
    let other = seed_project(&pool, beta, other_admin).await;
    let app = app(pool.clone());
    Lab {
        admin: app.signed_in(admin).await,
        standard: app.signed_in(standard).await,
        reader: app.signed_in(reader).await,
        app,
        pool,
        project: alpha,
        ids,
        other,
    }
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_says_not_assessed_instead_of_inventing_a_score(pool: PgPool) {
    let lab = lab(pool).await;
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(html.contains("Not assessed"));
    assert!(html.contains("There is no history yet"));
    assert!(html.contains("Top penalties") && html.contains("Categories"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_shows_score_history_and_counts_after_a_snapshot(pool: PgPool) {
    let lab = lab(pool).await;
    // The seeded finding sits on an owned root with no coverage row; cover every category so a score exists.
    sqlx::query(
        "INSERT INTO asset_category_coverage (project_id, asset_id, category, status)
         SELECT $1, $2, c, 'assessed' FROM unnest(ARRAY['website','encryption','email','dns','network','vulnerabilities','reputation','brand','leakage']) AS c",
    )
    .bind(lab.project)
    .bind(lab.ids.root)
    .execute(&lab.pool)
    .await
    .unwrap();
    let mut connection = lab.pool.acquire().await.unwrap();
    let now: i64 = sqlx::query_scalar("SELECT extract(epoch FROM now())::bigint")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let score = limes_db::findings::recompute_asset_scores(&mut connection, lab.project, now)
        .await
        .unwrap();
    limes_db::findings::write_score_snapshot(&mut connection, lab.project, now, &score)
        .await
        .unwrap();
    drop(connection);

    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(!html.contains("class=\"score\">Not assessed"), "{html}");
    assert!(html.contains("of 950"));
    assert!(html.contains("Cross-site scripting"), "top penalty");
    assert!(html.contains("medium"));
    assert!(!html.contains("There is no history yet"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn asset_filters_paging_and_validation(pool: PgPool) {
    let lab = lab(pool).await;
    let html = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets?scope=candidate")
            .await,
    )
    .await;
    assert!(html.contains("cand.other.org") && !html.contains(">example.com<"));
    for bad in ["scope=nope", "state=x", "kind=%27%3B"] {
        let response = lab
            .app
            .get(&lab.reader, &format!("/projects/alpha/assets?{bad}"))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    // Paging: more than one page of assets links to the next one by keyset.
    for number in 0..60 {
        limes_db::assets::add_manual(
            &lab.pool,
            lab.project,
            limes_core::asset::AssetKind::Hostname,
            &format!("h{number}.example.com"),
            1,
        )
        .await
        .unwrap();
    }
    let first = text(lab.app.get(&lab.reader, "/projects/alpha/assets").await).await;
    assert!(first.contains("Next page") && first.contains("after="));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn adding_an_asset_shows_the_reason_on_error_and_a_notice_once_on_success(pool: PgPool) {
    let lab = lab(pool).await;
    let response = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/assets",
            &[("kind", "hostname"), ("value", "*.example.com")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = text(response).await;
    assert!(html.contains("Wildcards are not assets") && html.contains("id=\"error-summary\""));
    assert!(
        html.contains("value=\"*.example.com\""),
        "the input is kept"
    );

    let response = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/assets",
            &[("kind", "hostname"), ("value", "App.Example.com")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/projects/alpha/assets");
    let cookie = header_value(&response, "set-cookie");
    assert!(cookie.starts_with("limes_flash=asset_saved;") && cookie.contains("HttpOnly"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM assets WHERE value = 'app.example.com'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'asset_added'"
        )
        .await,
        1
    );

    // The notice shows once: the page that shows it also clears the cookie.
    let mut with_notice = lab.standard.clone();
    with_notice.cookie = Some(format!(
        "{}; limes_flash=asset_saved",
        with_notice.cookie.clone().unwrap()
    ));
    let shown = lab.app.get(&with_notice, "/projects/alpha/assets").await;
    assert!(header_value(&shown, "set-cookie").contains("Max-Age=0"));
    let html = text(shown).await;
    assert!(html.contains("The asset was saved.") && html.contains("role=\"status\""));
    let again = text(lab.app.get(&lab.standard, "/projects/alpha/assets").await).await;
    assert!(!again.contains("The asset was saved."));
    // A made-up code shows nothing.
    let mut forged = lab.standard.clone();
    forged.cookie = Some(format!(
        "{}; limes_flash=<b>hi</b>",
        forged.cookie.clone().unwrap()
    ));
    let html = text(lab.app.get(&forged, "/projects/alpha/assets").await).await;
    assert!(!html.contains("hi</b>") && !html.contains("class=\"flash"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn accepting_a_candidate_is_recorded_and_never_authorises_active_testing(pool: PgPool) {
    let lab = lab(pool).await;
    let path = format!("/projects/alpha/assets/{}", lab.ids.candidate);
    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(detail.contains("Accept") && detail.contains("Reject"));
    let reader_view = text(lab.app.get(&lab.reader, &path).await).await;
    assert!(!reader_view.contains("/accept"), "a reader cannot decide");

    let response = lab
        .app
        .post(
            &lab.standard,
            &format!("{path}/accept"),
            &[("reason", "partner site")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let (tier, authorised, reason): (String, bool, String) = sqlx::query_as(
        "SELECT scope_tier, active_authorized, decision_reason FROM assets WHERE id = $1",
    )
    .bind(lab.ids.candidate)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        (tier.as_str(), authorised, reason.as_str()),
        ("co_brand", false, "partner site")
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'asset_accepted'"
        )
        .await,
        1
    );
    // Deciding again changes nothing and records nothing.
    let again = lab
        .app
        .post(&lab.standard, &format!("{path}/reject"), &[])
        .await;
    assert_eq!(again.status(), StatusCode::SEE_OTHER);
    assert!(header_value(&again, "set-cookie").contains("asset_not_a_candidate"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'asset_rejected'"
        )
        .await,
        0
    );
    let too_long = "x".repeat(501);
    let refused = lab
        .app
        .post(
            &lab.admin,
            &format!("{path}/accept"),
            &[("reason", &too_long)],
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn ids_of_another_project_are_always_not_found_and_change_nothing(pool: PgPool) {
    let lab = lab(pool).await;
    let foreign_asset = lab.other.candidate;
    let foreign_run = lab.other.run;
    let foreign_finding = lab.other.finding;
    for path in [
        format!("/projects/alpha/assets/{foreign_asset}"),
        format!("/projects/alpha/scans/{foreign_run}"),
        format!("/projects/alpha/scans/{foreign_run}/status"),
        format!("/projects/alpha/findings/{foreign_finding}"),
    ] {
        let response = lab.app.get(&lab.admin, &path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let waive = [
        ("kind", "accepted_risk"),
        ("justification", "x"),
        ("expires_days", "30"),
    ];
    for (path, fields) in [
        (
            format!("/projects/alpha/assets/{foreign_asset}/accept"),
            vec![],
        ),
        (
            format!("/projects/alpha/assets/{foreign_asset}/reject"),
            vec![],
        ),
        (format!("/projects/alpha/scans/{foreign_run}/stop"), vec![]),
        (
            format!("/projects/alpha/findings/{foreign_finding}/reopen"),
            vec![],
        ),
        (
            format!("/projects/alpha/findings/{foreign_finding}/waive"),
            waive.to_vec(),
        ),
        (
            "/projects/alpha/scans".to_owned(),
            vec![("asset_id", "ROOT"), ("mode", "asm")],
        ),
    ] {
        let fields: Vec<(String, String)> = fields
            .into_iter()
            .map(|(name, value): (&str, &str)| {
                let value = if value == "ROOT" {
                    lab.other.root.to_string()
                } else {
                    value.to_owned()
                };
                (name.to_owned(), value)
            })
            .collect();
        let borrowed: Vec<(&str, &str)> = fields
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let response = lab.app.post(&lab.admin, &path, &borrowed).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM waivers").await, 0);
    let still: String = sqlx::query_scalar("SELECT scope_tier FROM assets WHERE id = $1")
        .bind(foreign_asset)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(still, "candidate");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn starting_and_stopping_a_scan(pool: PgPool) {
    let lab = lab(pool).await;
    let page = text(lab.app.get(&lab.standard, "/projects/alpha/scans").await).await;
    assert!(page.contains("Start a scan") && page.contains("example.com"));
    let reader_page = text(lab.app.get(&lab.reader, "/projects/alpha/scans").await).await;
    assert!(!reader_page.contains("Start a scan"));

    let root = lab.ids.root.to_string();
    for (fields, status) in [
        (
            vec![("asset_id", root.as_str()), ("mode", "everything")],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            vec![
                ("asset_id", &lab.ids.candidate.to_string()[..]),
                ("mode", "asm"),
            ],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let response = lab
            .app
            .post(&lab.standard, "/projects/alpha/scans", &fields)
            .await;
        assert_eq!(response.status(), status);
    }
    let started = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/scans",
            &[("asset_id", &root), ("mode", "full")],
        )
        .await;
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    let run_url = location(&started);
    assert!(run_url.starts_with("/projects/alpha/scans/"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'scan_started'"
        )
        .await,
        1
    );
    let jobs = count(
        &lab.pool,
        "SELECT count(*) FROM scan_jobs WHERE stage = 'discovery'",
    )
    .await;
    assert!(jobs >= 1);

    // A second scan of the same domain is refused while the first is in flight.
    let second = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/scans",
            &[("asset_id", &root), ("mode", "asm")],
        )
        .await;
    assert_eq!(second.status(), StatusCode::CONFLICT);

    // The run page polls while active.
    let html = text(lab.app.get(&lab.standard, &run_url).await).await;
    assert!(html.contains("hx-get=\"") && html.contains("hx-trigger=\"every 3s\""));
    assert!(html.contains("Stop this scan") && html.contains("queued"));
    let fragment = text(
        lab.app
            .get(&lab.standard, &format!("{run_url}/status"))
            .await,
    )
    .await;
    assert!(fragment.contains("id=\"run-status\"") && !fragment.contains("<html"));
    let reader_html = text(lab.app.get(&lab.reader, &run_url).await).await;
    assert!(!reader_html.contains("Stop this scan"));

    // Stop needs the CSRF token.
    let mut no_token = lab.standard.clone();
    no_token.csrf = None;
    let refused = lab
        .app
        .post(&no_token, &format!("{run_url}/stop"), &[])
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let stopped = lab
        .app
        .post(&lab.standard, &format!("{run_url}/stop"), &[])
        .await;
    assert_eq!(stopped.status(), StatusCode::SEE_OTHER);
    let status: String =
        sqlx::query_scalar("SELECT status FROM scan_runs ORDER BY id DESC LIMIT 1")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(status, "cancelled");
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'scan_stop_requested'"
        )
        .await,
        1
    );
    // A finished run shows no polling and no Stop button.
    let done = text(lab.app.get(&lab.standard, &run_url).await).await;
    assert!(!done.contains("hx-trigger") && !done.contains("Stop this scan"));
    assert!(done.contains("cancelled"));
    let again = lab
        .app
        .post(&lab.standard, &format!("{run_url}/stop"), &[])
        .await;
    assert!(header_value(&again, "set-cookie").contains("run_already_finished"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_filters_detail_waiving_and_reopening(pool: PgPool) {
    let lab = lab(pool).await;
    let list = text(lab.app.get(&lab.reader, "/projects/alpha/findings").await).await;
    assert!(list.contains("Cross-site scripting"));
    for (query, shown) in [
        ("severity=medium", true),
        ("severity=high", false),
        ("category=leakage", false),
        ("category=vulnerabilities&status=unresolved", true),
        ("status=waived", false),
    ] {
        let html = text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/findings?{query}"))
                .await,
        )
        .await;
        assert_eq!(html.contains("Cross-site scripting"), shown, "{query}");
    }
    assert_eq!(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings?severity=bogus")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    let path = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(detail.contains("reflected") && detail.contains("Waive this finding"));
    assert!(
        !text(lab.app.get(&lab.reader, &path).await)
            .await
            .contains("Waive this finding")
    );

    let waive = format!("{path}/waive");
    for fields in [
        vec![
            ("kind", "accepted_risk"),
            ("justification", "  "),
            ("expires_days", "30"),
        ],
        vec![
            ("kind", "accepted_risk"),
            ("justification", "ok"),
            ("expires_days", "9999"),
        ],
        vec![
            ("kind", "other"),
            ("justification", "ok"),
            ("expires_days", "30"),
        ],
    ] {
        let response = lab.app.post(&lab.standard, &waive, &fields).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{fields:?}"
        );
        assert!(text(response).await.contains("id=\"error-summary\""));
    }
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM waivers").await, 0);

    let response = lab
        .app
        .post(
            &lab.standard,
            &waive,
            &[
                ("kind", "false_positive"),
                ("justification", "the parameter is not reflected"),
                ("expires_days", "90"),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let (kind, requested_by, in_the_future): (String, i64, bool) = sqlx::query_as(
        "SELECT kind, requested_by, expires_at > now() + interval '89 days' FROM waivers",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(kind, "false_positive");
    assert!(requested_by > 0 && in_the_future);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'finding_waived'"
        )
        .await,
        1
    );
    let waived = text(
        lab.app
            .get(
                &lab.reader,
                "/projects/alpha/findings?status=false_positive",
            )
            .await,
    )
    .await;
    assert!(waived.contains("Cross-site scripting"));
    let overview = text(lab.app.get(&lab.reader, "/projects/alpha/issues").await).await;
    assert!(overview.contains("There are no open issues"));
    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(
        detail.contains("the parameter is not reflected") && detail.contains("Reopen this finding")
    );
    // Already covered: a second decision is refused.
    let twice = lab
        .app
        .post(
            &lab.standard,
            &waive,
            &[
                ("kind", "accepted_risk"),
                ("justification", "again"),
                ("expires_days", "30"),
            ],
        )
        .await;
    assert_eq!(twice.status(), StatusCode::CONFLICT);

    let reopened = lab
        .app
        .post(&lab.standard, &format!("{path}/reopen"), &[])
        .await;
    assert_eq!(reopened.status(), StatusCode::SEE_OTHER);
    assert!(header_value(&reopened, "set-cookie").contains("finding_reopened"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'finding_reopened'"
        )
        .await,
        1
    );
    let issues = text(lab.app.get(&lab.reader, "/projects/alpha/issues").await).await;
    assert!(issues.contains("Cross-site scripting"));
    let nothing = lab
        .app
        .post(&lab.standard, &format!("{path}/reopen"), &[])
        .await;
    assert!(header_value(&nothing, "set-cookie").contains("nothing_to_reopen"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waiving_a_whole_issue_is_validated_audited_scoped_and_rescores(pool: PgPool) {
    let lab = lab(pool).await;
    let waive = "/projects/alpha/issues/waive";
    let fields = |definition: &'static str| {
        vec![
            ("definition_id", definition),
            ("kind", "accepted_risk"),
            ("justification", "tracked in the backlog"),
            ("expires_days", "30"),
        ]
    };
    let issues = text(lab.app.get(&lab.standard, "/projects/alpha/issues").await).await;
    assert!(issues.contains("Waive this issue"));
    let reader_view = text(lab.app.get(&lab.reader, "/projects/alpha/issues").await).await;
    assert!(!reader_view.contains("Waive this issue"));

    // Not open in this project, a bad expiry, and an empty justification all change nothing.
    for bad in [
        fields("no.such.definition"),
        vec![
            ("definition_id", "vigil:xss"),
            ("kind", "accepted_risk"),
            ("justification", " "),
            ("expires_days", "30"),
        ],
        vec![
            ("definition_id", "vigil:xss"),
            ("kind", "accepted_risk"),
            ("justification", "ok"),
            ("expires_days", "1"),
        ],
    ] {
        let response = lab.app.post(&lab.standard, waive, &bad).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad:?}"
        );
    }
    // A definition that only the other project has open is refused for this project too.
    sqlx::query("DELETE FROM findings WHERE project_id = $1")
        .bind(lab.project)
        .execute(&lab.pool)
        .await
        .unwrap();
    let response = lab
        .app
        .post(&lab.standard, waive, &fields("vigil:xss"))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM waivers").await, 0);
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM score_snapshots").await,
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waiving_an_issue_hides_it_records_an_audit_event_and_writes_a_score_snapshot(
    pool: PgPool,
) {
    let lab = lab(pool).await;
    let response = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/issues/waive",
            &[
                ("definition_id", "vigil:xss"),
                ("kind", "accepted_risk"),
                ("justification", "tracked in the backlog"),
                ("expires_days", "30"),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(header_value(&response, "set-cookie").contains("issue_waived"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM waivers WHERE scope = 'definition_all_assets' AND definition_id = 'vigil:xss'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'issue_waived'"
        )
        .await,
        1
    );
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM score_snapshots WHERE project_id = (SELECT id FROM projects WHERE slug = 'alpha')").await, 1);
    let issues = text(lab.app.get(&lab.reader, "/projects/alpha/issues").await).await;
    assert!(issues.contains("There are no open issues"));
    // The other project's identical issue is untouched.
    let beta = text(
        lab.app
            .get(&lab.admin, "/projects/alpha/findings?status=open")
            .await,
    )
    .await;
    assert!(!beta.contains("Cross-site scripting"));
    let other_open = count(
        &lab.pool,
        "SELECT count(*) FROM findings f WHERE f.project_id <> (SELECT id FROM projects WHERE slug = 'alpha') AND f.status = 'open'",
    )
    .await;
    assert_eq!(other_open, 1);
}

async fn asset_state(pool: &PgPool, id: i64) -> (String, bool, String) {
    sqlx::query_as("SELECT scope_tier, active_authorized, cadence_tier FROM assets WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn active_testing_and_cadence_are_confirmed_audited_and_project_scoped(pool: PgPool) {
    let lab = lab(pool).await;
    let candidate = lab.ids.candidate;
    let path = format!("/projects/alpha/assets/{candidate}");
    let testing = format!("{path}/active-testing");
    // A candidate (and any non-co-brand asset) can never be authorised.
    let refused = lab
        .app
        .post(
            &lab.standard,
            &testing,
            &[("action", "authorise"), ("confirm", "yes")],
        )
        .await;
    assert!(header_value(&refused, "set-cookie").contains("not_co_brand"));
    assert!(!asset_state(&lab.pool, candidate).await.1);

    lab.app
        .post(&lab.standard, &format!("{path}/accept"), &[])
        .await;
    assert_eq!(asset_state(&lab.pool, candidate).await.0, "co_brand");
    let page = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(page.contains("Authorise active testing"));
    assert!(
        !text(lab.app.get(&lab.reader, &path).await)
            .await
            .contains("Authorise active testing")
    );

    // Without the confirmation nothing changes.
    let unconfirmed = lab
        .app
        .post(&lab.standard, &testing, &[("action", "authorise")])
        .await;
    assert_eq!(unconfirmed.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!asset_state(&lab.pool, candidate).await.1);
    assert_eq!(
        lab.app
            .post(&lab.standard, &testing, &[("action", "bogus")])
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    let confirmed = lab
        .app
        .post(
            &lab.standard,
            &testing,
            &[("action", "authorise"), ("confirm", "yes")],
        )
        .await;
    assert_eq!(confirmed.status(), StatusCode::SEE_OTHER);
    assert!(asset_state(&lab.pool, candidate).await.1);
    lab.app
        .post(&lab.standard, &testing, &[("action", "revoke")])
        .await;
    assert!(!asset_state(&lab.pool, candidate).await.1);
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM audit_events WHERE action IN ('active_testing_authorised', 'active_testing_revoked')").await,
        2
    );

    // Cadence: allowlisted tiers only, audited.
    let cadence = format!("{path}/cadence");
    assert_eq!(
        lab.app
            .post(&lab.standard, &cadence, &[("tier", "hourly")])
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let saved = lab
        .app
        .post(&lab.standard, &cadence, &[("tier", "crown_jewel")])
        .await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(asset_state(&lab.pool, candidate).await.2, "crown_jewel");
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'cadence_changed'"
        )
        .await,
        1
    );

    // Another project's asset is not found and unchanged.
    let foreign = lab.other.candidate;
    for (route, fields) in [
        (
            "active-testing",
            vec![("action", "authorise"), ("confirm", "yes")],
        ),
        ("cadence", vec![("tier", "off")]),
    ] {
        let response = lab
            .app
            .post(
                &lab.admin,
                &format!("/projects/alpha/assets/{foreign}/{route}"),
                &fields,
            )
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{route}");
    }
    assert_eq!(
        asset_state(&lab.pool, foreign).await,
        ("candidate".to_owned(), false, "standard".to_owned())
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_review_queue_decides_candidates_in_bulk_and_owned_needs_the_checkbox(pool: PgPool) {
    use limes_core::asset::AssetKind;
    let lab = lab(pool).await;
    let admin_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let mut ids = vec![lab.ids.candidate];
    for name in ["one.other.org", "two.other.org", "three.other.org"] {
        ids.push(
            limes_db::assets::add_manual(
                &lab.pool,
                lab.project,
                AssetKind::Hostname,
                name,
                admin_id,
            )
            .await
            .unwrap()
            .id,
        );
    }
    let page = text(lab.app.get(&lab.reader, "/projects/alpha/review").await).await;
    assert!(page.contains("one.other.org") && !page.contains("Accept selected"));
    assert!(
        text(lab.app.get(&lab.standard, "/projects/alpha/review").await)
            .await
            .contains("Accept selected")
    );

    let ids_text: Vec<String> = ids.iter().map(ToString::to_string).collect();
    let post = |fields: Vec<(&str, String)>| {
        let owned: Vec<(String, String)> =
            fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        let lab = &lab;
        async move {
            let borrowed: Vec<(&str, &str)> = owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            lab.app
                .post(&lab.standard, "/projects/alpha/review", &borrowed)
                .await
        }
    };
    // Nothing selected, an unknown decision and a non-numeric id change nothing.
    assert_eq!(
        post(vec![("decision", "accept".into())]).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        post(vec![
            ("asset_id", ids_text[0].clone()),
            ("decision", "maybe".into())
        ])
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(vec![
            ("asset_id", "x".into()),
            ("decision", "accept".into())
        ])
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    // Accept two without the checkbox: co_brand, not testable. Reject one.
    let response = post(vec![
        ("asset_id", ids_text[0].clone()),
        ("asset_id", ids_text[1].clone()),
        ("decision", "accept".into()),
    ])
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    // Accept one with the ownership checkbox: owned_host, testable. A foreign id in the list is ignored.
    post(vec![
        ("asset_id", ids_text[2].clone()),
        ("asset_id", lab.other.candidate.to_string()),
        ("decision", "accept".into()),
        ("confirm_ownership", "yes".into()),
    ])
    .await;
    post(vec![
        ("asset_id", ids_text[3].clone()),
        ("decision", "reject".into()),
    ])
    .await;
    let tiers: Vec<(String, bool)> = sqlx::query_as(
        "SELECT scope_tier, active_authorized FROM assets WHERE id = ANY($1) ORDER BY id",
    )
    .bind(&ids)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        tiers,
        [
            ("co_brand".to_owned(), false),
            ("co_brand".to_owned(), false),
            ("owned_host".to_owned(), true),
            ("rejected".to_owned(), false)
        ]
    );
    let foreign: String = sqlx::query_scalar("SELECT scope_tier FROM assets WHERE id = $1")
        .bind(lab.other.candidate)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(foreign, "candidate");
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM audit_events WHERE action IN ('asset_accepted', 'asset_accepted_owned', 'asset_rejected')").await,
        4
    );
    // Decided assets leave the queue; a repeated decision changes nothing.
    let again = post(vec![
        ("asset_id", ids_text[3].clone()),
        ("decision", "accept".into()),
    ])
    .await;
    assert!(header_value(&again, "set-cookie").contains("asset_not_a_candidate"));
    let page = text(lab.app.get(&lab.standard, "/projects/alpha/review").await).await;
    assert!(page.contains("Nothing is waiting for review"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hostile_text_renders_escaped_on_every_page(pool: PgPool) {
    let lab = lab(pool).await;
    // Values a scanner or a tool could report, stored as they would be.
    sqlx::query("UPDATE assets SET value = $2 WHERE id = $1")
        .bind(lab.ids.candidate)
        .bind(HOSTILE)
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE finding_definitions SET title = $1")
        .bind(HOSTILE)
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE findings SET evidence = jsonb_build_object($1::text, $2::text), location = $2",
    )
    .bind(HOSTILE_IMG)
    .bind(HOSTILE_IMG)
    .execute(&lab.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE projects SET name = $1 WHERE slug = 'alpha'")
        .bind(HOSTILE)
        .execute(&lab.pool)
        .await
        .unwrap();
    let job: i64 = sqlx::query_scalar("SELECT id FROM scan_jobs WHERE run_id = $1")
        .bind(lab.ids.run)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO command_logs (project_id, scan_job_id, argv_redacted, duration_ms, tail)
         VALUES ($1, $2, ARRAY['httpx', $3], 5, $3)",
    )
    .bind(lab.project)
    .bind(job)
    .bind(HOSTILE_IMG)
    .execute(&lab.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE scan_jobs SET error = $1 WHERE id = $2")
        .bind(HOSTILE)
        .bind(job)
        .execute(&lab.pool)
        .await
        .unwrap();
    lab.app
        .post(
            &lab.admin,
            &format!("/projects/alpha/findings/{}/waive", lab.ids.finding),
            &[
                ("kind", "accepted_risk"),
                ("justification", HOSTILE),
                ("expires_days", "30"),
            ],
        )
        .await;

    lab.app
        .post(
            &lab.admin,
            &format!("/projects/alpha/findings/{}/notes", lab.ids.finding),
            &[("body", HOSTILE)],
        )
        .await;
    lab.app
        .post(
            &lab.admin,
            &format!("/projects/alpha/assets/{}/notes", lab.ids.candidate),
            &[("body", HOSTILE_IMG)],
        )
        .await;
    lab.app
        .post(
            &lab.admin,
            &format!("/projects/alpha/remediation/{}/messages", lab.ids.request),
            &[("body", HOSTILE)],
        )
        .await;
    sqlx::query("UPDATE remediation_requests SET title = $1, owner_name = $2")
        .bind(HOSTILE)
        .bind(HOSTILE_IMG)
        .execute(&lab.pool)
        .await
        .unwrap();
    let pages = [
        "/projects/alpha/remediation".to_owned(),
        format!("/projects/alpha/remediation/{}", lab.ids.request),
        "/projects/alpha".to_owned(),
        "/projects/alpha/assets".to_owned(),
        format!("/projects/alpha/assets/{}", lab.ids.candidate),
        "/projects/alpha/scans".to_owned(),
        format!("/projects/alpha/scans/{}", lab.ids.run),
        format!("/projects/alpha/scans/{}/status", lab.ids.run),
        "/projects/alpha/findings".to_owned(),
        format!("/projects/alpha/findings/{}", lab.ids.finding),
        "/projects/alpha/issues".to_owned(),
        "/projects/alpha/members".to_owned(),
        "/".to_owned(),
    ];
    let mut seen_escaped = 0;
    for path in &pages {
        let response = lab.app.get(&lab.admin, path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let html = text(response).await;
        assert!(
            !html.contains(HOSTILE) && !html.contains(HOSTILE_IMG),
            "{path} is not escaped"
        );
        assert!(
            !html.contains("<script>alert") && !html.contains("<img src=x"),
            "{path}"
        );
        if html.contains("&#60;script&#62;") || html.contains("&#60;img") {
            seen_escaped += 1;
        }
        // No inline style; every script tag loads a file from /static.
        assert!(!html.contains(" style="), "{path}");
        for script in html.match_indices("<script") {
            assert!(
                html[script.0..].starts_with("<script src=\"/static/"),
                "{path}"
            );
        }
    }
    assert!(
        seen_escaped >= 8,
        "the hostile text was rendered, escaped, on the pages: {seen_escaped}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_shell_has_a_switcher_a_user_menu_and_role_aware_navigation(pool: PgPool) {
    let lab = lab(pool).await;
    let html = text(lab.app.get(&lab.reader, "/projects/alpha/findings").await).await;
    assert!(html.contains("<details class=\"menu\">") && html.contains("href=\"/projects/alpha\""));
    assert!(
        !html.contains("href=\"/projects/beta\""),
        "the switcher lists only the user's projects"
    );
    assert!(html.contains("aria-current=\"page\">Findings</a>"));
    assert!(
        !html.contains("/projects/alpha/members"),
        "members is for admins"
    );
    assert!(
        html.contains("Signed in as <strong>reader</strong>")
            && html.contains("action=\"/logout\"")
    );
    let admin_html = text(lab.app.get(&lab.admin, "/projects/alpha").await).await;
    assert!(admin_html.contains("href=\"/projects/alpha/members\""));
    assert!(admin_html.contains("aria-current=\"page\">Overview</a>"));
    assert!(admin_html.contains("hx-headers"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn error_pages_are_generic(pool: PgPool) {
    let lab = lab(pool).await;
    let missing = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/999999")
            .await,
    )
    .await;
    assert!(missing.contains("There is nothing here."));
    let forbidden = lab
        .app
        .post(
            &lab.reader,
            "/projects/alpha/assets",
            &[("kind", "hostname"), ("value", "x.example.com")],
        )
        .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let html = text(forbidden).await;
    assert!(html.contains("You are not allowed to do this.") && !html.contains("assets"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn remediation_is_created_from_findings_with_roles_audit_and_the_ready_hint(pool: PgPool) {
    let lab = lab(pool).await;
    let finding = lab.ids.finding.to_string();
    let findings_page = text(lab.app.get(&lab.standard, "/projects/alpha/findings").await).await;
    assert!(findings_page.contains("name=\"finding_id\""));
    let reader_page = text(lab.app.get(&lab.reader, "/projects/alpha/findings").await).await;
    assert!(
        !reader_page.contains("name=\"finding_id\""),
        "read-only users get no selection form"
    );

    // A reader can look but not create; validation errors leave nothing behind.
    let create = |client: &Client, fields: Vec<(&str, &str)>| {
        let fields: Vec<(String, String)> = fields
            .into_iter()
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect();
        let client = client.clone();
        let app = &lab.app;
        async move {
            let borrowed: Vec<(&str, &str)> = fields
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            app.post(&client, "/projects/alpha/remediation", &borrowed)
                .await
        }
    };
    let before = count(&lab.pool, "SELECT count(*) FROM remediation_requests").await;
    assert_eq!(
        create(&lab.reader, vec![("title", "x"), ("finding_id", &finding)])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    for fields in [
        vec![("title", ""), ("finding_id", finding.as_str())],
        vec![("title", "x")],
        vec![
            ("title", "x"),
            ("finding_id", finding.as_str()),
            ("due_date", "2030-02-31"),
        ],
        vec![
            ("title", "x"),
            ("finding_id", finding.as_str()),
            ("assignee", "1"),
            ("owner_name", "n"),
        ],
        vec![
            ("title", "x"),
            ("finding_id", finding.as_str()),
            ("assignee", "999999"),
        ],
    ] {
        assert_eq!(
            create(&lab.standard, fields.clone()).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{fields:?}"
        );
    }
    let foreign = lab.other.finding.to_string();
    assert_eq!(
        create(
            &lab.standard,
            vec![("title", "x"), ("finding_id", &foreign)]
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM remediation_requests").await,
        before
    );

    let response = create(
        &lab.standard,
        vec![
            ("title", "Patch XSS"),
            ("finding_id", &finding),
            ("owner_name", "Vendor"),
            ("due_date", "2000-01-01"),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let detail_url = location(&response);
    let html = text(lab.app.get(&lab.standard, &detail_url).await).await;
    assert!(
        html.contains("Patch XSS") && html.contains("Vendor") && html.contains("class=\"overdue\"")
    );
    assert!(!html.contains("ready to verify"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'remediation_created'"
        )
        .await,
        3,
        "the two seeded requests and this one"
    );

    // Fixing the finding shows the hint but changes nothing by itself.
    sqlx::query("UPDATE findings SET status = 'fixed', fixed_at = now() WHERE id = $1")
        .bind(lab.ids.finding)
        .execute(&lab.pool)
        .await
        .unwrap();
    let html = text(lab.app.get(&lab.reader, &detail_url).await).await;
    assert!(html.contains("ready to verify"));
    assert!(!html.contains("/status\""), "a reader sees no status form");
    let list = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/remediation?status=open")
            .await,
    )
    .await;
    assert!(list.contains("ready to verify") && list.contains("overdue"));
    let status_url = format!("{detail_url}/status");

    // Standard may progress and resolve, but verifying and closing are admin decisions.
    assert_eq!(
        lab.app
            .post(&lab.standard, &status_url, &[("status", "resolved")])
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    for status in ["verified", "wont_fix"] {
        assert_eq!(
            lab.app
                .post(&lab.standard, &status_url, &[("status", status)])
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "{status}"
        );
    }
    assert_eq!(
        lab.app
            .post(&lab.reader, &status_url, &[("status", "open")])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        lab.app
            .post(&lab.admin, &status_url, &[("status", "bogus")])
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        lab.app
            .post(&lab.admin, &status_url, &[("status", "open")])
            .await
            .status(),
        StatusCode::CONFLICT,
        "resolved cannot jump back to open"
    );
    assert_eq!(
        lab.app
            .post(&lab.admin, &status_url, &[("status", "verified")])
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        lab.app
            .post(&lab.admin, &status_url, &[("status", "in_progress")])
            .await
            .status(),
        StatusCode::CONFLICT,
        "verified is final"
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'remediation_status'"
        )
        .await,
        2
    );

    // Messages and the owner.
    let message_url = format!("{detail_url}/messages");
    assert_eq!(
        lab.app
            .post(&lab.standard, &message_url, &[("body", "  ")])
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let too_long = "x".repeat(4001);
    assert_eq!(
        lab.app
            .post(&lab.standard, &message_url, &[("body", &too_long)])
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        lab.app
            .post(&lab.reader, &message_url, &[("body", "hi")])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        lab.app
            .post(&lab.standard, &message_url, &[("body", "deployed")])
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    let html = text(lab.app.get(&lab.reader, &detail_url).await).await;
    assert!(html.contains("deployed") && html.contains("standard"));
    let owner_url = format!("{detail_url}/owner");
    assert_eq!(
        lab.app
            .post(&lab.standard, &owner_url, &[("assignee", "999999")])
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "an owner who is not a member"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn remediation_and_notes_of_another_project_are_not_found_and_change_nothing(pool: PgPool) {
    let lab = lab(pool).await;
    let foreign = lab.other.request;
    for path in [format!("/projects/alpha/remediation/{foreign}")] {
        assert_eq!(
            lab.app.get(&lab.admin, &path).await.status(),
            StatusCode::NOT_FOUND
        );
    }
    for (path, fields) in [
        (
            format!("/projects/alpha/remediation/{foreign}/messages"),
            vec![("body", "x")],
        ),
        (
            format!("/projects/alpha/remediation/{foreign}/notes"),
            vec![("body", "x")],
        ),
        (
            format!("/projects/alpha/remediation/{foreign}/status"),
            vec![("status", "in_progress")],
        ),
        (
            format!("/projects/alpha/remediation/{foreign}/owner"),
            vec![("due_date", "2031-01-01")],
        ),
        (
            format!("/projects/alpha/findings/{}/notes", lab.other.finding),
            vec![("body", "x")],
        ),
        (
            format!("/projects/alpha/assets/{}/notes", lab.other.candidate),
            vec![("body", "x")],
        ),
    ] {
        let response = lab.app.post(&lab.admin, &path, &fields).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM remediation_messages").await,
        0
    );
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM notes").await, 0);
    let status: String =
        sqlx::query_scalar("SELECT status FROM remediation_requests WHERE id = $1")
            .bind(foreign)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(status, "open");
    // The list never shows the other project's request.
    let html = text(lab.app.get(&lab.admin, "/projects/alpha/remediation").await).await;
    assert!(html.contains(&format!("/remediation/{}\"", lab.ids.request)));
    assert!(!html.contains(&format!("/remediation/{foreign}\"")));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn notes_on_findings_and_assets_are_validated_audited_and_shown(pool: PgPool) {
    let lab = lab(pool).await;
    let finding_url = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let asset_url = format!("/projects/alpha/assets/{}", lab.ids.root);
    for url in [&finding_url, &asset_url] {
        let notes_url = format!("{url}/notes");
        assert_eq!(
            lab.app
                .post(&lab.reader, &notes_url, &[("body", "hi")])
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            lab.app
                .post(&lab.standard, &notes_url, &[("body", " ")])
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            lab.app
                .post(&lab.standard, &notes_url, &[("body", "checked in prod")])
                .await
                .status(),
            StatusCode::SEE_OTHER
        );
        let html = text(lab.app.get(&lab.reader, url).await).await;
        assert!(html.contains("checked in prod"), "{url}");
    }
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'note_added'"
        )
        .await,
        2
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn monitoring_page_lists_events_and_the_toggle_is_confirmed_audited_and_project_scoped(
    pool: PgPool,
) {
    let lab = lab(pool).await;
    let root = lab.ids.root;
    let (project,): (i64,) = sqlx::query_as("SELECT project_id FROM assets WHERE id = $1")
        .bind(root)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let mut connection = lab.pool.acquire().await.unwrap();
    let names = vec!["<script>x</script>.example.com".to_owned()];
    limes_db::monitoring::insert_sighting(
        &mut connection,
        project,
        &limes_db::monitoring::NewSighting {
            asset_id: root,
            tbs_sha256: &[7; 32],
            cert_sha256: None,
            names: &names,
            other_names: 2,
            wildcard: true,
            issuer: Some("Test CA"),
            not_before_epoch: None,
            not_after_epoch: None,
            source: "certspotter",
        },
    )
    .await
    .unwrap();
    limes_db::monitoring::record_event(
        &mut connection,
        project,
        "dns_changed",
        root,
        1,
        "CNAME changed",
        &serde_json::json!({}),
    )
    .await
    .unwrap();
    drop(connection);

    let page = text(lab.app.get(&lab.reader, "/projects/alpha/monitoring").await).await;
    assert!(page.contains("&#60;script&#62;") || page.contains("&lt;script&gt;"));
    assert!(!page.contains("<script>x"));
    assert!(page.contains("CNAME changed") && page.contains("Test CA"));
    assert!(
        !page.contains("Turn off"),
        "read-only members cannot change it"
    );
    let standard = text(
        lab.app
            .get(&lab.standard, "/projects/alpha/monitoring")
            .await,
    )
    .await;
    assert!(standard.contains("Turn off"));

    let path = format!("/projects/alpha/monitoring/{root}");
    assert_eq!(
        lab.app
            .post(&lab.standard, &path, &[("enabled", "maybe")])
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let saved = lab
        .app
        .post(&lab.standard, &path, &[("enabled", "off")])
        .await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let enabled: bool =
        sqlx::query_scalar("SELECT bool_and(enabled) FROM schedules WHERE asset_id = $1")
            .bind(root)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert!(!enabled);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'monitoring_disabled'"
        )
        .await,
        1
    );

    // Another project's root, and a non-root asset of this project, are 404 and unchanged.
    for asset in [lab.other.root, lab.ids.candidate] {
        let response = lab
            .app
            .post(
                &lab.admin,
                &format!("/projects/alpha/monitoring/{asset}"),
                &[("enabled", "off")],
            )
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{asset}");
    }
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM schedules").await, 2);
}

async fn pending_waiver(lab: &Lab, project: i64, finding: i64, user: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, justification, requested_by)
         SELECT f.project_id, 'accepted_risk', 'definition_all_assets', f.definition_id, $4, $3
         FROM findings f WHERE f.project_id = $1 AND f.id = $2
         RETURNING id",
    )
    .bind(project)
    .bind(finding)
    .bind(user)
    .bind("<b>risk</b> accepted")
    .fetch_one(&lab.pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn notes_on_waivers_and_remediation_requests_follow_the_roles_are_audited_and_escaped(
    pool: PgPool,
) {
    let lab = lab(pool).await;
    let admin_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let waiver = pending_waiver(&lab, lab.project, lab.ids.finding, admin_id).await;
    let waiver_url = format!("/projects/alpha/waivers/{waiver}");
    let request_url = format!("/projects/alpha/remediation/{}", lab.ids.request);
    for url in [&waiver_url, &request_url] {
        let notes_url = format!("{url}/notes");
        // Everyone can read the page, only standard and above can write.
        assert_eq!(lab.app.get(&lab.reader, url).await.status(), StatusCode::OK);
        let html = text(lab.app.get(&lab.reader, url).await).await;
        assert!(!html.contains(&notes_url), "a reader sees no form: {url}");
        assert_eq!(
            lab.app
                .post(&lab.reader, &notes_url, &[("body", "hi")])
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            lab.app
                .post(&lab.standard, &notes_url, &[("body", " ")])
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        // A note without the CSRF token is refused and stores nothing.
        let mut no_token = lab.standard.clone();
        no_token.csrf = None;
        let refused = lab
            .app
            .post(&no_token, &notes_url, &[("body", "sneaky")])
            .await;
        assert!(refused.status().is_client_error(), "{url}");
        assert_eq!(
            lab.app
                .post(
                    &lab.standard,
                    &notes_url,
                    &[("body", "<script>alert(1)</script> checked")]
                )
                .await
                .status(),
            StatusCode::SEE_OTHER
        );
        let html = text(lab.app.get(&lab.reader, url).await).await;
        assert!(
            html.contains("&#60;script&#62;alert(1)&#60;/script&#62; checked"),
            "{url}"
        );
        assert!(!html.contains("<script>alert(1)"), "{url}");
        assert!(!html.contains("sneaky"));
    }
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'note_added'"
        )
        .await,
        2
    );
    // The waiver page escapes the justification and the finding page links to the decision only when active.
    let html = text(lab.app.get(&lab.reader, &waiver_url).await).await;
    assert!(html.contains("&#60;b&#62;risk&#60;/b&#62; accepted") && !html.contains("<b>risk"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waivers_and_their_notes_of_another_project_are_not_found_and_change_nothing(pool: PgPool) {
    let lab = lab(pool).await;
    let other_admin: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'other'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let beta: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'beta'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let foreign = pending_waiver(&lab, beta, lab.other.finding, other_admin).await;
    let path = format!("/projects/alpha/waivers/{foreign}");
    assert_eq!(
        lab.app.get(&lab.admin, &path).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        lab.app
            .post(&lab.admin, &format!("{path}/notes"), &[("body", "x")])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        lab.app
            .get(&lab.admin, "/projects/alpha/waivers/999999")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM notes").await, 0);
}
