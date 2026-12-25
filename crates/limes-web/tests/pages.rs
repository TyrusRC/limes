//! The project pages through the real router: filters, forms, decisions, escaping and the shell.

mod support;

use axum::http::StatusCode;
use limes_core::{asset::AssetKind, role::Role};
use sqlx::PgPool;
use support::*;

const HOSTILE: &str = "<script>alert(1)</script>";
const HOSTILE_IMG: &str = "<img src=x onerror=alert(2)>";

struct Lab {
    app: TestApp,
    pool: PgPool,
    project: i64,
    other_project: i64,
    other_admin: i64,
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
        other_project: beta,
        other_admin,
        ids,
        other,
    }
}

/// Whether the navigation marks this section as the current one.
fn is_current_section(html: &str, section: &str) -> bool {
    html.contains(&format!(" aria-current=\"page\" title=\"{section}\">"))
}

/// The address behind the link of a page button such as `Next page`.
fn page_link(html: &str, text: &str) -> String {
    let before = html
        .split(&format!("\">{text}</a>"))
        .next()
        .filter(|before| before.len() < html.len())
        .unwrap_or_else(|| panic!("no {text}: {html}"));
    before
        .rsplit("href=\"")
        .next()
        .unwrap()
        .replace("&#38;", "&")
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
    assert!(html.contains("Fix first") && html.contains("Categories"));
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
    // One verified medium on the only asset: 950 * exp(-25 / 320).
    assert!(html.contains(
        "Preview, not your rating: the proposed model limes-score-v3 would give 879 of 950, with 1 assets included."
    ), "{html}");
    let stored: String = sqlx::query_scalar("SELECT DISTINCT model_version FROM score_snapshots")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(stored, "limes-score-v2");
    assert!(html.contains("Cross-site scripting"), "an issue to fix");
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
    assert!(html.contains("Stop this scan") && html.contains("Queued"));
    // The included status block is markup, not escaped text.
    assert!(html.contains("<div id=\"run-status\"") && !html.contains("&#60;div"));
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
    assert!(done.contains("Cancelled"));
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
        ("status=all", true),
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
    let overview = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/issues")
            .await,
    )
    .await;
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
    let issues = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/issues")
            .await,
    )
    .await;
    assert!(issues.contains("Cross-site scripting"));
    let nothing = lab
        .app
        .post(&lab.standard, &format!("{path}/reopen"), &[])
        .await;
    assert!(header_value(&nothing, "set-cookie").contains("nothing_to_reopen"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn accepting_a_new_page_closes_the_finding_and_a_reader_may_not(pool: PgPool) {
    let lab = lab(pool).await;
    let path = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let accept = format!("{path}/accept-page");
    let button = "Accept the new page";
    assert!(
        !text(lab.app.get(&lab.standard, &path).await)
            .await
            .contains(button)
    );

    let mut connection = lab.pool.acquire().await.unwrap();
    let asset: i64 = sqlx::query_scalar("SELECT asset_id FROM findings WHERE id = $1")
        .bind(lab.ids.finding)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    for (title, simhash) in [("Acme", 1), ("Hacked", u64::MAX)] {
        limes_db::page_watch::observe(
            &mut connection,
            lab.project,
            asset,
            "https:443",
            title,
            simhash,
        )
        .await
        .unwrap();
    }
    limes_db::page_watch::link(
        &mut connection,
        lab.project,
        asset,
        "https:443",
        lab.ids.finding,
    )
    .await
    .unwrap();
    drop(connection);

    // A standing decision would hide every later replacement, so none can be made, one by one or per issue.
    sqlx::query(
        "INSERT INTO finding_definitions
         SELECT (jsonb_populate_record(d, '{\"id\": \"web.page_changed\"}')).*
         FROM finding_definitions d JOIN findings f ON f.definition_id = d.id WHERE f.id = $1",
    )
    .bind(lab.ids.finding)
    .execute(&lab.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE findings SET definition_id = 'web.page_changed' WHERE id = $1")
        .bind(lab.ids.finding)
        .execute(&lab.pool)
        .await
        .unwrap();
    let decision = [
        ("kind", "false_positive"),
        ("justification", "ours"),
        ("expires_days", "30"),
        ("definition_id", "web.page_changed"),
    ];
    for target in [
        format!("{path}/waive"),
        "/projects/alpha/findings/issues/waive".to_owned(),
    ] {
        let response = lab.app.post(&lab.standard, &target, &decision).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(text(response).await.contains("Accept the new page"));
    }
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM waivers").await, 0);

    assert!(
        text(lab.app.get(&lab.standard, &path).await)
            .await
            .contains(button)
    );
    assert!(
        !text(lab.app.get(&lab.reader, &path).await)
            .await
            .contains(button)
    );
    let refused = lab
        .app
        .post(&lab.reader, &accept, &[("seen", "18446744073709551615")])
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let stale = lab.app.post(&lab.standard, &accept, &[("seen", "1")]).await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    let response = lab
        .app
        .post(&lab.standard, &accept, &[("seen", "18446744073709551615")])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(header_value(&response, "set-cookie").contains("page_accepted"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM page_watch WHERE baseline_title = 'Hacked'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'page_change_accepted'"
        )
        .await,
        1
    );
    assert!(
        !text(lab.app.get(&lab.standard, &path).await)
            .await
            .contains(button)
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_finding_of_a_gated_template_takes_no_fix_claim(pool: PgPool) {
    let lab = lab(pool).await;
    let (service, template) = ("app.example.com:443", "panel-default-login");
    assert!(
        limes_db::gated::claim(&lab.pool, lab.project, lab.ids.run, service, template)
            .await
            .unwrap()
    );
    let mut connection = lab.pool.acquire().await.unwrap();
    limes_db::gated::link_finding(
        &mut connection,
        lab.project,
        service,
        template,
        lab.ids.finding,
    )
    .await
    .unwrap();
    drop(connection);
    let path = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(detail.contains("Resolve this finding"));
    assert!(!detail.contains("Claim this is fixed") && !detail.contains("Re-check this asset"));
    let claim = lab
        .app
        .post(
            &lab.standard,
            &format!("{path}/claim-fix"),
            &[("note", "x")],
        )
        .await;
    assert_eq!(claim.status(), StatusCode::CONFLICT);
    assert!(text(claim).await.contains("Resolve it with a note"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn claiming_a_fix_records_it_but_never_closes_the_finding(pool: PgPool) {
    let lab = lab(pool).await;
    let path = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let claim = format!("{path}/claim-fix");

    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(detail.contains("Claim this is fixed"));
    assert!(
        !text(lab.app.get(&lab.reader, &path).await)
            .await
            .contains("Claim this is fixed"),
        "a reader may not claim a fix"
    );
    // The finding's asset is the seeded root domain, which is scannable on its own.
    assert!(detail.contains(&format!("/scans?asset={}&mode=check", lab.ids.root)));

    let empty = lab.app.post(&lab.standard, &claim, &[("note", "  ")]).await;
    assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM finding_claims").await,
        0
    );

    let response = lab
        .app
        .post(
            &lab.standard,
            &claim,
            &[("note", "patched the template and redeployed")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(header_value(&response, "set-cookie").contains("fix_claimed"));
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM finding_claims").await,
        1
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'finding_fix_claimed'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM change_events WHERE kind = 'finding.fix_claimed'"
        )
        .await,
        1
    );
    // The claim is only a record: the finding is still open, nothing but a scan's own result closes it.
    let status: String = sqlx::query_scalar("SELECT status FROM findings WHERE id = $1")
        .bind(lab.ids.finding)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(status, "open");

    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(detail.contains("patched the template and redeployed"));
    assert!(detail.contains("Fix claims"));

    // Findings of another project are untouched by a foreign claim id.
    let other_path = format!("/projects/alpha/findings/{}/claim-fix", lab.other.finding);
    let foreign = lab
        .app
        .post(&lab.standard, &other_path, &[("note", "nope")])
        .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    // A note between the old 2000-char waiver-justification bound and the 4000 characters the migration, the
    // web-layer validation and the textarea all agree a note may hold.
    let long_note = "x".repeat(3000);
    let long = lab
        .app
        .post(&lab.standard, &claim, &[("note", long_note.as_str())])
        .await;
    assert_eq!(long.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM finding_claims").await,
        2
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waiving_a_whole_issue_is_validated_audited_scoped_and_rescores(pool: PgPool) {
    let lab = lab(pool).await;
    let waive = "/projects/alpha/findings/issues/waive";
    let fields = |definition: &'static str| {
        vec![
            ("definition_id", definition),
            ("kind", "accepted_risk"),
            ("justification", "tracked in the backlog"),
            ("expires_days", "30"),
        ]
    };
    let issues = text(
        lab.app
            .get(&lab.standard, "/projects/alpha/findings/issues")
            .await,
    )
    .await;
    assert!(issues.contains("Waive this issue"));
    let reader_view = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/issues")
            .await,
    )
    .await;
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
            "/projects/alpha/findings/issues/waive",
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
    let issues = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/issues")
            .await,
    )
    .await;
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
            .post(
                &lab.standard,
                &cadence,
                &[("tier", "hourly"), ("mode", "asm")],
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        lab.app
            .post(
                &lab.standard,
                &cadence,
                &[("tier", "crown_jewel"), ("mode", "nightly")],
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let saved = lab
        .app
        .post(
            &lab.standard,
            &cadence,
            &[("tier", "crown_jewel"), ("mode", "full")],
        )
        .await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(asset_state(&lab.pool, candidate).await.2, "crown_jewel");
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT scheduled_mode FROM assets WHERE id = $1")
            .bind(candidate)
            .fetch_one(&lab.pool)
            .await
            .unwrap(),
        "full"
    );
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
        ("cadence", vec![("tier", "off"), ("mode", "asm")]),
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
        "/projects/alpha/findings/issues".to_owned(),
        "/projects/alpha/findings/waivers".to_owned(),
        "/projects/alpha/search?q=script".to_owned(),
        "/projects/alpha/audit".to_owned(),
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
    assert!(is_current_section(&html, "Findings"));
    assert!(
        !html.contains("/projects/alpha/members"),
        "members is for admins"
    );
    assert!(
        html.contains("Signed in as <strong>reader</strong>")
            && html.contains("action=\"/logout\"")
    );
    let admin_html = text(lab.app.get(&lab.admin, "/projects/alpha").await).await;
    // One link leads to the settings; each page there has the way to the others.
    assert!(admin_html.contains("href=\"/projects/alpha/settings\""));
    assert!(!admin_html.contains("href=\"/projects/alpha/members\""));
    let settings = text(lab.app.get(&lab.admin, "/projects/alpha/audit").await).await;
    assert!(settings.contains("href=\"/projects/alpha/members\""));
    assert!(
        is_current_section(&settings, "Settings") && is_current_section(&settings, "Audit log")
    );
    assert!(is_current_section(&admin_html, "Overview"));
    assert!(admin_html.contains("hx-headers"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_exploited_issue_is_marked_on_the_overview(pool: PgPool) {
    let lab = lab(pool).await;
    let before = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(before.contains("Cross-site scripting") && !before.contains("Exploited now"));
    sqlx::query(
        "INSERT INTO finding_cves (project_id, finding_id, cve) VALUES ($1, $2, 'CVE-2024-0002')",
    )
    .bind(lab.project)
    .bind(lab.ids.finding)
    .execute(&lab.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO cve_intel (cve, epss, kev) VALUES ('CVE-2024-0002', 0.5, true)")
        .execute(&lab.pool)
        .await
        .unwrap();
    let after = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(after.contains("Exploited now"), "{after}");
    // Another project's finding with the same issue does not mark it there.
    let other = lab.app.signed_in(lab.other_admin).await;
    let beta = text(lab.app.get(&other, "/projects/beta").await).await;
    assert!(!beta.contains("Exploited now"));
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
    assert!(list.contains("ready to verify") && list.contains(">Overdue<"));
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

/// Two nodes joined by a `cname` edge and an attack path over them, stored on `finding`.
async fn seed_path(pool: &PgPool, project: i64, finding: i64, from: i64, to: i64) {
    let mut nodes = Vec::new();
    for asset in [from, to] {
        let node: i64 = sqlx::query_scalar(
            "INSERT INTO graph_nodes (project_id, kind, asset_id) VALUES ($1, 'asset', $2) RETURNING id",
        )
        .bind(project)
        .bind(asset)
        .fetch_one(pool)
        .await
        .unwrap();
        nodes.push(node);
    }
    let edge: i64 = sqlx::query_scalar(
        "INSERT INTO graph_edges (project_id, src_node_id, dst_node_id, kind, source)
         VALUES ($1, $2, $3, 'cname', 'test') RETURNING id",
    )
    .bind(project)
    .bind(nodes[0])
    .bind(nodes[1])
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO attack_paths (project_id, finding_id, rule_id, rule_version, node_ids, edge_ids, contributing_finding_ids)
         VALUES ($1, $2, 'combo.test', 1, $3, $4, $5)",
    )
    .bind(project)
    .bind(finding)
    .bind(&nodes)
    .bind(vec![edge])
    .bind(vec![finding])
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_attack_paths_page_shows_chains_and_blast_radius_escaped_and_scoped(pool: PgPool) {
    let lab = lab(pool).await;
    seed_path(
        &lab.pool,
        lab.project,
        lab.ids.finding,
        lab.ids.root,
        lab.ids.candidate,
    )
    .await;
    // A path of the other project must never show up.
    seed_path(
        &lab.pool,
        lab.other_project,
        lab.other.finding,
        lab.other.root,
        lab.other.candidate,
    )
    .await;
    sqlx::query("UPDATE assets SET value = $2 WHERE id = $1")
        .bind(lab.ids.candidate)
        .bind(HOSTILE)
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE finding_definitions SET title = $1")
        .bind(HOSTILE_IMG)
        .execute(&lab.pool)
        .await
        .unwrap();

    let uri = format!(
        "/projects/alpha/attack-paths?asset={}&depth=2",
        lab.ids.root
    );
    let response = lab.app.get(&lab.reader, &uri).await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = text(response).await;
    assert!(html.contains("combo.test") && html.contains("example.com"));
    assert!(html.contains("cname"), "the edge kind is shown");
    assert!(html.contains("Reached from"), "the blast radius is shown");
    assert!(
        html.contains("&#60;script&#62;"),
        "hostile node label is escaped"
    );
    assert!(!html.contains(HOSTILE) && !html.contains(HOSTILE_IMG));
    assert!(!html.contains("<img src=x"));

    // The detail pages link to it.
    let finding = text(
        lab.app
            .get(
                &lab.reader,
                &format!("/projects/alpha/findings/{}", lab.ids.finding),
            )
            .await,
    )
    .await;
    assert!(finding.contains("/projects/alpha/attack-paths#finding-"));
    let asset = text(
        lab.app
            .get(
                &lab.reader,
                &format!("/projects/alpha/assets/{}", lab.ids.root),
            )
            .await,
    )
    .await;
    assert!(asset.contains(&format!(
        "/projects/alpha/attack-paths?asset={}",
        lab.ids.root
    )));

    // An asset of another project shows nothing, and a bad depth is refused.
    let foreign = text(
        lab.app
            .get(
                &lab.reader,
                &format!("/projects/alpha/attack-paths?asset={}", lab.other.root),
            )
            .await,
    )
    .await;
    assert!(foreign.contains("not found in this project") && !foreign.contains("Reached from"));
    let bad = lab
        .app
        .get(&lab.reader, "/projects/alpha/attack-paths?depth=9")
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // The other project's page lists only its own path, and an outsider sees a 404 for alpha's.
    let beta_admin = lab.app.signed_in(lab.other_admin).await;
    let beta = text(
        lab.app
            .get(&beta_admin, "/projects/beta/attack-paths")
            .await,
    )
    .await;
    assert!(beta.contains("combo.test") && beta.contains("cname"));
    assert_eq!(
        lab.app
            .get(&beta_admin, "/projects/alpha/attack-paths")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

async fn audit_targets(pool: &PgPool, action: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT target FROM audit_events WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn tags_are_created_applied_filtered_shown_audited_and_project_scoped(pool: PgPool) {
    let lab = lab(pool).await;
    let root = lab.ids.root;

    // A reader cannot create or apply tags; a standard member can.
    let denied = lab
        .app
        .post(
            &lab.reader,
            "/projects/alpha/tags",
            &[("name", "production")],
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    for bad in ["", "has space", "<script>", &"a".repeat(33)] {
        let response = lab
            .app
            .post(&lab.standard, "/projects/alpha/tags", &[("name", bad)])
            .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(!text(response).await.contains("<script>"));
    }
    let created = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/tags",
            &[("name", "  Production ")],
        )
        .await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    // The same name again changes nothing and is not audited twice.
    lab.app
        .post(
            &lab.standard,
            "/projects/alpha/tags",
            &[("name", "production")],
        )
        .await;
    assert_eq!(audit_targets(&lab.pool, "tag_created").await.len(), 1);
    let tag_id: i64 =
        sqlx::query_scalar("SELECT id FROM tags WHERE project_id = $1 AND name = 'production'")
            .bind(lab.project)
            .fetch_one(&lab.pool)
            .await
            .unwrap();

    // Apply, and a second time (refused with a notice, not audited again).
    let apply = format!("/projects/alpha/assets/{root}/tags");
    let tag_field = tag_id.to_string();
    let applied = lab
        .app
        .post(&lab.standard, &apply, &[("tag_id", &tag_field)])
        .await;
    assert_eq!(applied.status(), StatusCode::SEE_OTHER);
    lab.app
        .post(&lab.standard, &apply, &[("tag_id", &tag_field)])
        .await;
    assert_eq!(
        audit_targets(&lab.pool, "asset_tagged").await,
        vec![format!("{root}:{tag_id}")]
    );
    let reader_apply = lab
        .app
        .post(&lab.reader, &apply, &[("tag_id", &tag_field)])
        .await;
    assert_eq!(reader_apply.status(), StatusCode::FORBIDDEN);

    // Shown on the detail page and the list; filtered by tag.
    let detail = text(
        lab.app
            .get(&lab.reader, &format!("/projects/alpha/assets/{root}"))
            .await,
    )
    .await;
    assert!(detail.contains("production"));
    let filtered = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets?tag=production")
            .await,
    )
    .await;
    assert!(filtered.contains("example.com") && !filtered.contains("cand.other.org"));
    let none = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets?tag=staging")
            .await,
    )
    .await;
    assert!(none.contains("No assets match"));
    let bad = lab
        .app
        .get(&lab.reader, "/projects/alpha/assets?tag=%3Cscript%3E")
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // Another project's asset and tag are not found and nothing changes.
    let foreign_asset = lab
        .app
        .post(
            &lab.standard,
            &format!("/projects/alpha/assets/{}/tags", lab.other.root),
            &[("tag_id", &tag_field)],
        )
        .await;
    assert_eq!(foreign_asset.status(), StatusCode::NOT_FOUND);
    let foreign_tag: i64 = sqlx::query_scalar(
        "INSERT INTO tags (project_id, name) VALUES ($1, 'beta-only') RETURNING id",
    )
    .bind(lab.other_project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let foreign_tag_field = foreign_tag.to_string();
    let response = lab
        .app
        .post(&lab.standard, &apply, &[("tag_id", &foreign_tag_field)])
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let beta_assets = text(lab.app.get(&lab.admin, "/projects/alpha/assets").await).await;
    assert!(!beta_assets.contains("beta-only"));

    // Remove: audited once; the repeat changes nothing.
    let remove = format!("/projects/alpha/assets/{root}/tags/{tag_id}/remove");
    assert_eq!(
        lab.app.post(&lab.standard, &remove, &[]).await.status(),
        StatusCode::SEE_OTHER
    );
    lab.app.post(&lab.standard, &remove, &[]).await;
    assert_eq!(audit_targets(&lab.pool, "asset_untagged").await.len(), 1);
    let unknown_asset = lab
        .app
        .post(
            &lab.standard,
            &format!(
                "/projects/alpha/assets/{}/tags/{tag_id}/remove",
                lab.other.root
            ),
            &[],
        )
        .await;
    assert_eq!(unknown_asset.status(), StatusCode::NOT_FOUND);
    let count: i64 = count(&lab.pool, "SELECT count(*) FROM asset_tags").await;
    assert_eq!(count, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hostile_tag_names_cannot_exist_so_pages_stay_escaped(pool: PgPool) {
    let lab = lab(pool).await;
    // The database check refuses markup in a name even if a handler were to forget to validate.
    let direct = sqlx::query("INSERT INTO tags (project_id, name) VALUES ($1, $2)")
        .bind(lab.project)
        .bind(HOSTILE)
        .execute(&lab.pool)
        .await;
    assert!(direct.is_err());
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
    let waiver_url = format!("/projects/alpha/findings/waivers/{waiver}");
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
    let path = format!("/projects/alpha/findings/waivers/{foreign}");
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
            .get(&lab.admin, "/projects/alpha/findings/waivers/999999")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM notes").await, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_security_graph_draws_own_assets_only_and_escapes_their_names(pool: PgPool) {
    let lab = lab(pool).await;
    sqlx::query("UPDATE assets SET value = $2 WHERE id = $1")
        .bind(lab.ids.root)
        .bind(HOSTILE)
        .execute(&lab.pool)
        .await
        .expect("a hostile name");
    // Both projects are seeded with the same names, so give the other one a name of its own.
    sqlx::query("UPDATE assets SET value = 'only-in-beta.example' WHERE id = $1")
        .bind(lab.other.root)
        .execute(&lab.pool)
        .await
        .expect("a name only the other project has");

    let html = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/attack-paths")
            .await,
    )
    .await;
    assert!(html.contains("<svg class=\"graph\""), "{html}");
    assert!(!html.contains(HOSTILE), "{html}");
    assert!(
        !html.contains(" style=\""),
        "the CSP allows no inline style"
    );
    assert!(
        !html.contains("only-in-beta"),
        "another project's asset: {html}"
    );

    // An asset of the other project draws nothing, so its name cannot be read through this page.
    let foreign = format!("/projects/alpha/attack-paths?asset={}", lab.other.root);
    let html = text(lab.app.get(&lab.reader, &foreign).await).await;
    assert!(html.contains("Nothing to draw yet"), "{html}");
    assert!(!html.contains("only-in-beta"), "{html}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn vulnerabilities_lists_only_this_projects_cves_exploited_first(pool: PgPool) {
    let lab = lab(pool).await;
    for (project, finding, cve) in [
        (lab.project, lab.ids.finding, "CVE-2024-0001"),
        (lab.project, lab.ids.finding, "CVE-2024-0002"),
        (lab.other_project, lab.other.finding, "CVE-2024-9999"),
    ] {
        sqlx::query("INSERT INTO finding_cves (project_id, finding_id, cve) VALUES ($1, $2, $3)")
            .bind(project)
            .bind(finding)
            .bind(cve)
            .execute(&lab.pool)
            .await
            .expect("a CVE on a finding");
    }
    sqlx::query(
        "INSERT INTO cve_intel (cve, epss, kev, kev_added)
         VALUES ('CVE-2024-0002', 0.5, true, '2024-03-01'), ('CVE-2024-0001', 0.9, false, NULL)",
    )
    .execute(&lab.pool)
    .await
    .expect("intelligence");

    let html = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/cves")
            .await,
    )
    .await;
    let exploited = html.find("CVE-2024-0002").expect("the exploited one");
    let other = html.find("CVE-2024-0001").expect("the other one");
    assert!(exploited < other, "{html}");
    assert!(html.contains("50.0%"), "{html}");
    assert!(!html.contains("CVE-2024-9999"), "{html}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_waivers_page_lists_the_ones_in_force_first_and_only_this_project(pool: PgPool) {
    let lab = lab(pool).await;
    for (project, justification, approved, expires) in [
        (lab.project, "expired decision", true, Some("-1 day")),
        (lab.project, "live decision", true, None),
        (lab.other_project, "someone else's decision", true, None),
    ] {
        sqlx::query(
            "INSERT INTO waivers (project_id, kind, scope, definition_id, justification, approved_at, expires_at)
             SELECT $1, 'accepted_risk', 'definition_all_assets', id, $2,
                    CASE WHEN $3 THEN now() END, now() + $4::interval
             FROM finding_definitions ORDER BY id LIMIT 1",
        )
        .bind(project)
        .bind(justification)
        .bind(approved)
        .bind(expires)
        .execute(&lab.pool)
        .await
        .unwrap();
    }

    let html = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings/waivers")
            .await,
    )
    .await;

    let live = html
        .find("live decision")
        .expect("the live waiver is listed");
    let expired = html.find("expired decision").expect("the expired one too");
    assert!(live < expired);
    assert!(!html.contains("someone else"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_add_form_authorises_a_host_outside_the_roots_and_sets_its_category(pool: PgPool) {
    let lab = lab(pool).await;
    let add = async |value: &str, extra: &[(&'static str, &'static str)]| {
        let mut fields = vec![("kind", "hostname"), ("value", value)];
        fields.extend_from_slice(extra);
        lab.app
            .post(&lab.standard, "/projects/alpha/assets", &fields)
            .await
    };
    let added = add(
        "demo.vercel.app",
        &[("authorised", "yes"), ("category", "Demo")],
    )
    .await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    let id: i64 = sqlx::query_scalar("SELECT id FROM assets WHERE value = 'demo.vercel.app'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let (tier, authorised, _) = asset_state(&lab.pool, id).await;
    assert_eq!((tier.as_str(), authorised), ("co_brand", true));
    for action in ["asset_added", "active_testing_authorised"] {
        assert_eq!(audit_targets(&lab.pool, action).await, [id.to_string()]);
    }
    let filtered = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets?tag=demo")
            .await,
    )
    .await;
    assert!(filtered.contains(">demo.vercel.app</a>") && !filtered.contains(">example.com</a>"));
    let detail = text(
        lab.app
            .get(&lab.standard, &format!("/projects/alpha/assets/{id}"))
            .await,
    )
    .await;
    assert!(detail.contains("web site only"));

    // It can be scanned on its own, and without the statement a host waits for review as before.
    let scans = text(lab.app.get(&lab.standard, "/projects/alpha/scans").await).await;
    assert!(scans.contains("Hosts outside your root domains") && scans.contains("demo.vercel.app"));
    let started = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/scans",
            &[("asset_id", &id.to_string()), ("mode", "asm")],
        )
        .await;
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM scan_jobs WHERE stage = 'resolve'"
        )
        .await,
        1
    );
    add("other.vercel.app", &[]).await;
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM assets WHERE value = 'other.vercel.app' AND scope_tier = 'candidate' AND NOT active_authorized"
        )
        .await,
        1
    );

    for (kind, value, category) in [
        ("root_domain", "vercel.app", ""),
        ("root_domain", "demo.lovable.app", ""),
        ("hostname", "vercel.app", ""),
        ("hostname", "fine.customer.org", "<b>"),
    ] {
        let refused = lab
            .app
            .post(
                &lab.standard,
                "/projects/alpha/assets",
                &[
                    ("kind", kind),
                    ("value", value),
                    ("category", category),
                    ("authorised", "yes"),
                ],
            )
            .await;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{kind} {value}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_pasted_list_gets_one_result_per_line_and_is_capped(pool: PgPool) {
    let lab = lab(pool).await;
    let bulk = async |fields: &[(&str, &str)]| {
        lab.app
            .post(&lab.standard, "/projects/alpha/assets/bulk", fields)
            .await
    };
    let values = "app.example.com\r\n\r\n8.8.8.8\r\n93.184.216.0/24\r\nbrand.customer.org\r\n10.0.0.1\r\n<script>x</script>\r\nhttps://a.example.com/x\r\napp.example.com";
    let response = bulk(&[
        ("kind", "auto"),
        ("values", values),
        ("category", "cobrand"),
        ("authorised", "yes"),
    ])
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = text(response).await;
    assert!(
        html.contains("2 added, 5 not accepted, 8 lines read."),
        "{html}"
    );
    assert!(html.contains("<td>9</td>") && !html.contains("<td>2</td>"));
    assert!(
        html.contains("Web testing is authorised.") && html.contains("Already in the inventory.")
    );
    assert!(!html.contains("<script>x"));
    assert!(html.contains("Only a project admin can authorise scanning"));
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM asset_tags l JOIN tags t ON t.id = l.tag_id WHERE t.name = 'cobrand'"
        )
        .await,
        2
    );
    assert_eq!(audit_targets(&lab.pool, "asset_added").await.len(), 2);

    let roots = text(
        bulk(&[
            ("kind", "root_domain"),
            ("values", "second.org\nworkers.dev\nwww.second.org"),
        ])
        .await,
    )
    .await;
    assert!(roots.contains("1 added, 2 not accepted"));

    let before = count(&lab.pool, "SELECT count(*) FROM assets").await;
    let lines = |n: usize| {
        (0..n)
            .map(|i| format!("h{i}.example.com"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for refused in [lines(501), "\n \n".to_owned()] {
        let response = bulk(&[("kind", "auto"), ("values", &refused)]).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(
        bulk(&[("kind", "cidr"), ("values", "x")]).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM assets").await,
        before
    );
    assert_eq!(
        bulk(&[("kind", "auto"), ("values", &lines(500))])
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM assets").await,
        before + 500
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn automatic_approval_is_switched_by_admins_only_and_audited(pool: PgPool) {
    let lab = lab(pool).await;
    let waiting = limes_db::assets::add_candidate(
        &lab.pool,
        lab.project,
        AssetKind::Hostname,
        "api.example.com",
        lab.other_admin,
    )
    .await
    .unwrap()
    .asset
    .id;
    let path = "/projects/alpha/review/auto-approval";
    let refused = lab
        .app
        .post(&lab.standard, path, &[("enabled", "on")])
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(asset_state(&lab.pool, waiting).await.0, "candidate");
    let page = text(lab.app.get(&lab.standard, "/projects/alpha/review").await).await;
    assert!(page.contains("Off: assets added") && !page.contains("Turn automatic approval on"));
    assert_eq!(
        lab.app
            .post(&lab.admin, path, &[("enabled", "maybe")])
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    let saved = lab.app.post(&lab.admin, path, &[("enabled", "on")]).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(asset_state(&lab.pool, waiting).await.0, "owned_host");
    assert_eq!(
        asset_state(&lab.pool, lab.ids.candidate).await.0,
        "candidate"
    );
    assert_eq!(
        audit_targets(&lab.pool, "asset_auto_approved").await,
        [waiting.to_string()]
    );
    let page = text(lab.app.get(&lab.admin, "/projects/alpha/review").await).await;
    assert!(page.contains("Turn automatic approval off"));
    lab.app.post(&lab.admin, path, &[("enabled", "off")]).await;
    for action in ["auto_approval_enabled", "auto_approval_disabled"] {
        assert_eq!(
            audit_targets(&lab.pool, action).await,
            [lab.project.to_string()]
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_changes_page_is_newest_first_filtered_paged_and_scoped(pool: PgPool) {
    let lab = lab(pool).await;
    for n in 0..55 {
        sqlx::query("INSERT INTO change_events (project_id, kind, asset_id, title) VALUES ($1, 'fact_new', $2, $3)")
            .bind(lab.project)
            .bind(lab.ids.root)
            .bind(format!("event-{n:02}"))
            .execute(&lab.pool)
            .await
            .unwrap();
    }
    for (project, title) in [
        (lab.project, "<img src=x>"),
        (lab.other_project, "foreign-event"),
    ] {
        sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, $2)")
            .bind(project)
            .bind(title)
            .execute(&lab.pool)
            .await
            .unwrap();
    }
    let get = async |query: &str| {
        text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/changes{query}"))
                .await,
        )
        .await
    };
    let first = get("").await;
    assert!(is_current_section(&first, "Changes"));
    assert!(!first.contains("<img src=x>") && !first.contains("foreign-event"));
    assert!(first.find("event-54").unwrap() < first.find("event-53").unwrap());
    assert!(first.contains(&format!("/projects/alpha/assets/{}", lab.ids.root)));

    let facts = get("?kind=fact_new").await;
    assert!(facts.contains("event-05") && !facts.contains("event-04"));
    let next = page_link(&facts, "Older changes");
    let (_, next) = next.split_once('?').unwrap();
    assert!(next.contains("kind=fact_new"));
    let second = get(&format!("?{next}")).await;
    assert!(second.contains("event-04") && second.contains("event-00"));
    assert!(!second.contains("event-05") && !second.contains("Older changes"));
    let findings = get("?kind=finding.new").await;
    assert!(findings.contains("sev-high") && !findings.contains("event-54"));
    assert_eq!(
        lab.app
            .get(&lab.reader, "/projects/alpha/changes?kind=%3Cb%3E")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

const INVENTORY_VIEWS: [&str; 6] = [
    "services",
    "ports",
    "technologies",
    "certificates",
    "waf",
    "ips",
];

async fn store_fact(
    pool: &PgPool,
    project: i64,
    asset: i64,
    kind: &str,
    key: &str,
    value: serde_json::Value,
) {
    let mut connection = pool.acquire().await.unwrap();
    limes_db::assets::record_fact(&mut connection, project, asset, kind, key, &value, "test")
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn inventory_views_escape_scan_data_and_export_without_formulas(pool: PgPool) {
    let lab = lab(pool).await;
    for (project, asset, marker) in [
        (lab.project, lab.ids.root, HOSTILE),
        (lab.other_project, lab.other.root, "beta-only"),
    ] {
        let facts = [
            (
                "http",
                "https:443",
                serde_json::json!({ "status": 200, "title": format!("=1+1 {marker}"), "technologies": [marker, "@SUM(A1)"] }),
            ),
            (
                "tls",
                "443",
                serde_json::json!({
                    "subject_cn": marker, "issuer_cn": "+cmd", "protocol": marker,
                    "not_before": "2000-01-01T00:00:00Z", "not_after": "2001-01-01T00:00:00Z",
                }),
            ),
            (
                "ports",
                "tcp:22",
                serde_json::json!({ "address": "198.51.100.7", "service": format!("-2 {marker}"), "product": marker }),
            ),
        ];
        for (kind, key, value) in facts {
            store_fact(&lab.pool, project, asset, kind, key, value).await;
        }
    }
    for view in INVENTORY_VIEWS {
        let path = format!("/projects/alpha/assets/{view}");
        let response = lab.app.get(&lab.reader, &path).await;
        assert_eq!(response.status(), StatusCode::OK, "{view}");
        let html = text(response).await;
        assert!(!html.contains("<script>alert"), "{view}: {html}");
        assert!(!html.contains("beta-only"), "{view}");
        assert!(
            !html.contains(" style=") && !html.contains(" onclick="),
            "{view}"
        );
        assert!(
            html.contains(&format!("href=\"{path}\" aria-current=\"page\"")),
            "{view}: the tab is marked"
        );
        assert!(html.contains(&format!("href=\"{path}.csv\"")), "{view}");
        if view != "ports" {
            assert!(
                html.contains(&format!("/projects/alpha/assets/{}\"", lab.ids.root)),
                "{view}: links to the asset"
            );
        }

        let response = lab.app.get(&lab.reader, &format!("{path}.csv")).await;
        assert_eq!(
            header_value(&response, "content-disposition"),
            format!("attachment; filename=\"{view}.csv\"")
        );
        let csv = text(response).await;
        assert!(!csv.contains("beta-only"), "{view}");
        for line in csv.lines() {
            for cell in line.split(',') {
                let cell = cell.trim_start_matches('"');
                assert!(!cell.starts_with(['=', '+', '-', '@']), "{view}: {line}");
            }
        }
    }
    let services = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets/services")
            .await,
    )
    .await;
    assert!(services.contains("Expired") && services.contains("&#60;script&#62;"));

    let certificates = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets/certificates")
            .await,
    )
    .await;
    assert!(
        certificates.contains(">TLS version<")
            && certificates.contains(">Valid from<")
            && certificates.contains("2000-01-01"),
        "{certificates}"
    );
    let certificates_csv = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets/certificates.csv")
            .await,
    )
    .await;
    assert!(
        certificates_csv.contains("tls_version") && certificates_csv.contains("valid_from"),
        "{certificates_csv}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waf_view_tells_a_waf_from_a_cdn_and_from_nothing(pool: PgPool) {
    let lab = lab(pool).await;
    for (port, headers) in [
        (
            443,
            serde_json::json!({ "cf-ray": "1", "cf-mitigated": "challenge" }),
        ),
        (8443, serde_json::json!({ "x-amz-cf-id": "1" })),
        (9443, serde_json::json!({ "server": "nginx" })),
    ] {
        store_fact(
            &lab.pool,
            lab.project,
            lab.ids.root,
            "http",
            &format!("https:{port}"),
            serde_json::json!({ "status": 200, "headers": headers, "edge_cookies": [] }),
        )
        .await;
    }
    let get = async |path: &str| {
        text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/assets/{path}"))
                .await,
        )
        .await
    };
    let all = get("waf").await;
    let row = |port: &str| {
        all.find(&format!("<td class=\"nowrap\">{port}</td>"))
            .unwrap()
    };
    assert!(
        row("9443") < row("8443") && row("8443") < row("443"),
        "nothing in front first"
    );
    let confirmed = get("waf?verdict=waf_confirmed").await;
    assert!(confirmed.contains("header cf-mitigated") && !confirmed.contains("cloudfront"));
    let csv = get("waf.csv?q=cloudfront").await;
    assert!(csv.contains("8443,\"CDN or proxy, no WAF seen\",cloudfront") && !csv.contains("9443"));
    assert_eq!(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets/waf?verdict=x")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_ips_view_places_addresses_when_location_data_is_there(pool: PgPool) {
    let lab = lab(pool).await;
    // One address of MaxMind's test data that has a country (United Kingdom), one that no database knows.
    for (port, address) in [(22, "81.2.69.142"), (23, "198.51.100.7")] {
        store_fact(
            &lab.pool,
            lab.project,
            lab.ids.root,
            "ports",
            &format!("tcp:{port}"),
            serde_json::json!({ "address": address }),
        )
        .await;
    }
    let path = "/projects/alpha/assets/ips";
    let plain = text(lab.app.get(&lab.reader, path).await).await;
    assert!(plain.contains("81.2.69.142") && !plain.contains("class=\"world\""));

    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let directory = tempfile::tempdir().unwrap();
    std::fs::copy(
        fixtures.join("GeoIP2-Country-Test.mmdb"),
        directory.path().join("country.mmdb"),
    )
    .unwrap();
    std::fs::copy(
        fixtures.join("GeoLite2-ASN-Test.mmdb"),
        directory.path().join("asn.mmdb"),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("cloud-ranges.tsv"),
        "81.2.69.0/24\taws\n",
    )
    .unwrap();
    let (geo, problems) = limes_web::geo::GeoIp::load(directory.path());
    assert!(problems.is_empty());
    let state = limes_web::AppState::new(lab.pool.clone(), config(false), signer());
    let app = app_with_state(state.with_geoip(geo));
    let placed = text(app.get(&lab.reader, path).await).await;
    assert!(placed.contains("class=\"world\"") && placed.contains("United Kingdom"));
    assert!(placed.contains("country=GB") && placed.contains("1 without a country"));
    assert!(placed.contains("United Kingdom: 1") && placed.contains(">Network</th>"));
    let filtered = text(app.get(&lab.reader, &format!("{path}?port=22")).await).await;
    assert!(filtered.contains("port=22&#38;country=GB"), "{filtered}");
    assert!(placed.contains("IP geolocation by <a href="));
    assert!(!placed.contains(" style="));
    let british = text(app.get(&lab.reader, &format!("{path}?country=gb")).await).await;
    assert!(british.contains("81.2.69.142") && !british.contains(">198.51.100.7<"));
    let csv = text(
        app.get(&lab.reader, &format!("{path}.csv?country=GB"))
            .await,
    )
    .await;
    assert!(
        csv.contains("United Kingdom") && !csv.contains("198.51.100.7"),
        "{csv}"
    );
    assert!(
        csv.contains("public-ip | country-gb | provider-aws"),
        "{csv}"
    );
    let tagged = text(
        app.get(&lab.reader, &format!("{path}?tag=provider-aws"))
            .await,
    )
    .await;
    assert!(tagged.contains("81.2.69.142") && !tagged.contains(">198.51.100.7<"));
    // Without the databases the scope is still known and filterable.
    let reserved = text(
        lab.app
            .get(&lab.reader, &format!("{path}?tag=reserved-ip"))
            .await,
    )
    .await;
    assert!(reserved.contains("198.51.100.7") && !reserved.contains(">81.2.69.142<"));
    let bad = app.get(&lab.reader, &format!("{path}?country=xyz")).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn inventory_views_filter_page_and_refuse_bad_values(pool: PgPool) {
    let lab = lab(pool).await;
    for port in 1000..1060 {
        store_fact(
            &lab.pool,
            lab.project,
            lab.ids.root,
            "ports",
            &format!("tcp:{port}"),
            serde_json::json!({ "address": "198.51.100.7", "service": "a&b" }),
        )
        .await;
    }
    let base = "/projects/alpha/assets";
    let first = text(
        lab.app
            .get(&lab.reader, &format!("{base}/services?q=a%26b&port="))
            .await,
    )
    .await;
    assert!(first.contains(">1000/tcp<") && !first.contains(">1050/tcp<"));
    assert!(first.contains("services?q=a%26b&#38;page=2"), "{first}");
    assert!(
        first.contains("services.csv?q=a%26b\""),
        "the export keeps the filter"
    );
    let second = text(
        lab.app
            .get(&lab.reader, &format!("{base}/services?q=a%26b&page=2"))
            .await,
    )
    .await;
    assert!(second.contains(">1050/tcp<") && !second.contains(">1000/tcp<"));
    assert!(second.contains("Previous page") && !second.contains("Next page"));
    let csv = text(
        lab.app
            .get(&lab.reader, &format!("{base}/services.csv?port=1001"))
            .await,
    )
    .await;
    assert_eq!(csv.lines().count(), 2, "{csv}");
    let ports = text(lab.app.get(&lab.reader, &format!("{base}/ports")).await).await;
    assert!(
        ports.contains("services?port=1000&#38;protocol=tcp"),
        "{ports}"
    );

    for view in INVENTORY_VIEWS {
        for bad in [
            "port=0",
            "port=x",
            "protocol=icmp",
            "page=0",
            "page=1001",
            "q=%00",
            "family=5",
            "expiry=%27",
            "sort=%27",
        ] {
            for suffix in ["", ".csv"] {
                let uri = format!("{base}/{view}{suffix}?{bad}");
                let response = lab.app.get(&lab.reader, &uri).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            }
        }
    }
    let list = text(lab.app.get(&lab.reader, base).await).await;
    assert!(list.contains("href=\"/projects/alpha/assets\" aria-current=\"page\""));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn inventory_pivots_are_sortable_and_the_sort_keeps_other_filters(pool: PgPool) {
    let lab = lab(pool).await;
    for port in ["tcp:443", "tcp:80", "tcp:22"] {
        store_fact(
            &lab.pool,
            lab.project,
            lab.ids.root,
            "ports",
            port,
            serde_json::json!({ "address": "198.51.100.7" }),
        )
        .await;
    }
    let base = "/projects/alpha/assets";
    let get = async |path: &str| text(lab.app.get(&lab.reader, path).await).await;

    // Unsorted: no column claims the current order, and each sortable header offers its own query.
    let plain = get(&format!("{base}/ports")).await;
    assert!(!plain.contains("aria-sort"));
    assert!(plain.contains("ports?sort=port\">Port"), "{plain}");
    assert!(
        !plain.contains("sort=port\">Identified as"),
        "a column of pills is not made sortable"
    );

    // Sorted by port, with a filter in place: the active column is marked, and every other header's link keeps
    // that filter (the query is project-scoped exactly as before -- sorting changes only the order, not the
    // `project_id` every pivot query already binds).
    let sorted = get(&format!("{base}/ports?sort=port&port=443")).await;
    assert!(sorted.contains("aria-sort=\"ascending\""), "{sorted}");
    assert!(
        sorted.contains("ports?port=443&#38;sort=last_seen\">Last seen"),
        "{sorted}"
    );

    let bad = lab
        .app
        .get(&lab.reader, &format!("{base}/ports?sort=bogus"))
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_old_findings_addresses_lead_to_the_tabs(pool: PgPool) {
    let lab = lab(pool).await;
    for (old, new) in [
        ("issues", "findings/issues"),
        ("vulnerabilities", "findings/cves"),
        ("waivers", "findings/waivers"),
        ("waivers/7", "findings/waivers/7"),
    ] {
        let response = lab
            .app
            .get(&lab.reader, &format!("/projects/alpha/{old}"))
            .await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT, "{old}");
        assert_eq!(location(&response), format!("/projects/alpha/{new}"));
    }
    for (tab, label) in [
        ("findings", "All findings"),
        ("findings/issues", "By issue"),
        ("findings/cves", "By CVE"),
        ("findings/waivers", "Waivers"),
    ] {
        let html = text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/{tab}"))
                .await,
        )
        .await;
        let current = html
            .split("aria-current=\"page\">")
            .any(|rest| rest.split("</a>").next().unwrap().ends_with(label));
        assert!(current, "{tab}: {html}");
        assert!(is_current_section(&html, "Findings"), "{tab}");
        for gone in ["/issues\"", "/vulnerabilities\"", "/waivers\""] {
            assert!(
                !html.contains(&format!("href=\"/projects/alpha{gone}")),
                "{tab} links to {gone}"
            );
        }
    }
    let path = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let html = text(lab.app.get(&lab.standard, &path).await).await;
    let title = html.split("</title>").next().unwrap();
    assert!(!title.contains("<form"), "the title holds text only");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_findings_list_filters_sorts_and_shows_exploitation(pool: PgPool) {
    let lab = lab(pool).await;
    for (project, finding, cve) in [
        (lab.project, lab.ids.finding, "CVE-2024-0002"),
        (lab.other_project, lab.other.finding, "CVE-2024-9999"),
    ] {
        sqlx::query("INSERT INTO finding_cves (project_id, finding_id, cve) VALUES ($1, $2, $3)")
            .bind(project)
            .bind(finding)
            .bind(cve)
            .execute(&lab.pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO cve_intel (cve, cvss, epss, kev, kev_added)
         VALUES ('CVE-2024-0002', 9.8, 0.5, true, '2024-03-01'), ('CVE-2024-9999', 5, 0.2, false, NULL)",
    )
    .execute(&lab.pool)
    .await
    .unwrap();
    for (query, shown) in [
        ("asset=EXAMPLE.c", true),
        ("asset=nowhere", false),
        ("asset=%25", false),
        ("source=vigil", true),
        ("source=nmap", false),
        ("age=last-7", true),
        ("age=over-30", false),
        ("exploitation=kev", true),
        ("exploitation=likely", true),
        ("exploitation=cve&sort=exploitation", true),
        ("cve=CVE-2024-0002&sort=cvss", true),
        // Only the other project's finding carries this one.
        ("cve=CVE-2024-9999", false),
        ("q=scripting&sort=oldest", true),
        ("q=CVE-2024-9999", false),
    ] {
        let html = text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/findings?{query}"))
                .await,
        )
        .await;
        assert_eq!(html.contains("Cross-site scripting"), shown, "{query}");
        if shown {
            assert!(
                html.contains(">KEV<") && html.contains("EPSS 50.0%") && html.contains("CVSS 9.8"),
                "{query}: {html}"
            );
        }
    }
    for bad in [
        "source=nope",
        "age=7",
        "exploitation=x",
        "sort=id",
        "cve=1",
        "asset=%00",
        "after_key=x",
    ] {
        let response = lab
            .app
            .get(&lab.reader, &format!("/projects/alpha/findings?{bad}"))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let path = format!("/projects/alpha/findings/{}", lab.ids.finding);
    let detail = text(lab.app.get(&lab.reader, &path).await).await;
    assert!(
        detail.contains("since 2024-03-01")
            && detail.contains("50.0%")
            && detail.contains("9.8")
            && !detail.contains("CVE-2024-9999"),
        "{detail}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_findings_list_pages_in_the_chosen_order_and_keeps_the_filters(pool: PgPool) {
    let lab = lab(pool).await;
    sqlx::query(
        "INSERT INTO findings (project_id, asset_id, definition_id, location, fingerprint, severity, confidence, first_seen)
         SELECT $1, $2, 'vigil:xss', 'https://example.com/p' || n, sha256(n::text::bytea), 2, 'likely',
                now() - make_interval(hours => n)
         FROM generate_series(1, 60) AS n",
    )
    .bind(lab.project)
    .bind(lab.ids.root)
    .execute(&lab.pool)
    .await
    .unwrap();
    let first = text(
        lab.app
            .get(
                &lab.standard,
                "/projects/alpha/findings?sort=oldest&source=vigil",
            )
            .await,
    )
    .await;
    assert!(first.contains("/p60<") && !first.contains("/p5<"));
    let next = page_link(&first, "Next page");
    assert!(
        next.contains("sort=oldest") && next.contains("source=vigil"),
        "{next}"
    );
    let second = text(lab.app.get(&lab.standard, &next).await).await;
    assert!(second.contains("/p5<") && !second.contains("/p60<"));
    assert!(!second.contains("Next page"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_bulk_waiver_is_role_checked_validated_audited_and_stays_in_the_project(pool: PgPool) {
    let lab = lab(pool).await;
    let url = "/projects/alpha/findings/waive";
    let (own, foreign) = (lab.ids.finding.to_string(), lab.other.finding.to_string());
    let page = text(lab.app.get(&lab.standard, "/projects/alpha/findings").await).await;
    assert!(page.contains("Waive selected"));
    let page = text(lab.app.get(&lab.reader, "/projects/alpha/findings").await).await;
    assert!(!page.contains("Waive selected") && !page.contains("type=\"checkbox\""));

    let good = [
        ("finding_id", own.as_str()),
        ("kind", "accepted_risk"),
        ("justification", "tracked in the backlog"),
        ("expires_days", "30"),
        ("query", "severity=medium&sort=newest"),
    ];
    assert_eq!(
        lab.app.post(&lab.reader, url, &good).await.status(),
        StatusCode::FORBIDDEN
    );
    let changed = |index: usize, value: &'static str| {
        let mut fields = good.to_vec();
        fields[index].1 = value;
        fields
    };
    let mut with_foreign = good.to_vec();
    with_foreign.push(("finding_id", &foreign));
    for bad in [
        good[1..].to_vec(),
        changed(1, "other"),
        changed(2, "  "),
        changed(3, ""),
        changed(3, "9999"),
        with_foreign,
    ] {
        let response = lab.app.post(&lab.standard, url, &bad).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad:?}"
        );
        assert!(text(response).await.contains("id=\"error-summary\""));
    }
    // A refused form keeps the selection and the text.
    let kept = text(lab.app.post(&lab.standard, url, &changed(3, "")).await).await;
    assert!(kept.contains(" checked>") && kept.contains("tracked in the backlog</textarea>"));
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM waivers").await, 0);
    assert!(audit_targets(&lab.pool, "finding_waived").await.is_empty());

    let response = lab.app.post(&lab.standard, url, &good).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response),
        "/projects/alpha/findings?severity=medium&status=unresolved&sort=newest"
    );
    assert_eq!(
        audit_targets(&lab.pool, "finding_waived").await,
        [format!("{own}:accepted_risk")]
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM waivers w JOIN projects p ON p.id = w.project_id
             WHERE p.slug = 'alpha' AND w.scope = 'finding' AND w.expires_at > now() + interval '29 days'"
        )
        .await,
        1
    );
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM score_snapshots").await,
        1
    );
    let again = lab.app.post(&lab.standard, url, &good).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn search_finds_assets_findings_and_requests_of_this_project_only(pool: PgPool) {
    let lab = lab(pool).await;
    // The same kinds of rows in the other project, with names that must never show up here.
    for sql in [
        "UPDATE assets SET value = 'zebra-beta.example' WHERE id = $1",
        "UPDATE findings SET location = 'https://zebra-beta.example/' WHERE asset_id = $1",
        "UPDATE remediation_requests SET title = 'zebra-beta request'
         WHERE project_id = (SELECT project_id FROM assets WHERE id = $1)",
    ] {
        sqlx::query(sql)
            .bind(lab.other.root)
            .execute(&lab.pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE remediation_requests SET title = 'Fix example.com' WHERE id = $1")
        .bind(lab.ids.request)
        .execute(&lab.pool)
        .await
        .unwrap();
    let search = async |term: &str| {
        text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/search?q={term}"))
                .await,
        )
        .await
    };
    let html = search("EXAMPLE.com").await;
    for path in [
        format!("/projects/alpha/assets/{}\"", lab.ids.root),
        format!("/projects/alpha/findings/{}\"", lab.ids.finding),
        format!("/projects/alpha/remediation/{}\"", lab.ids.request),
    ] {
        assert!(html.contains(&path), "{path}: {html}");
    }
    let html = search("zebra-beta").await;
    for nothing in [
        "No asset matches",
        "No finding matches",
        "No remediation request matches",
    ] {
        assert!(html.contains(nothing), "{html}");
    }
    // LIKE wildcards are plain text, and one character is not searched.
    assert!(search("%25%25").await.contains("No asset matches"));
    assert!(search("e").await.contains("at least 2 characters"));
    assert_eq!(
        lab.app
            .get(&lab.reader, "/projects/alpha/search?q=a%00b")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_audit_log_is_filtered_scoped_exported_safely_and_for_admins_only(pool: PgPool) {
    let lab = lab(pool).await;
    let global = user_without_password(&lab.pool, "global", true).await;
    let global = lab.app.signed_in(global).await;
    for (project, actor, action, target, at) in [
        (
            Some(lab.project),
            Some("standard"),
            "scan_started",
            "=cmd()",
            "2026-01-02 23:59:59+00",
        ),
        (
            Some(lab.project),
            Some("admin"),
            "tag_created",
            "<b>tag</b>",
            "2026-01-03 00:00:00+00",
        ),
        (
            Some(lab.other_project),
            Some("other"),
            "scan_started",
            "beta-only",
            "2026-01-02 12:00:00+00",
        ),
        (
            None,
            None,
            "login_failure",
            "hunter2-typed-as-name",
            "2026-01-02 12:00:00+00",
        ),
        (
            None,
            None,
            "login_failure",
            "Standard",
            "2026-01-02 12:00:00+00",
        ),
    ] {
        sqlx::query(
            "INSERT INTO audit_events (project_id, actor_user_id, action, target, at, detail)
             VALUES ($1, (SELECT id FROM users WHERE username = $2::citext), $3, $4, $5::timestamptz,
                     '{\"note\": \"detail-stays-hidden\"}')",
        )
        .bind(project)
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(at)
        .execute(&lab.pool)
        .await
        .unwrap();
    }

    let page = "/projects/alpha/audit";
    for client in [&lab.reader, &lab.standard] {
        for path in [page, "/projects/alpha/audit.csv", "/admin/audit"] {
            assert_eq!(
                lab.app.get(client, path).await.status(),
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
    }
    let read = async |client: &Client, path: &str| {
        let response = lab.app.get(client, path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        text(response).await
    };
    let html = read(&lab.admin, page).await;
    assert!(html.contains("=cmd()") && html.contains("&#60;b&#62;tag"));
    for hidden in [
        "beta-only",
        "login_failure",
        "detail-stays-hidden",
        "<b>tag",
    ] {
        assert!(!html.contains(hidden), "{hidden}: {html}");
    }

    // (query, the first event is listed, the second is listed)
    for (query, scan, tag) in [
        ("from=2026-01-02&to=2026-01-02", true, false),
        ("from=2026-01-03&to=2026-01-03", false, true),
        ("actor=STANDARD", true, false),
        ("actor=nobody", false, false),
        ("action=tag_created", false, true),
    ] {
        let html = read(&lab.admin, &format!("{page}?{query}")).await;
        assert_eq!(html.contains("=cmd()"), scan, "{query}");
        assert_eq!(html.contains("&#60;b&#62;tag"), tag, "{query}");
        let csv = read(&lab.admin, &format!("{page}.csv?{query}")).await;
        assert_eq!(csv.contains("=cmd()"), scan, "{query}");
        assert_eq!(csv.contains("<b>tag</b>"), tag, "{query}");
    }
    for bad in ["from=yesterday", "to=2026-02-30", "actor=%00", "before=x"] {
        for path in [page, "/projects/alpha/audit.csv"] {
            let response = lab.app.get(&lab.admin, &format!("{path}?{bad}")).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path} {bad}");
        }
    }

    let csv = lab.app.get(&lab.admin, "/projects/alpha/audit.csv").await;
    assert_eq!(
        header_value(&csv, "content-disposition"),
        "attachment; filename=\"audit-log.csv\""
    );
    let csv = text(csv).await;
    assert!(
        csv.starts_with("id,at_utc,actor,project,action,target,client_ip,user_agent,detail\r\n")
    );
    assert!(
        csv.contains(",2026-01-02 23:59:59,standard,alpha,scan_started,'=cmd(),,,"),
        "a formula is defused: {csv}"
    );
    assert!(!csv.contains("beta-only"));

    // The instance log has everything, but not what someone typed that is not a user's name.
    for path in ["/admin/audit", "/admin/audit.csv"] {
        let all = read(&global, path).await;
        assert!(
            all.contains("beta-only") && all.contains("Standard"),
            "{path}"
        );
        assert!(all.contains("(not a known user)"), "{path}");
        assert!(!all.contains("hunter2"), "{path}");
        // The detail is exported, and shown on the entry's own page, not in the list.
        assert_eq!(
            all.contains("detail-stays-hidden"),
            path.ends_with(".csv"),
            "{path}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_audit_log_pages_to_older_entries_and_keeps_the_filters(pool: PgPool) {
    let lab = lab(pool).await;
    sqlx::query(
        "INSERT INTO audit_events (project_id, action, target)
         SELECT $1, 'scan_started', 'run-' || n || '.' FROM generate_series(1, 60) AS n",
    )
    .bind(lab.project)
    .execute(&lab.pool)
    .await
    .unwrap();
    let html = text(
        lab.app
            .get(&lab.admin, "/projects/alpha/audit?action=scan_started")
            .await,
    )
    .await;
    assert!(html.contains("run-60.") && !html.contains("run-10."));
    let next = page_link(&html, "Older entries");
    assert!(next.contains("action=scan_started"), "{next}");
    let older = text(lab.app.get(&lab.admin, &next).await).await;
    assert!(older.contains("run-10.") && older.contains("run-1.") && !older.contains("run-11."));
    assert!(!older.contains("Older entries"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_says_which_findings_the_rating_leaves_out(pool: PgPool) {
    let lab = lab(pool).await;
    // Everything but vulnerabilities was checked, and the seeded finding is in vulnerabilities.
    sqlx::query(
        "INSERT INTO asset_category_coverage (project_id, asset_id, category, status)
         SELECT $1, $2, c, 'assessed' FROM unnest(ARRAY['website','encryption','email','dns','network','leakage']) AS c",
    )
    .bind(lab.project)
    .bind(lab.ids.root)
    .execute(&lab.pool)
    .await
    .unwrap();
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(
        html.contains("1 open finding in categories without a score (vulnerabilities)"),
        "{html}"
    );
    assert!(html.contains("No score: not fully checked"));

    sqlx::query(
        "INSERT INTO asset_category_coverage (project_id, asset_id, category, status)
         VALUES ($1, $2, 'vulnerabilities', 'assessed')",
    )
    .bind(lab.project)
    .bind(lab.ids.root)
    .execute(&lab.pool)
    .await
    .unwrap();
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(!html.contains("Not in this rating"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_counts_a_port_that_only_the_web_probe_saw(pool: PgPool) {
    let lab = lab(pool).await;
    store_fact(
        &lab.pool,
        lab.project,
        lab.ids.root,
        "http",
        "https:8443",
        serde_json::json!({ "status": 200 }),
    )
    .await;
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(html.contains("8443/tcp"), "{html}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_monitor_job_and_a_missing_worker_are_shown(pool: PgPool) {
    let lab = lab(pool).await;
    for (kind, status, error) in [
        ("monitor.ct", "done", None),
        ("monitor.ct", "failed", Some("unknown_job")),
        ("monitor.dns", "failed", Some("old error")),
        ("monitor.dns", "done", None),
    ] {
        sqlx::query(
            "INSERT INTO jobs (queue, kind, project_id, payload, status, last_error)
             VALUES ('io', $1, $2, jsonb_build_object('asset_id', $3::bigint), $4, $5)",
        )
        .bind(kind)
        .bind(lab.project)
        .bind(lab.ids.root)
        .bind(status)
        .bind(error)
        .execute(&lab.pool)
        .await
        .unwrap();
    }
    let page = text(lab.app.get(&lab.reader, "/projects/alpha/monitoring").await).await;
    assert!(
        page.contains("Certificates: failed (the worker does not know this kind of job"),
        "{page}"
    );
    assert!(page.contains("the last check failed"));
    assert!(page.contains("DNS: worked") && !page.contains("old error"));
    assert!(page.contains("No worker is running"));

    limes_db::scans::register_worker(&lab.pool, "w1", &["scan".into(), "io".into()], 1, "0.1.0")
        .await
        .unwrap();
    let page = text(lab.app.get(&lab.reader, "/projects/alpha/monitoring").await).await;
    assert!(!page.contains("No worker is running"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_auditor_outside_a_project_sees_neither_its_slug_nor_its_failure(pool: PgPool) {
    let lab = lab(pool).await;
    let auditor = user_without_password(&lab.pool, "auditor", false).await;
    sqlx::query("UPDATE users SET global_role = 'auditor' WHERE id = $1")
        .bind(auditor)
        .execute(&lab.pool)
        .await
        .unwrap();
    let worker = limes_db::scans::register_worker(&lab.pool, "w1", &["io".into()], 1, "0.1.0")
        .await
        .unwrap();
    for (project, error) in [
        (lab.other_project, "beta secret failure"),
        (0, "instance failure"),
    ] {
        sqlx::query(
            "INSERT INTO jobs (queue, kind, project_id, payload, status, last_error, claimed_by, finished_at)
             VALUES ('io', 'monitor.ct', $1, '{}'::jsonb, 'failed', $2, 'w1', now())",
        )
        .bind(project)
        .bind(error)
        .execute(&lab.pool)
        .await
        .unwrap();
    }
    let auditor = lab.app.signed_in(auditor).await;
    let page = text(
        lab.app
            .get(&auditor, &format!("/admin/workers/{worker}"))
            .await,
    )
    .await;
    assert!(!page.contains("beta"), "{page}");
    assert!(!page.contains("beta secret failure"), "{page}");
    assert!(page.contains("not shown"), "{page}");
    assert!(
        page.contains("instance failure") && page.contains(">instance<"),
        "{page}"
    );
    assert!(page.contains("are not listed"), "{page}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn assets_are_filtered_by_name_counted_and_exported_as_filtered(pool: PgPool) {
    let lab = lab(pool).await;
    let html = text(
        lab.app
            .get(
                &lab.reader,
                "/projects/alpha/assets?q=CAND.&scope=candidate",
            )
            .await,
    )
    .await;
    assert!(html.contains("cand.other.org") && !html.contains(">example.com<"));
    assert!(html.contains("1 asset in total."), "{html}");
    assert!(html.contains("/projects/alpha/reports/assets.csv?scope=candidate"));
    let export = |query: &'static str| {
        let app = &lab.app;
        let reader = &lab.reader;
        async move {
            text(
                app.get(
                    reader,
                    &format!("/projects/alpha/reports/assets.csv?{query}"),
                )
                .await,
            )
            .await
        }
    };
    let filtered = export("q=cand").await;
    assert!(filtered.contains("cand.other.org") && !filtered.contains("example.com"));
    let all = export("").await;
    assert!(all.contains("cand.other.org") && all.contains("example.com"));
    // Wildcards are plain text, and a bad filter is refused by the export too.
    assert!(!export("q=%25").await.contains("cand.other.org"));
    let bad = lab
        .app
        .get(&lab.reader, "/projects/alpha/reports/assets.csv?scope=nope")
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn search_finds_hosts_by_the_address_they_resolve_to(pool: PgPool) {
    let lab = lab(pool).await;
    for (project, asset, address) in [
        (lab.project, lab.ids.root, "203.0.113.7"),
        (lab.other_project, lab.other.root, "203.0.113.8"),
    ] {
        store_fact(
            &lab.pool,
            project,
            asset,
            "dns",
            "resolution",
            serde_json::json!({"a": [address], "aaaa": ["2001:db8::7"]}),
        )
        .await;
    }
    let search = async |term: &str| {
        text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/search?q={term}"))
                .await,
        )
        .await
    };
    let hit = format!("/projects/alpha/assets/{}\"", lab.ids.root);
    let html = search("203.0.113.").await;
    assert!(
        html.contains(&hit) && html.contains("on 203.0.113.7"),
        "{html}"
    );
    assert!(!html.contains("203.0.113.8"), "another project's address");
    assert!(search("2001:DB8").await.contains(&hit));
    assert!(search("203.0.113.8").await.contains("No asset matches"));
    // A name does not say which address it has.
    assert!(!search("example.com").await.contains("on 203.0.113.7"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_links_lead_to_what_they_count(pool: PgPool) {
    let lab = lab(pool).await;
    store_fact(
        &lab.pool,
        lab.project,
        lab.ids.root,
        "ports",
        "tcp:8443",
        serde_json::json!({"service": "https-alt"}),
    )
    .await;
    store_fact(
        &lab.pool,
        lab.project,
        lab.ids.root,
        "tls",
        "8443",
        serde_json::json!({"not_after": "2020-01-01T00:00:00Z"}),
    )
    .await;
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    for link in [
        "/projects/alpha/assets/services?port=8443",
        "/projects/alpha/assets/certificates?expiry=expired",
        "/projects/alpha/assets/certificates?expiry=30_days",
        "/projects/alpha/changes?kind=finding.regressed",
        "/projects/alpha/changes?kind=asset_discovered",
    ] {
        assert!(html.contains(link), "{link}: {html}");
        let page = lab.app.get(&lab.reader, link).await;
        assert_eq!(page.status(), StatusCode::OK, "{link}");
    }
    let listed = text(
        lab.app
            .get(
                &lab.reader,
                "/projects/alpha/assets/certificates?expiry=expired",
            )
            .await,
    )
    .await;
    assert!(listed.contains(">example.com<"), "{listed}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn stored_names_and_timestamps_are_shown_in_words(pool: PgPool) {
    let lab = lab(pool).await;
    for path in [
        "/projects/alpha/assets".to_owned(),
        format!("/projects/alpha/assets/{}", lab.ids.root),
        "/projects/alpha/review".to_owned(),
        "/projects/alpha/scans".to_owned(),
        "/projects/alpha/changes".to_owned(),
        format!("/projects/alpha/findings/{}", lab.ids.finding),
        format!("/projects/alpha/remediation/{}", lab.ids.request),
    ] {
        let html = text(lab.app.get(&lab.admin, &path).await).await;
        assert!(
            html.contains(" UTC<") || html.contains(" UTC\">"),
            "{path} shows no time: {html}"
        );
        assert!(!html.contains("+00<"), "{path} shows a raw timestamp");
        for raw in [
            ">owned_root<",
            ">root_domain<",
            ">candidate<",
            ">finding.new<",
        ] {
            assert!(!html.contains(raw), "{path} shows {raw}");
        }
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn adding_an_address_from_the_browser_or_a_known_asset_says_so(pool: PgPool) {
    let lab = lab(pool).await;
    let add = async |value: &str| {
        lab.app
            .post(
                &lab.standard,
                "/projects/alpha/assets",
                &[("kind", "hostname"), ("value", value)],
            )
            .await
    };
    let url = add("https://www.example.com/login").await;
    assert_eq!(url.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(url).await.contains("Enter the host name only"));
    let first = add("www.example.com").await;
    assert!(header_value(&first, "set-cookie").contains("asset_saved"));
    let again = add("www.example.com").await;
    assert!(header_value(&again, "set-cookie").contains("asset_known"));
}

async fn assess(pool: &PgPool, project: i64, asset: i64) {
    sqlx::query(
        "INSERT INTO asset_category_coverage (project_id, asset_id, category, status)
         SELECT $1, $2, c, 'assessed' FROM unnest(ARRAY['website','encryption','email','dns','network','vulnerabilities','reputation','brand','leakage']) AS c",
    )
    .bind(project)
    .bind(asset)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_asset_page_opens_with_its_risk_and_what_fixing_gives(pool: PgPool) {
    let lab = lab(pool).await;
    let url = format!("/projects/alpha/assets/{}", lab.ids.root);
    let before = text(lab.app.get(&lab.standard, &url).await).await;
    assert!(before.contains("Not assessed") && before.contains("Cross-site scripting"));
    assert!(before.contains(&format!("/scans?asset={}#start-scan", lab.ids.root)));

    assess(&lab.pool, lab.project, lab.ids.root).await;
    let page = text(lab.app.get(&lab.standard, &url).await).await;
    assert!(
        page.contains("of 950") && page.contains("Score if everything is fixed"),
        "{page}"
    );
    assert!(page.contains("<strong class=\"up\">+"), "{page}");
    // The findings come before the raw facts.
    assert!(page.find("Open findings</h2>").unwrap() < page.find("Facts</h2>").unwrap());

    let reader = text(lab.app.get(&lab.reader, &url).await).await;
    assert!(!reader.contains("#start-scan") && !reader.contains("<textarea"));
    // Not part of the rating, so it cannot have a score.
    let candidate = format!("/projects/alpha/assets/{}", lab.ids.candidate);
    let page = text(lab.app.get(&lab.standard, &candidate).await).await;
    assert!(page.contains("Only assets you own are scored"), "{page}");
    assert!(!page.contains("#start-scan") && page.contains("No open findings"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn lists_say_how_much_there_is_and_leave_empty_columns_out(pool: PgPool) {
    let lab = lab(pool).await;
    let findings = text(lab.app.get(&lab.standard, "/projects/alpha/findings").await).await;
    assert!(findings.contains(">1 finding<"), "{findings}");
    assert!(!findings.contains(">Exploitation</th>") && !findings.contains("sort=exploitation"));
    // The heading of the first column says that the list is sorted by it.
    assert!(findings.contains("aria-sort=\"descending\"") && findings.contains("sort=newest"));
    let newest = text(
        lab.app
            .get(&lab.standard, "/projects/alpha/findings?sort=newest")
            .await,
    )
    .await;
    assert!(
        newest.contains("sort=oldest"),
        "a second click turns the order round"
    );

    let owned = "/projects/alpha/assets?scope=owned_root";
    let page = text(lab.app.get(&lab.standard, owned).await).await;
    assert!(page.contains("1 asset in total."));
    assert!(!page.contains(">Tags</th>") && !page.contains(">Decision</th>"));
    let all = text(lab.app.get(&lab.standard, "/projects/alpha/assets").await).await;
    assert!(
        all.contains(">Decision</th>") && all.contains("1, worst"),
        "{all}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn destructive_actions_ask_first_without_script(pool: PgPool) {
    let lab = lab(pool).await;
    let page = text(lab.app.get(&lab.standard, "/projects/alpha/assets").await).await;
    let id = format!("reject-{}", lab.ids.candidate);
    assert!(page.contains(&format!("popovertarget=\"{id}\"")), "{page}");
    let dialog = page
        .split(&format!("id=\"{id}\" popover"))
        .nth(1)
        .expect("the dialog");
    let dialog = dialog.split("</form>").next().unwrap();
    assert!(dialog.contains("Reject cand.other.org?") && dialog.contains("Cancel"));
    assert!(dialog.contains(&format!("/assets/{}/reject\"", lab.ids.candidate)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_changes_page_shows_what_a_fact_was_and_became(pool: PgPool) {
    let lab = lab(pool).await;
    for title in ["Welcome", HOSTILE] {
        store_fact(
            &lab.pool,
            lab.project,
            lab.ids.root,
            "http",
            "https:443",
            serde_json::json!({ "status": 200, "title": title }),
        )
        .await;
    }
    let page = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/changes?kind=fact_changed")
            .await,
    )
    .await;
    assert!(
        page.contains("<del>Welcome</del>") && page.contains("<ins>&#60;script"),
        "{page}"
    );
    assert!(
        !page.contains("<del>200</del>"),
        "only what differs is shown"
    );
    assert!(!page.contains(HOSTILE));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_audit_log_names_and_links_its_targets(pool: PgPool) {
    let lab = lab(pool).await;
    let reject = format!("/projects/alpha/assets/{}/reject", lab.ids.candidate);
    let done = lab
        .app
        .post(&lab.standard, &reject, &[("reason", "")])
        .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    // The same action on something of another project must not reveal its name.
    limes_db::record_audit_event(
        &lab.pool,
        None,
        Some(lab.project),
        "asset_accepted",
        &lab.other.root.to_string(),
    )
    .await
    .unwrap();
    let page = text(lab.app.get(&lab.admin, "/projects/alpha/audit").await).await;
    let link = format!("href=\"/projects/alpha/assets/{}\"", lab.ids.candidate);
    assert!(
        page.contains(&link) && page.contains(">cand.other.org</a>"),
        "{page}"
    );
    assert!(
        page.contains(&format!("<code>{}</code>", lab.other.root)),
        "{page}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn adding_an_asset_offers_the_scan_as_the_next_step(pool: PgPool) {
    let lab = lab(pool).await;
    let page = text(
        lab.app
            .get(&lab.standard, "/projects/alpha/scans?asset=1")
            .await,
    )
    .await;
    assert!(page.contains("id=\"start-scan\""));
    let fields = [("kind", "root_domain"), ("value", "example.net")];
    let added = lab
        .app
        .post(&lab.standard, "/projects/alpha/assets", &fields)
        .await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    let notice = header_value(&added, "set-cookie");
    let session = lab.standard.cookie.as_deref().unwrap();
    let after = Client {
        cookie: Some(format!("{session}; {}", notice.split(';').next().unwrap())),
        csrf: None,
    };
    let page = text(lab.app.get(&after, "/projects/alpha/assets").await).await;
    assert!(
        page.contains("/projects/alpha/scans#start-scan\">Scan now"),
        "{page}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_project_card_shows_its_rating_and_urgent_findings(pool: PgPool) {
    let lab = lab(pool).await;
    let home = text(lab.app.get(&lab.reader, "/").await).await;
    assert!(
        home.contains("Alpha") && home.contains("Not assessed"),
        "{home}"
    );
    assert!(!home.contains("Beta"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_sortable_column_sorts_and_unknown_keys_are_refused(pool: PgPool) {
    let lab = lab(pool).await;
    let run: i64 = sqlx::query_scalar(
        "INSERT INTO report_runs (project_id, period_key, snapshot) VALUES ($1, '2026-01-01', $2) RETURNING id",
    )
    .bind(lab.project)
    .bind(serde_json::json!({
        "project_name": "Alpha", "period_key": "2026-01-01", "score": null, "grade": null,
        "coverage_percent": 0, "open_issues": 0, "categories": [], "top_issues": [], "assets": [],
        "severity_counts": [0, 0, 0, 0, 0], "findings": [], "findings_total": 0, "waivers": []
    }))
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let report = format!("/projects/alpha/reports/{run}");
    let pages: [(&str, &[&str]); 12] = [
        (
            "/projects/alpha/assets",
            &["value", "scope", "state", "score", "findings", "last_seen"],
        ),
        (
            "/projects/alpha/audit",
            &["at", "actor", "action", "target"],
        ),
        (
            "/projects/alpha/changes",
            &["at", "severity", "title", "asset"],
        ),
        (
            "/projects/alpha/remediation",
            &["title", "status", "owner", "due", "fixed"],
        ),
        (
            &report,
            &["severity", "title", "asset", "status", "first_seen"],
        ),
        (
            "/projects/alpha/scans",
            &["run", "target", "mode", "status", "finished"],
        ),
        ("/projects/alpha/reports", &["period", "generated"]),
        ("/projects/alpha/review", &["value", "kind", "first_seen"]),
        ("/projects/alpha/members", &["user", "role"]),
        (
            "/projects/alpha/notifications",
            &["severity", "event", "when", "state"],
        ),
        (
            "/projects/alpha/alert-rules",
            &[
                "name",
                "severity",
                "events",
                "destination",
                "delivery",
                "status",
            ],
        ),
        (
            "/projects/alpha/integrations",
            &["name", "target", "delivery"],
        ),
    ];
    for (path, keys) in pages {
        for key in keys {
            let response = lab.app.get(&lab.admin, &format!("{path}?sort={key}")).await;
            assert_eq!(response.status(), StatusCode::OK, "{path} {key}");
        }
        let bad = lab
            .app
            .get(&lab.admin, &format!("{path}?sort=id%3BDROP+TABLE+assets"))
            .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    for key in ["name", "scope", "expires", "last_used", "status"] {
        let response = lab
            .app
            .get(&lab.admin, &format!("/settings/tokens?sort={key}"))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "tokens {key}");
    }
    let bad = lab
        .app
        .get(&lab.admin, "/settings/tokens?sort=secret")
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    for key in ["cadence", "target", "last_run"] {
        let path = format!("/projects/alpha/reports?schedule_sort={key}");
        assert_eq!(
            lab.app.get(&lab.admin, &path).await.status(),
            StatusCode::OK,
            "{key}"
        );
    }
    let html = text(
        lab.app
            .get(&lab.admin, "/projects/alpha/assets?sort=value&q=org")
            .await,
    )
    .await;
    assert!(html.contains("aria-sort=\"ascending\""), "{html}");
    assert!(
        html.contains("/projects/alpha/assets?q=org&#38;sort=score"),
        "headings keep the filters: {html}"
    );
    assert!(html.contains("name=\"sort\" value=\"value\""), "{html}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_sorted_asset_list_keeps_its_order_across_pages(pool: PgPool) {
    let lab = lab(pool).await;
    sqlx::query(
        "INSERT INTO assets (project_id, kind, value, scope_tier)
         SELECT $1, 'hostname', 'h' || lpad((60 - n)::text, 2, '0') || '.example.com', 'owned_host'
         FROM generate_series(1, 55) n",
    )
    .bind(lab.project)
    .execute(&lab.pool)
    .await
    .unwrap();
    let first = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/assets?sort=value")
            .await,
    )
    .await;
    // cand.other.org, example.com, then h05 to h52.
    assert!(first.contains(">h52.example.com<") && !first.contains(">h53.example.com<"));
    let next = page_link(&first, "Next page");
    assert!(next.contains("sort=value"), "{next}");
    let second = text(lab.app.get(&lab.reader, &next).await).await;
    assert!(second.contains(">h53.example.com<") && second.contains(">h59.example.com<"));
    assert!(!second.contains(">h52.example.com<"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_lists_weekly_lines_activity_and_targets_to_look_at(pool: PgPool) {
    let lab = lab(pool).await;
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(
        html.contains("The lines start in the second week"),
        "{html}"
    );
    assert!(html.contains("Recent activity"));
    assert!(!html.contains("Targets with no scheduled scan"));
    sqlx::query("UPDATE assets SET first_seen = now() - interval '21 days', cadence_tier = 'off'")
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO scan_runs (project_id, root_asset_id, mode, status, trigger)
         VALUES ($1, $2, 'asm', 'failed', 'manual')",
    )
    .bind(lab.project)
    .bind(lab.ids.root)
    .execute(&lab.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, title) VALUES ($1, 'asset_discovered', $2)",
    )
    .bind(lab.project)
    .bind(HOSTILE)
    .execute(&lab.pool)
    .await
    .unwrap();
    let html = text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(
        html.contains("Targets with no scheduled scan: example.com"),
        "{html}"
    );
    assert!(
        html.contains("Targets whose last scan failed: example.com"),
        "{html}"
    );
    assert!(html.contains("class=\"weekly\""), "{html}");
    assert!(!html.contains(HOSTILE), "activity titles are escaped");
    assert!(!html.contains(" style="), "no inline style");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_overview_names_stale_targets_and_shows_only_its_own_activity(pool: PgPool) {
    let lab = lab(pool).await;
    let overview = async || text(lab.app.get(&lab.reader, "/projects/alpha").await).await;
    assert!(!overview().await.contains("Targets not scanned in 30 days"));

    // Known for longer than 30 days, and its only good run is older than that.
    sqlx::query("UPDATE assets SET first_seen = now() - interval '60 days'")
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE scan_runs SET finished_at = now() - interval '40 days'")
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, asset_id, severity, title)
         VALUES ($1, 'fact_new', $2, 3, 'Port 5432 opened'), ($3, 'fact_new', $4, 3, 'Foreign port opened')",
    )
    .bind(lab.project)
    .bind(lab.ids.root)
    .bind(lab.other_project)
    .bind(lab.other.root)
    .execute(&lab.pool)
    .await
    .unwrap();
    let html = overview().await;
    assert!(
        html.contains("Targets not scanned in 30 days: example.com"),
        "{html}"
    );
    // One line for the assets and one for the findings, with the numbers in a table for screen readers.
    assert!(html.contains("aria-label=\"Assets at the end of each week"));
    assert!(html.contains("aria-label=\"Open findings at the end of each week"));
    assert!(html.contains("<caption>Assets and open findings at the end of each week</caption>"));
    let activity = html.split("id=\"activity-heading\"").nth(1).unwrap();
    let activity = activity.split("</section>").next().unwrap();
    assert!(activity.contains(&format!(
        "href=\"/projects/alpha/assets/{}\">Port 5432 opened</a>",
        lab.ids.root
    )));
    assert!(!html.contains("Foreign port opened"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn remediation_rules_and_manual_grouping_work_from_the_pages(pool: PgPool) {
    let lab = lab(pool).await;
    let rules_url = "/projects/alpha/remediation-rules";
    let empty = lab
        .app
        .post(&lab.admin, rules_url, &[("name", "x"), ("priority", "low")])
        .await;
    assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let fields = [
        ("name", "<b>urgent</b>"),
        ("definition_pattern", "*"),
        ("priority", "urgent"),
    ];
    let saved = lab.app.post(&lab.admin, rules_url, &fields).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let page = text(lab.app.get(&lab.admin, rules_url).await).await;
    assert!(page.contains("definition *"), "{page}");
    assert!(!page.contains("<b>urgent</b>"), "the name is escaped");

    let request = lab.ids.request;
    let base = format!("/projects/alpha/remediation/{request}");
    let finding = lab.ids.finding.to_string();
    let remove = format!("{base}/findings/{finding}/remove");
    let refused = lab.app.post(&lab.reader, &remove, &[]).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let removed = lab.app.post(&lab.standard, &remove, &[]).await;
    assert_eq!(removed.status(), StatusCode::SEE_OTHER);
    let detail = text(lab.app.get(&lab.standard, &base).await).await;
    assert!(detail.contains("Add a finding"), "{detail}");
    let added = lab
        .app
        .post(
            &lab.standard,
            &format!("{base}/findings"),
            &[("finding_id", &finding)],
        )
        .await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    let foreign = lab.other.finding.to_string();
    let refused = lab
        .app
        .post(
            &lab.standard,
            &format!("{base}/findings"),
            &[("finding_id", &foreign)],
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let priority = lab
        .app
        .post(
            &lab.standard,
            &format!("{base}/priority"),
            &[("priority", "high")],
        )
        .await;
    assert_eq!(priority.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM remediation_requests WHERE priority = 'high'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_step_is_retried_as_a_new_run_after_the_same_checks(pool: PgPool) {
    let lab = lab(pool).await;
    let root = lab.ids.root.to_string();
    let started = lab
        .app
        .post(
            &lab.standard,
            "/projects/alpha/scans",
            &[("asset_id", &root), ("mode", "asm")],
        )
        .await;
    let run_url = location(&started);
    let run_id: i64 = run_url.rsplit('/').next().unwrap().parse().unwrap();
    let retry_url = format!("{run_url}/retry");

    // Running: progress on the run page and in the list, nothing to retry.
    let html = text(lab.app.get(&lab.standard, &run_url).await).await;
    assert!(html.contains("0 of 6 steps finished") && !html.contains("Retry failed step"));
    let list = text(lab.app.get(&lab.standard, "/projects/alpha/scans").await).await;
    assert!(list.contains("0 of 6 steps"));

    for statement in [
        "UPDATE scan_jobs SET status = 'failed', stage = 'probe' WHERE run_id = $1",
        "UPDATE jobs SET status = 'dead', kind = 'stage.probe' WHERE run_id = $1",
        "UPDATE scan_runs SET status = 'failed', finished_at = now() WHERE id = $1",
    ] {
        sqlx::query(statement)
            .bind(run_id)
            .execute(&lab.pool)
            .await
            .unwrap();
    }
    let html = text(lab.app.get(&lab.standard, &run_url).await).await;
    assert!(html.contains("Retry failed step") && !html.contains("steps finished"));
    let reader_html = text(lab.app.get(&lab.reader, &run_url).await).await;
    assert!(!reader_html.contains("Retry failed step"));
    let refused = lab.app.post(&lab.reader, &retry_url, &[]).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    // A target that lost its approval is not scanned again.
    sqlx::query("UPDATE assets SET scope_tier = 'candidate' WHERE id = $1")
        .bind(lab.ids.root)
        .execute(&lab.pool)
        .await
        .unwrap();
    let denied = lab.app.post(&lab.standard, &retry_url, &[]).await;
    assert_eq!(location(&denied), run_url);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'scan_step_retried'"
        )
        .await,
        0
    );
    sqlx::query("UPDATE assets SET scope_tier = 'owned_root' WHERE id = $1")
        .bind(lab.ids.root)
        .execute(&lab.pool)
        .await
        .unwrap();

    let retried = lab.app.post(&lab.standard, &retry_url, &[]).await;
    let new_url = location(&retried);
    assert_ne!(new_url, run_url);
    let new_run: i64 = new_url.rsplit('/').next().unwrap().parse().unwrap();
    let stages: Vec<(String, String)> =
        sqlx::query_as("SELECT stage, status FROM scan_jobs WHERE run_id = $1")
            .bind(new_run)
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(stages, [("probe".to_owned(), "queued".to_owned())]);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action = 'scan_step_retried'"
        )
        .await,
        1
    );
    let html = text(lab.app.get(&lab.standard, &new_url).await).await;
    assert!(html.contains("0 of 2 steps finished"));

    // The old run is stale now.
    let again = lab.app.post(&lab.standard, &retry_url, &[]).await;
    assert_eq!(location(&again), run_url);
    let html = text(lab.app.get(&lab.standard, &run_url).await).await;
    assert!(!html.contains("Retry failed step"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_run_history_is_filtered(pool: PgPool) {
    let lab = lab(pool).await;
    // The seeded run is a finished `check` run.
    for (query, is_listed) in [
        ("run_type=check&status=succeeded", true),
        ("run_type=&status=&from=&to=", true),
        ("run_type=full", false),
        ("status=failed", false),
        ("from=2000-01-01&to=2199-01-01", true),
        ("to=2000-01-01", false),
        ("from=2199-01-01", false),
    ] {
        let url = format!("/projects/alpha/scans?{query}");
        let html = text(lab.app.get(&lab.reader, &url).await).await;
        assert_eq!(!html.contains("No scan matches"), is_listed, "{query}");
    }
    for query in ["run_type=all", "status=%27--", "from=yesterday"] {
        let url = format!("/projects/alpha/scans?{query}");
        let response = lab.app.get(&lab.reader, &url).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_manual_finding_is_resolved_only_by_a_person_and_never_scored(pool: PgPool) {
    let lab = lab(pool).await;
    let add = format!("/projects/alpha/assets/{}/findings", lab.ids.root);
    let now = 2_000_000_000;
    let scored = |pool: PgPool, project: i64| async move {
        let mut connection = pool.acquire().await.unwrap();
        let input = limes_db::findings::load_scoring_input(&mut connection, project, now)
            .await
            .unwrap();
        input
            .input
            .assets
            .iter()
            .map(|a| a.findings.len())
            .sum::<usize>()
    };
    let scored_before = scored(lab.pool.clone(), lab.project).await;
    let fields = |name: &'static str, location: &'static str| {
        vec![
            ("name", name),
            ("severity", "critical"),
            ("description", HOSTILE),
            ("remediation", "Check the owner of the record."),
            ("location", location),
            ("cve", "CVE-2024-12345"),
            ("cwe", "cwe-639"),
            ("references", "https://example.org/advisory"),
            ("request", "GET /a HTTP/1.1\nCookie: session=topsecret"),
            ("response", HOSTILE_IMG),
        ]
    };

    let refused = lab
        .app
        .post(&lab.standard, &add, &fields("IDOR", "javascript:alert(1)"))
        .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let foreign = format!("/projects/alpha/assets/{}/findings", lab.other.root);
    let response = lab
        .app
        .post(&lab.standard, &foreign, &fields("IDOR", ""))
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = lab
        .app
        .post(&lab.standard, &add, &fields("IDOR on invoices", ""))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let (id,): (i64,) = sqlx::query_as(
        "SELECT f.id FROM findings f JOIN finding_definitions d ON d.id = f.definition_id
         WHERE d.source = 'manual'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let path = format!("/projects/alpha/findings/{id}");
    let detail = text(lab.app.get(&lab.standard, &path).await).await;
    assert!(detail.contains("Manual") && detail.contains("added by standard"));
    assert!(detail.contains("CWE-639") && detail.contains("https://example.org/advisory"));
    assert!(!detail.contains("topsecret"));
    assert!(!detail.contains(HOSTILE) && !detail.contains(HOSTILE_IMG));
    assert!(!detail.contains("Claim this is fixed"));
    let list = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/findings?source=manual")
            .await,
    )
    .await;
    assert!(list.contains("IDOR on invoices"));
    let csv = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/reports/findings.csv")
            .await,
    )
    .await;
    assert!(csv.contains("manual") && csv.contains("standard"));
    assert_eq!(scored(lab.pool.clone(), lab.project).await, scored_before);

    // Whatever a scan covers, it leaves the finding alone.
    let mut connection = lab.pool.acquire().await.unwrap();
    limes_db::findings::mark_fixed_if_covered(
        &mut connection,
        lab.project,
        lab.ids.root,
        limes_core::finding::Source::ALL,
        lab.ids.run,
        &[],
    )
    .await
    .unwrap();
    limes_db::findings::mark_fixed_in_categories(
        &mut connection,
        lab.project,
        lab.ids.root,
        limes_core::finding::Source::Manual,
        limes_core::finding::Category::ALL,
        &[],
    )
    .await
    .unwrap();
    drop(connection);
    let claim = lab
        .app
        .post(
            &lab.standard,
            &format!("{path}/claim-fix"),
            &[("note", "x")],
        )
        .await;
    assert_eq!(claim.status(), StatusCode::CONFLICT);
    let status = || async {
        sqlx::query_scalar::<_, String>("SELECT status FROM findings WHERE id = $1")
            .bind(id)
            .fetch_one(&lab.pool)
            .await
            .unwrap()
    };
    assert_eq!(status().await, "open");

    let resolve = format!("{path}/resolve");
    let empty = lab
        .app
        .post(&lab.standard, &resolve, &[("note", " ")])
        .await;
    assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = lab
        .app
        .post(&lab.standard, &resolve, &[("note", "retested by hand")])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(status().await, "fixed");
    assert!(
        text(lab.app.get(&lab.reader, &path).await)
            .await
            .contains("retested by hand")
    );
    let again = lab
        .app
        .post(&lab.standard, &resolve, &[("note", "again")])
        .await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    let scanned = format!("/projects/alpha/findings/{}/resolve", lab.ids.finding);
    let refused = lab
        .app
        .post(&lab.standard, &scanned, &[("note", "no")])
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);

    let response = lab
        .app
        .post(&lab.standard, &format!("{path}/reopen"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(status().await, "regressed");
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action LIKE 'manual_finding_%'"
        )
        .await,
        3
    );
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(lab.project)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM finding_definitions WHERE source = 'manual'"
        )
        .await,
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_full_manual_finding_form_fits_and_shows_as_manual(pool: PgPool) {
    let lab = lab(pool).await;
    let add = format!("/projects/alpha/assets/{}/findings", lab.ids.root);
    let name = "\u{1F512}".repeat(200);
    let long_text = "\u{1F512}".repeat(5000);
    let url = format!("https://a.example/{}", "%".repeat(2048 - 18));
    let references = vec![url.as_str(); 20].join("\r\n");
    let evidence = format!("a{}a", "\r\n".repeat(7998));
    let fields = [
        ("name", name.as_str()),
        ("severity", "high"),
        ("description", long_text.as_str()),
        ("remediation", long_text.as_str()),
        ("location", url.as_str()),
        ("cve", ""),
        ("cwe", ""),
        ("references", references.as_str()),
        ("request", evidence.as_str()),
        ("response", evidence.as_str()),
    ];
    let response = lab.app.post(&lab.standard, &add, &fields).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let path = location(&response);

    let huge = "a".repeat(600 * 1024);
    let response = lab
        .app
        .post(&lab.standard, &add, &[("description", &huge)])
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // Every other form keeps the small limit.
    let response = lab
        .app
        .post(
            &lab.standard,
            &format!("{path}/resolve"),
            &[("note", &huge[..70 * 1024])],
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Reopening keeps the first-seen date, and writes one timeline event even with a waiver to revoke.
    let id: i64 = path.rsplit('/').next().unwrap().parse().unwrap();
    sqlx::query("UPDATE findings SET first_seen = now() - interval '100 days' WHERE id = $1")
        .bind(id)
        .execute(&lab.pool)
        .await
        .unwrap();
    let response = lab
        .app
        .post(
            &lab.standard,
            &format!("{path}/resolve"),
            &[("note", "done")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    sqlx::query(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, finding_id, justification,
                              requested_by,
                              approver_id, approved_at, expires_at)
         SELECT project_id, 'accepted_risk', 'finding', definition_id, id, 'known',
                (SELECT id FROM users WHERE username = 'admin'),
                (SELECT id FROM users WHERE username = 'admin'), now(),
                now() + interval '1 day'
         FROM findings WHERE id = $1",
    )
    .bind(id)
    .execute(&lab.pool)
    .await
    .unwrap();
    let response = lab
        .app
        .post(&lab.standard, &format!("{path}/reopen"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let (events, kept, revoked): (i64, bool, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM change_events WHERE finding_id = f.id AND kind = 'finding.reopened'),
                f.first_seen < now() - interval '99 days',
                (SELECT bool_and(revoked_at IS NOT NULL) FROM waivers WHERE finding_id = f.id)
         FROM findings f WHERE f.id = $1",
    )
    .bind(id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!((events, kept, revoked), (1, true, true));

    let search = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/search?q=a.example")
            .await,
    )
    .await;
    assert!(search.contains(">Manual</span>"));
    for page in ["", "/findings/issues"] {
        let body = text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha{page}"))
                .await,
        )
        .await;
        assert!(body.contains(">Manual</span>"), "{page}");
    }
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM change_events WHERE finding_id = $1 AND title LIKE 'Manual: %'",
    )
    .bind(id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(marked, 3, "new, fixed and reopened");
    let snapshot = limes_db::reports::build_snapshot(&lab.pool, lab.project, "2026-12")
        .await
        .unwrap();
    assert_eq!(snapshot.manual_open, 1);
    assert!(snapshot.findings.iter().any(|f| f.manual));
    assert!(snapshot.top_issues.iter().any(|i| i.manual));
    limes_db::reports::store_report(&lab.pool, lab.project, "2026-12", &snapshot, None)
        .await
        .unwrap();
    let report_id: i64 = sqlx::query_scalar("SELECT id FROM report_runs")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let report = text(
        lab.app
            .get(&lab.reader, &format!("/projects/alpha/reports/{report_id}"))
            .await,
    )
    .await;
    assert!(report.contains("Also open: 1 manual finding,"));
    assert!(report.contains(">Manual</span>"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_target_counts_what_lies_under_it_and_its_links_list_the_same(pool: PgPool) {
    let lab = lab(pool).await;
    let add = async |kind: &str, value: &str, tier: &str| -> i64 {
        sqlx::query_scalar(
            "INSERT INTO assets (project_id, kind, value, scope_tier) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(lab.project)
        .bind(kind)
        .bind(value)
        .bind(tier)
        .fetch_one(&lab.pool)
        .await
        .unwrap()
    };
    let host = add("hostname", "www.example.com", "owned_host").await;
    add("hostname", "new.example.com", "candidate").await;
    add("hostname", "www.notexample.com", "owned_host").await;
    let network = add("cidr", "93.184.216.0/24", "owned_host").await;
    add("ip", "93.184.216.7", "owned_host").await;
    add("ip", "93.184.217.7", "owned_host").await;
    for (asset, title) in [(host, "under-change"), (network, "elsewhere-change")] {
        sqlx::query("INSERT INTO change_events (project_id, kind, asset_id, title) VALUES ($1, 'fact_new', $2, $3)")
            .bind(lab.project)
            .bind(asset)
            .bind(title)
            .execute(&lab.pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE findings SET asset_id = $2 WHERE id = $1")
        .bind(lab.ids.finding)
        .bind(host)
        .execute(&lab.pool)
        .await
        .unwrap();
    let get = async |path: String| {
        text(
            lab.app
                .get(&lab.reader, &format!("/projects/alpha/{path}"))
                .await,
        )
        .await
    };
    let root = lab.ids.root;

    let totals = limes_db::targets::totals(&lab.pool, lab.project, &[root, network])
        .await
        .unwrap();
    assert_eq!((totals[&root].assets, totals[&network].assets), (2, 2));
    assert_eq!(totals[&root].severities.iter().sum::<i64>(), 1);

    let listed = get("targets".to_owned()).await;
    assert!(is_current_section(&listed, "Targets"));
    assert!(listed.contains("93.184.216.0/24") && !listed.contains("www.example.com"));

    let detail = get(format!("targets/{root}")).await;
    assert!(detail.contains("Cross-site scripting") && detail.contains("under-change"));
    assert!(!detail.contains("elsewhere-change") && detail.contains("waiting for review: 1"));
    assert!(!detail.contains("Start scan"), "a reader may not scan");

    let assets = get(format!("assets?target={root}")).await;
    assert!(assets.contains("www.example.com") && assets.contains("2 assets in total"));
    assert!(!assets.contains("notexample") && !assets.contains("new.example.com"));
    assert!(
        get(format!("findings?target={root}"))
            .await
            .contains("1 finding<")
    );
    assert!(
        get(format!("findings?target={network}"))
            .await
            .contains("No findings match")
    );

    // Only a root domain or network of this project has a page.
    for id in [host, lab.other.root] {
        let response = lab
            .app
            .get(&lab.reader, &format!("/projects/alpha/targets/{id}"))
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    for (asset, port) in [(host, "443"), (network, "8443")] {
        sqlx::query(
            "INSERT INTO asset_facts (project_id, asset_id, kind, key, value, value_hash, source)
             VALUES ($1, $2, 'http', $3, '{}', sha256('x'), 'test')",
        )
        .bind(lab.project)
        .bind(asset)
        .bind(port)
        .execute(&lab.pool)
        .await
        .unwrap();
    }
    assert!(detail.contains(&format!("changes?target={root}")));
    assert!(detail.contains(&format!("assets/services?target={root}")));
    let services = get(format!("assets/services?target={root}")).await;
    assert!(services.contains("www.example.com") && services.contains("1 in total"));
    for sort in ["", "&sort=title"] {
        let changes = get(format!("changes?target={root}{sort}")).await;
        assert!(changes.contains("under-change") && !changes.contains("elsewhere-change"));
    }

    let foreign = get(format!("assets?target={}", lab.other.root)).await;
    assert!(foreign.contains("not in this project") && foreign.contains("No assets match"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_portfolio_page_never_shows_a_project_the_reader_cannot_see(pool: PgPool) {
    let lab = lab(pool).await;
    let portfolio = limes_db::portfolios::create(&lab.pool, "<b>Group</b>", lab.other_admin)
        .await
        .unwrap()
        .unwrap();
    let only_beta = limes_db::portfolios::create(&lab.pool, "Secret", lab.other_admin)
        .await
        .unwrap()
        .unwrap();
    for (id, project) in [
        (portfolio, lab.project),
        (portfolio, lab.other_project),
        (only_beta, lab.other_project),
    ] {
        limes_db::portfolios::add_project(&lab.pool, id, project, lab.other_admin)
            .await
            .unwrap();
    }
    let list = text(lab.app.get(&lab.reader, "/portfolios").await).await;
    assert!(
        !list.contains("Secret") && !list.contains("<b>Group"),
        "{list}"
    );
    let path = format!("/portfolios/{portfolio}");
    let page = text(lab.app.get(&lab.reader, &path).await).await;
    assert!(page.contains("Alpha") && !page.contains("Beta"), "{page}");
    // One seeded finding in each project; only the visible one is counted.
    assert!(
        page.contains("Open findings in the projects listed here: 1."),
        "{page}"
    );
    let hidden = lab
        .app
        .get(&lab.reader, &format!("/portfolios/{only_beta}"))
        .await;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_target_is_assigned_to_a_subsidiary_and_the_lists_filter_by_it(pool: PgPool) {
    let lab = lab(pool).await;
    let created = lab
        .app
        .post(
            &lab.admin,
            "/projects/alpha/subsidiaries",
            &[("name", "Europe")],
        )
        .await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    let unit = limes_db::subsidiaries::list(&lab.pool, lab.project)
        .await
        .unwrap()[0]
        .id;
    let id = unit.to_string();
    let assigned = lab
        .app
        .post(
            &lab.admin,
            &format!("/projects/alpha/targets/{}/subsidiary", lab.ids.root),
            &[("subsidiary_id", id.as_str())],
        )
        .await;
    assert_eq!(assigned.status(), StatusCode::SEE_OTHER);
    for path in ["assets", "findings", "targets"] {
        let page = text(
            lab.app
                .get(
                    &lab.reader,
                    &format!("/projects/alpha/{path}?subsidiary={unit}"),
                )
                .await,
        )
        .await;
        assert!(page.contains("example.com"), "{path}: {page}");
    }
    let summary = text(
        lab.app
            .get(&lab.reader, "/projects/alpha/subsidiaries")
            .await,
    )
    .await;
    assert!(summary.contains("Europe"), "{summary}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_a_project_admin_authorises_scanning_an_address(pool: PgPool) {
    use limes_db::assets;

    let lab = lab(pool).await;
    let network = assets::add_manual(
        &lab.pool,
        lab.project,
        AssetKind::Cidr,
        "93.184.216.0/24",
        lab.other_admin,
    )
    .await
    .unwrap()
    .id;
    let testing = format!("/projects/alpha/assets/{network}/active-testing");
    let confirmed = [("action", "authorise"), ("confirm", "yes")];
    let refused = lab.app.post(&lab.standard, &testing, &confirmed).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let authorised = assets::active_authorized(&lab.pool, lab.project, network).await;
    assert_eq!(authorised.unwrap(), Some(false));
    let accepted = lab.app.post(&lab.admin, &testing, &confirmed).await;
    assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
    let authorised = assets::active_authorized(&lab.pool, lab.project, network).await;
    assert_eq!(authorised.unwrap(), Some(true));
    assert_eq!(
        audit_targets(&lab.pool, "active_testing_authorised").await,
        [network.to_string()]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_out_of_band_server_must_be_public_https_and_is_audited(pool: PgPool) {
    let lab = lab(pool).await;
    let save = async |url: &str| {
        lab.app
            .post(
                &lab.admin,
                "/projects/alpha/settings/oob",
                &[("url", url), ("token", "")],
            )
            .await
            .status()
    };
    assert_eq!(
        save("https://127.0.0.1").await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        save("https://oob.example.com,evil.example.com").await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let short = lab
        .app
        .post(
            &lab.admin,
            "/projects/alpha/settings/oob",
            &[("url", "https://oob.example.com"), ("token", "abc")],
        )
        .await;
    assert_eq!(short.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        save("https://oob.example.com/").await,
        StatusCode::SEE_OTHER
    );
    let stored = limes_db::oob::get(&lab.pool, lab.project).await.unwrap();
    assert_eq!(stored.unwrap().url, "https://oob.example.com");
    assert_eq!(save("").await, StatusCode::SEE_OTHER);
    assert_eq!(
        limes_db::oob::get(&lab.pool, lab.project).await.unwrap(),
        None
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM audit_events WHERE action LIKE 'oob_server_%'"
        )
        .await,
        2
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_sla_page_shows_the_time_to_fix_once_a_finding_is_fixed(pool: PgPool) {
    let lab = lab(pool).await;
    sqlx::query(
        "UPDATE findings SET status = 'fixed', first_seen = now() - interval '2 days', fixed_at = now()
         WHERE id = $1",
    )
    .bind(lab.ids.finding)
    .execute(&lab.pool)
    .await
    .unwrap();
    let response = lab.app.get(&lab.admin, "/projects/alpha/sla").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(text(response).await.contains("a median of 2 days"));
}
