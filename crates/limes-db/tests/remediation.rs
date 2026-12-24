//! Remediation requests and notes against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_core::asset::AssetKind;
use limes_core::finding::{Category, Confidence, Severity, Source};
use limes_core::role::Role;
use limes_db::findings::{self, NewDefinition, Observation};
use limes_db::remediation::{
    self, Change, ItemChange, NewRequest, NoteTarget, Owner, Priority, RequestStatus,
};
use limes_db::remediation_rules::{self, NewRule};
use limes_db::users::{self, NewUser};
use limes_db::{DbError, assets, projects, tags};
use sqlx::PgPool;

struct Lab {
    project: i64,
    user: i64,
    finding: i64,
    asset: i64,
}

async fn user(pool: &PgPool, name: &str) -> i64 {
    users::create(
        pool,
        &NewUser {
            username: name,
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id
}

/// A project with one asset and one open finding.
async fn lab(pool: &PgPool, name: &str) -> Lab {
    let user = user(pool, name).await;
    let project = projects::create(pool, name, name, user).await.unwrap().id;
    let asset = assets::add_manual(pool, project, AssetKind::Hostname, "a.example.com", user)
        .await
        .unwrap()
        .id;
    let no_text: &[String] = &[];
    let mut connection = pool.acquire().await.unwrap();
    findings::upsert_definition(
        &mut connection,
        &NewDefinition {
            id: "vigil:xss",
            source: Source::Vigil,
            category: Category::Vulnerabilities,
            labels: no_text,
            title: "XSS",
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: Severity::High,
            scored: true,
            provisional: false,
            informational: false,
            cwe: no_text,
            cve: no_text,
            version: 1,
        },
    )
    .await
    .unwrap();
    let evidence = serde_json::json!({});
    let finding = findings::record_finding(
        &mut connection,
        project,
        &Observation {
            asset_id: asset,
            definition_id: "vigil:xss",
            location: "/",
            severity: Severity::High,
            confidence: Confidence::Likely,
            evidence: &evidence,
            run_id: None,
        },
    )
    .await
    .unwrap()
    .id;
    Lab {
        project,
        user,
        finding,
        asset,
    }
}

fn new_request(title: &str) -> NewRequest<'_> {
    NewRequest {
        title,
        owner: Owner::Nobody,
        due_date: None,
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_request_links_findings_and_audits_its_creation(pool: PgPool) {
    let lab = lab(&pool, "alpha").await;
    let id = remediation::create_request(
        &pool,
        lab.project,
        lab.user,
        &new_request("Fix XSS"),
        &[lab.finding, lab.finding],
    )
    .await
    .unwrap();
    let row = remediation::find_request(&pool, lab.project, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.status.as_str(), row.item_count, row.fixed_count),
        ("open", 1, 0)
    );
    assert!(!row.is_ready_to_verify() && !row.is_overdue);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'remediation_created' AND project_id = $1",
    )
    .bind(lab.project)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_and_assignees_of_another_project_are_refused(pool: PgPool) {
    let alpha = lab(&pool, "alpha").await;
    let beta = lab(&pool, "beta").await;
    // A finding of another project.
    let refused = remediation::create_request(
        &pool,
        alpha.project,
        alpha.user,
        &new_request("x"),
        &[beta.finding],
    )
    .await;
    assert!(matches!(refused, Err(DbError::Invalid)));
    // An empty selection.
    let empty =
        remediation::create_request(&pool, alpha.project, alpha.user, &new_request("x"), &[]).await;
    assert!(matches!(empty, Err(DbError::Invalid)));
    // An owner who is not a member of the project.
    let outsider = NewRequest {
        owner: Owner::Member(beta.user),
        ..new_request("x")
    };
    let refused = remediation::create_request(
        &pool,
        alpha.project,
        alpha.user,
        &outsider,
        &[alpha.finding],
    )
    .await;
    assert!(matches!(refused, Err(DbError::Invalid)));
    let none: i64 = sqlx::query_scalar("SELECT count(*) FROM remediation_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(none, 0, "nothing is left behind by a refused request");
    // A member is accepted; an owner name and a member together are not expressible.
    let member = user(&pool, "member").await;
    projects::set_member_role(&pool, alpha.project, member, Role::Standard)
        .await
        .unwrap();
    let accepted = NewRequest {
        owner: Owner::Member(member),
        due_date: Some("2030-01-31"),
        ..new_request("x")
    };
    let id = remediation::create_request(
        &pool,
        alpha.project,
        alpha.user,
        &accepted,
        &[alpha.finding],
    )
    .await
    .unwrap();
    let row = remediation::find_request(&pool, alpha.project, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.owner.as_str(), row.due_date.as_str()),
        ("member", "2030-01-31")
    );
    // Reading through another project's scope finds nothing.
    assert!(
        remediation::find_request(&pool, beta.project, id)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn status_moves_follow_the_transition_table_in_code_and_in_the_database(pool: PgPool) {
    let lab = lab(&pool, "alpha").await;
    let id = remediation::create_request(
        &pool,
        lab.project,
        lab.user,
        &new_request("x"),
        &[lab.finding],
    )
    .await
    .unwrap();
    let go = |status| remediation::change_status(&pool, lab.project, id, lab.user, status);
    assert_eq!(
        go(RequestStatus::Verified).await.unwrap(),
        Change::IllegalTransition
    );
    assert_eq!(go(RequestStatus::InProgress).await.unwrap(), Change::Done);
    assert_eq!(go(RequestStatus::Resolved).await.unwrap(), Change::Done);
    assert_eq!(go(RequestStatus::Verified).await.unwrap(), Change::Done);
    assert_eq!(
        go(RequestStatus::Open).await.unwrap(),
        Change::IllegalTransition
    );
    assert_eq!(
        remediation::change_status(&pool, lab.project + 1, id, lab.user, RequestStatus::Open)
            .await
            .unwrap(),
        Change::NotFound
    );
    // The trigger refuses an illegal move even when the code is bypassed.
    let bypass = sqlx::query("UPDATE remediation_requests SET status = 'open' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(bypass.is_err());
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'remediation_status' AND project_id = $1",
    )
    .bind(lab.project)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 3);
}

#[test]
fn the_code_table_matches_the_documented_moves() {
    use RequestStatus::*;
    for from in RequestStatus::ALL {
        for to in RequestStatus::ALL {
            let expected = matches!(
                (from, to),
                (Open, InProgress | Resolved | WontFix)
                    | (InProgress, Open | Resolved | WontFix)
                    | (Resolved, InProgress | Verified | WontFix)
                    | (WontFix, Open)
            );
            assert_eq!(from.can_move_to(to), expected, "{from:?} -> {to:?}");
        }
    }
    assert!(Verified.requires_admin() && WontFix.requires_admin() && !Resolved.requires_admin());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_request_is_ready_to_verify_when_every_finding_is_fixed_and_overdue_only_while_active(
    pool: PgPool,
) {
    let lab = lab(&pool, "alpha").await;
    let id = remediation::create_request(
        &pool,
        lab.project,
        lab.user,
        &NewRequest {
            due_date: Some("2000-01-01"),
            ..new_request("x")
        },
        &[lab.finding],
    )
    .await
    .unwrap();
    let row = remediation::find_request(&pool, lab.project, id)
        .await
        .unwrap()
        .unwrap();
    assert!(row.is_overdue && !row.is_ready_to_verify());
    sqlx::query("UPDATE findings SET status = 'fixed', fixed_at = now() WHERE id = $1")
        .bind(lab.finding)
        .execute(&pool)
        .await
        .unwrap();
    let row = remediation::find_request(&pool, lab.project, id)
        .await
        .unwrap()
        .unwrap();
    assert!(row.is_ready_to_verify());
    // The hint never changes the status by itself.
    assert_eq!(row.status, "open");
    remediation::change_status(&pool, lab.project, id, lab.user, RequestStatus::Resolved)
        .await
        .unwrap();
    let row = remediation::find_request(&pool, lab.project, id)
        .await
        .unwrap()
        .unwrap();
    assert!(!row.is_overdue, "a resolved request is not overdue");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn messages_are_bounded_and_scoped_to_the_project(pool: PgPool) {
    let lab = lab(&pool, "alpha").await;
    let other = self::lab(&pool, "beta").await;
    let id = remediation::create_request(
        &pool,
        lab.project,
        lab.user,
        &new_request("x"),
        &[lab.finding],
    )
    .await
    .unwrap();
    let said = remediation::add_message(&pool, lab.project, id, lab.user, " patched ").await;
    assert_eq!(said.unwrap(), Change::Done);
    let messages = remediation::list_messages(&pool, lab.project, id)
        .await
        .unwrap();
    assert_eq!(
        (messages[0].author.as_str(), messages[0].body.as_str()),
        ("alpha", "patched")
    );
    let too_long = "x".repeat(4001);
    assert!(matches!(
        remediation::add_message(&pool, lab.project, id, lab.user, &too_long).await,
        Err(DbError::Invalid)
    ));
    assert!(matches!(
        remediation::add_message(&pool, lab.project, id, lab.user, "  ").await,
        Err(DbError::Invalid)
    ));
    assert_eq!(
        remediation::add_message(&pool, other.project, id, lab.user, "hi")
            .await
            .unwrap(),
        Change::NotFound
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_note_has_exactly_one_parent_in_its_own_project(pool: PgPool) {
    let lab = lab(&pool, "alpha").await;
    let other = self::lab(&pool, "beta").await;
    remediation::add_note(
        &pool,
        lab.project,
        lab.user,
        NoteTarget::Finding(lab.finding),
        "seen",
    )
    .await
    .unwrap();
    remediation::add_note(
        &pool,
        lab.project,
        lab.user,
        NoteTarget::Asset(lab.asset),
        "prod",
    )
    .await
    .unwrap();
    let notes = remediation::list_notes(&pool, lab.project, NoteTarget::Finding(lab.finding))
        .await
        .unwrap();
    assert_eq!(notes.len(), 1);
    assert!(
        remediation::list_notes(&pool, lab.project, NoteTarget::Request(lab.finding))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        remediation::add_note(
            &pool,
            lab.project,
            lab.user,
            NoteTarget::Finding(other.finding),
            "x"
        )
        .await,
        Err(DbError::Invalid)
    ));
    // The CHECK refuses zero parents and two parents even for a direct insert.
    for (finding, asset) in [(None, None), (Some(lab.finding), Some(lab.asset))] {
        let direct = sqlx::query(
            "INSERT INTO notes (project_id, body, finding_id, asset_id) VALUES ($1, 'x', $2, $3)",
        )
        .bind(lab.project)
        .bind(finding)
        .bind(asset)
        .execute(&pool)
        .await;
        assert!(direct.is_err());
    }
}

async fn observe(
    pool: &PgPool,
    lab: &Lab,
    definition: &str,
    severity: Severity,
    location: &str,
) -> findings::RecordedFinding {
    let no_text: &[String] = &[];
    let mut connection = pool.acquire().await.unwrap();
    findings::upsert_definition(
        &mut connection,
        &NewDefinition {
            id: definition,
            source: Source::Vigil,
            category: Category::Vulnerabilities,
            labels: no_text,
            title: definition,
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: severity,
            scored: true,
            provisional: false,
            informational: false,
            cwe: no_text,
            cve: no_text,
            version: 1,
        },
    )
    .await
    .unwrap();
    let evidence = serde_json::json!({});
    let recorded = findings::record_finding(
        &mut connection,
        lab.project,
        &Observation {
            asset_id: lab.asset,
            definition_id: definition,
            location,
            severity,
            confidence: Confidence::Likely,
            evidence: &evidence,
            run_id: None,
        },
    )
    .await
    .unwrap();
    if recorded.change != findings::FindingChange::Seen {
        remediation_rules::apply_rules(&mut connection, lab.project, &[recorded.id])
            .await
            .unwrap();
    }
    recorded
}

fn rule<'a>(name: &'a str, pattern: Option<&'a str>) -> NewRule<'a> {
    NewRule {
        name,
        definition_pattern: pattern,
        min_severity: None,
        category: None,
        tag_id: None,
        priority: Priority::High,
    }
}

/// The findings in each request, oldest request first.
async fn grouped(pool: &PgPool, project: i64) -> Vec<(String, Vec<i64>)> {
    sqlx::query_as(
        "SELECT r.title, array_agg(i.finding_id ORDER BY i.finding_id) FROM remediation_requests r
         JOIN remediation_items i ON i.request_id = r.id WHERE r.project_id = $1 GROUP BY r.id ORDER BY r.id",
    )
    .bind(project)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_rule_groups_new_and_reopened_findings_and_never_changes_a_status(pool: PgPool) {
    let lab = lab(&pool, "alpha").await;
    let id = remediation_rules::create_rule(
        &pool,
        lab.project,
        lab.user,
        &rule("TLS", Some("vigil:tls_*")),
    )
    .await
    .unwrap();
    let first = observe(&pool, &lab, "vigil:tls_old", Severity::Low, "a").await;
    let second = observe(&pool, &lab, "vigil:tls_weak", Severity::High, "b").await;
    // `_` is literal, and a seen-again finding is not added twice.
    observe(&pool, &lab, "vigil:tlsXold", Severity::High, "c").await;
    observe(&pool, &lab, "vigil:tls_old", Severity::Low, "a").await;
    assert_eq!(
        grouped(&pool, lab.project).await,
        vec![("TLS".to_owned(), vec![first.id, second.id])]
    );
    let request = remediation_rules::list_rules(&pool, lab.project)
        .await
        .unwrap()[0]
        .request_id
        .unwrap();
    let row = remediation::find_request(&pool, lab.project, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.status.as_str(), row.priority.as_str()),
        ("open", "high")
    );

    // Once a person has closed the request, the next match starts a new one and the old one is left alone.
    remediation::change_status(
        &pool,
        lab.project,
        request,
        lab.user,
        RequestStatus::Resolved,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE findings SET status = 'fixed', fixed_at = now() WHERE id = $1")
        .bind(first.id)
        .execute(&pool)
        .await
        .unwrap();
    observe(&pool, &lab, "vigil:tls_old", Severity::Low, "a").await;
    assert_eq!(
        grouped(&pool, lab.project).await,
        vec![
            ("TLS".to_owned(), vec![first.id, second.id]),
            ("TLS".to_owned(), vec![first.id]),
        ]
    );
    let row = remediation::find_request(&pool, lab.project, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, "resolved");

    // A disabled or deleted rule groups nothing; its requests stay.
    assert!(
        remediation_rules::toggle_rule(&pool, lab.project, id, lab.user)
            .await
            .unwrap()
    );
    observe(&pool, &lab, "vigil:tls_new", Severity::High, "d").await;
    assert_eq!(grouped(&pool, lab.project).await.len(), 2);
    assert!(
        remediation_rules::delete_rule(&pool, lab.project, id, lab.user)
            .await
            .unwrap()
    );
    assert_eq!(grouped(&pool, lab.project).await.len(), 2);
    let grouped_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'remediation_auto_grouped'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(grouped_events, 3);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_criterion_of_a_rule_has_to_hold_and_waived_findings_are_left_out(pool: PgPool) {
    let other = lab(&pool, "beta").await;
    let lab = lab(&pool, "alpha").await;
    let tag = tags::create(&pool, lab.project, "prod", None)
        .await
        .unwrap()
        .tag
        .id;
    let foreign = tags::create(&pool, other.project, "prod", None)
        .await
        .unwrap()
        .tag
        .id;
    let mut new = rule("Prod", None);
    assert!(matches!(
        remediation_rules::create_rule(&pool, lab.project, lab.user, &new).await,
        Err(DbError::Invalid)
    ));
    new.tag_id = Some(foreign);
    assert!(matches!(
        remediation_rules::create_rule(&pool, lab.project, lab.user, &new).await,
        Err(DbError::Invalid)
    ));
    new.tag_id = Some(tag);
    new.min_severity = Some(Severity::High);
    new.category = Some(Category::Vulnerabilities);
    remediation_rules::create_rule(&pool, lab.project, lab.user, &new)
        .await
        .unwrap();

    observe(&pool, &lab, "vigil:untagged", Severity::High, "a").await;
    tags::assign(&pool, lab.project, lab.asset, tag, Some(lab.user))
        .await
        .unwrap();
    observe(&pool, &lab, "vigil:low", Severity::Medium, "a").await;
    observe(&pool, &other, "vigil:elsewhere", Severity::High, "a").await;
    sqlx::query(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, justification, requested_by, approved_at)
         VALUES ($1, 'accepted_risk', 'definition_all_assets', 'vigil:xss', 'known', $2, now())",
    )
    .bind(lab.project)
    .bind(lab.user)
    .execute(&pool)
    .await
    .unwrap();
    observe(&pool, &lab, "vigil:xss", Severity::High, "waived").await;
    assert!(grouped(&pool, lab.project).await.is_empty());

    let matching = observe(&pool, &lab, "vigil:rce", Severity::Critical, "a").await;
    assert_eq!(
        grouped(&pool, lab.project).await,
        vec![("Prod".to_owned(), vec![matching.id])]
    );
    assert!(grouped(&pool, other.project).await.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_are_added_and_removed_by_hand_unless_the_request_is_closed(pool: PgPool) {
    let other = lab(&pool, "beta").await;
    let lab = lab(&pool, "alpha").await;
    let request = remediation::create_request(
        &pool,
        lab.project,
        lab.user,
        &NewRequest {
            title: "Manual",
            owner: Owner::Nobody,
            due_date: None,
        },
        &[lab.finding],
    )
    .await
    .unwrap();
    let extra = observe(&pool, &lab, "vigil:extra", Severity::Low, "e")
        .await
        .id;
    let set = |finding, is_member| {
        remediation::set_item(&pool, lab.project, request, finding, lab.user, is_member)
    };
    assert_eq!(
        set(other.finding, true).await.unwrap(),
        ItemChange::NoSuchFinding
    );
    assert_eq!(set(extra, true).await.unwrap(), ItemChange::Done);
    assert_eq!(set(extra, true).await.unwrap(), ItemChange::AlreadyThere);
    assert_eq!(set(extra, false).await.unwrap(), ItemChange::Done);
    assert_eq!(set(extra, false).await.unwrap(), ItemChange::NoSuchFinding);
    assert_eq!(
        remediation::set_item(&pool, other.project, request, extra, other.user, true)
            .await
            .unwrap(),
        ItemChange::NotFound
    );
    remediation::change_status(
        &pool,
        lab.project,
        request,
        lab.user,
        RequestStatus::Resolved,
    )
    .await
    .unwrap();
    assert_eq!(set(extra, true).await.unwrap(), ItemChange::Closed);
    assert_eq!(set(lab.finding, false).await.unwrap(), ItemChange::Closed);
    remediation::change_status(
        &pool,
        lab.project,
        request,
        lab.user,
        RequestStatus::WontFix,
    )
    .await
    .unwrap();
    assert_eq!(set(extra, true).await.unwrap(), ItemChange::Closed);
}
