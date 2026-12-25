//! Authorization: the access matrix over actor x route x method, the router walk, and the 404 rule.

mod access_rows;
mod support;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{Method, StatusCode};
use limes_core::role::Role;
use limes_web::Policy;
use sqlx::PgPool;
use support::*;

/// One request of the matrix. `template` is the registered path; `path` has its parameters filled in.
struct Spec {
    method: &'static str,
    template: &'static str,
    path: String,
    fields: Vec<(&'static str, String)>,
}

#[derive(Clone, Copy, Debug)]
enum Actor {
    Anonymous,
    ReadOnly,
    Standard,
    Admin,
    GlobalAdmin,
    /// The global auditor role, member of no project.
    Auditor,
    /// Admin of another project, member of nothing in `alpha`.
    OtherProjectAdmin,
}

const ACTORS: [Actor; 7] = [
    Actor::Anonymous,
    Actor::ReadOnly,
    Actor::Standard,
    Actor::Admin,
    Actor::GlobalAdmin,
    Actor::Auditor,
    Actor::OtherProjectAdmin,
];

impl Actor {
    fn role_in_alpha(self) -> Option<Role> {
        match self {
            Actor::ReadOnly => Some(Role::ReadOnly),
            Actor::Standard => Some(Role::Standard),
            Actor::Admin => Some(Role::Admin),
            Actor::Anonymous | Actor::GlobalAdmin | Actor::Auditor | Actor::OtherProjectAdmin => {
                None
            }
        }
    }

    fn is_global_admin(self) -> bool {
        matches!(self, Actor::GlobalAdmin)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Allowed,
    NotSignedIn,
    NotFound,
    Forbidden,
}

/// What the plan says must happen, derived from the route's policy and `Role::allows`, not from the handlers.
fn expected(policy: Policy, actor: Actor, method: &str) -> Outcome {
    match policy {
        Policy::Public => Outcome::Allowed,
        // An anonymous browser has no session, so an unsafe request is refused by CSRF before the policy runs.
        _ if matches!(actor, Actor::Anonymous) && method != "GET" => Outcome::Forbidden,
        _ if matches!(actor, Actor::Anonymous) => Outcome::NotSignedIn,
        Policy::Authenticated => Outcome::Allowed,
        Policy::GlobalAdmin if actor.is_global_admin() => Outcome::Allowed,
        Policy::GlobalAdmin => Outcome::Forbidden,
        Policy::InstanceRead if actor.is_global_admin() || matches!(actor, Actor::Auditor) => {
            Outcome::Allowed
        }
        Policy::InstanceRead => Outcome::Forbidden,
        Policy::ProjectRole(_) if actor.is_global_admin() => Outcome::Allowed,
        Policy::ProjectRole(required) => match actor.role_in_alpha() {
            Some(role) if role.allows(required) => Outcome::Allowed,
            Some(_) => Outcome::Forbidden,
            None => Outcome::NotFound,
        },
    }
}

fn classify(status: StatusCode, location: Option<&str>) -> Outcome {
    match status {
        StatusCode::UNAUTHORIZED => Outcome::NotSignedIn,
        StatusCode::SEE_OTHER if location.is_some_and(|l| l.starts_with("/login?next=")) => {
            Outcome::NotSignedIn
        }
        StatusCode::NOT_FOUND => Outcome::NotFound,
        StatusCode::FORBIDDEN => Outcome::Forbidden,
        _ => Outcome::Allowed,
    }
}

#[derive(Clone, Copy)]
struct AlertIds {
    integration: i64,
    rule: i64,
    notification: i64,
    report: i64,
    schedule: i64,
    identity_header: i64,
    waiver: i64,
}

#[derive(Clone, Copy)]
struct ZoneIds {
    zone: i64,
    network: i64,
    worker: i64,
    enrolment: i64,
}

struct Fixture {
    alerts: AlertIds,
    app: TestApp,
    /// One browser that opened the login page; the page is rate limited per address, so the matrix reuses it.
    anonymous: Client,
    users: [i64; 6],
    target_id: i64,
    worker_id: i64,
    zone: ZoneIds,
    ids: ProjectIds,
    /// The ids of `alpha` and `beta`.
    projects: [i64; 2],
    screenshot_id: i64,
}

async fn fixture(pool: PgPool) -> Fixture {
    let reader = user_without_password(&pool, "reader", false).await;
    let standard = user_without_password(&pool, "standard", false).await;
    let admin = user_without_password(&pool, "admin", false).await;
    let global = user_without_password(&pool, "global", true).await;
    let other = user_without_password(&pool, "other", false).await;
    let target = user_without_password(&pool, "target", false).await;
    user_without_password(&pool, "newbie", false).await;
    let auditor = user_without_password(&pool, "auditor", false).await;
    sqlx::query("UPDATE users SET global_role = 'auditor' WHERE id = $1")
        .bind(auditor)
        .execute(&pool)
        .await
        .unwrap();
    let worker = limes_db::scans::register_worker(&pool, "w1", &["scan".into()], 1, "0.1.0")
        .await
        .unwrap();
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    member(&pool, alpha, reader, Role::ReadOnly).await;
    member(&pool, alpha, standard, Role::Standard).await;
    member(&pool, alpha, target, Role::Standard).await;
    let beta = project(&pool, "beta", "Beta", other).await;
    let ids = ProjectIds {
        alpha: seed_project(&pool, alpha, admin).await,
        beta: seed_project(&pool, beta, other).await,
    };
    let alerts = seed_alerts(&pool, alpha, admin).await;
    // Both projects are in one portfolio, so every member of either sees it. The auditor is a member of neither.
    assert!(
        limes_db::subsidiaries::create(&pool, alpha, "Unit", admin)
            .await
            .unwrap()
    );
    let vendor = limes_db::vendors::VendorFields {
        name: "Seeded vendor".into(),
        tier: "low".into(),
        ..Default::default()
    };
    limes_db::vendors::save(
        &pool,
        alpha,
        None,
        &vendor,
        &["seeded.example".into()],
        admin,
        true,
    )
    .await
    .unwrap();
    limes_db::vendors::create_questionnaire(&pool, alpha, 1, "", None, admin)
        .await
        .unwrap();
    let portfolio = limes_db::portfolios::create(&pool, "Group", global)
        .await
        .unwrap()
        .unwrap();
    for project_id in [alpha, beta] {
        limes_db::portfolios::add_project(&pool, portfolio, project_id, global)
            .await
            .unwrap();
    }
    let screenshot_id: i64 = sqlx::query_scalar(
        "INSERT INTO screenshots (project_id, asset_id, service, png, width, height, captured_at)
         VALUES ($1, $2, 'https:443', '\\x89504e47', 1, 1, now()) RETURNING id",
    )
    .bind(alpha)
    .bind(ids.alpha.root)
    .fetch_one(&pool)
    .await
    .unwrap();
    let zone = seed_zone(&pool, alpha, global).await;
    let app = app(pool);
    let anonymous = app.anonymous().await;
    Fixture {
        zone,
        alerts,
        app,
        anonymous,
        users: [reader, standard, admin, global, other, auditor],
        worker_id: worker,
        target_id: target,
        ids,
        projects: [alpha, beta],
        screenshot_id,
    }
}

async fn seed_zone(pool: &PgPool, project: i64, user: i64) -> ZoneIds {
    use limes_db::zones;
    let mut connection = pool.acquire().await.unwrap();
    let zone = zones::create_zone(&mut connection, project, "Lyon", user)
        .await
        .unwrap()
        .id;
    zones::approve_network(&mut connection, project, zone, "10.7.0.0/24", 30, user)
        .await
        .unwrap();
    let token = limes_crypto::new_enrolment_token().unwrap();
    zones::create_enrolment(&mut connection, zone, "box", &token, user)
        .await
        .unwrap();
    let credential = limes_crypto::new_worker_token().unwrap();
    let enrolled = zones::enrol(&mut connection, &token.token, &credential, "0.1.0")
        .await
        .unwrap()
        .enrolled()
        .unwrap();
    let open = limes_crypto::new_enrolment_token().unwrap();
    zones::create_enrolment(&mut connection, zone, "spare", &open, user)
        .await
        .unwrap();
    let enrolment = zones::list_open_enrolments(pool, project).await.unwrap()[0].id;
    let network = zones::list_networks(pool, project).await.unwrap()[0].id;
    ZoneIds {
        zone,
        network,
        worker: enrolled.worker_id,
        enrolment,
    }
}

async fn seed_alerts(pool: &PgPool, project: i64, user: i64) -> AlertIds {
    use limes_db::alerts::{self, IntegrationKind, NewRule};
    let mut connection = pool.acquire().await.unwrap();
    let integration = alerts::create_integration(
        &mut connection,
        project,
        IntegrationKind::Email,
        "mail",
        &serde_json::json!({"recipients": ["ops@example.com"]}),
        user,
    )
    .await
    .unwrap();
    drop(connection);
    let none: Vec<String> = vec![];
    let rule = alerts::create_rule(
        pool,
        project,
        &NewRule {
            name: "in-app",
            min_severity: 0,
            event_kinds: &none,
            integration_id: None,
            digest_mode: "immediate",
        },
        user,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, 'Seeded')")
        .bind(project)
        .execute(pool)
        .await
        .unwrap();
    let notification: i64 =
        sqlx::query_scalar("SELECT id FROM in_app_notifications WHERE project_id = $1")
            .bind(project)
            .fetch_one(pool)
            .await
            .unwrap();
    let (report, _) = limes_db::reports::generate(pool, project, "day:2026-01-01", Some(user))
        .await
        .unwrap();
    let schedule = limes_db::reports::upsert_schedule(pool, project, "monthly", Some(integration))
        .await
        .unwrap();
    let identity_header = {
        let mut connection = pool.acquire().await.unwrap();
        let id = limes_db::scan_identity::reserve_header_id(&mut *connection)
            .await
            .unwrap();
        limes_db::scan_identity::put_header(
            &mut connection,
            project,
            None,
            id,
            "X-Seed",
            limes_db::scan_identity::StoredValue::Plain("seed"),
            user,
        )
        .await
        .unwrap();
        id
    };
    // A pending waiver changes no finding's status, so the other rows of the matrix are unaffected.
    let waiver: i64 = sqlx::query_scalar(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, justification, requested_by)
         SELECT f.project_id, 'accepted_risk', 'definition_all_assets', f.definition_id, 'matrix', $2
         FROM findings f WHERE f.project_id = $1 LIMIT 1
         RETURNING id",
    )
    .bind(project)
    .bind(user)
    .fetch_one(pool)
    .await
    .unwrap();
    AlertIds {
        waiver,
        integration,
        rule,
        notification,
        report,
        schedule,
        identity_header,
    }
}

impl Fixture {
    async fn client(&self, actor: Actor) -> Client {
        match actor {
            Actor::Anonymous => self.anonymous.clone(),
            Actor::ReadOnly => self.app.signed_in(self.users[0]).await,
            Actor::Standard => self.app.signed_in(self.users[1]).await,
            Actor::Admin => self.app.signed_in(self.users[2]).await,
            Actor::GlobalAdmin => self.app.signed_in(self.users[3]).await,
            Actor::OtherProjectAdmin => self.app.signed_in(self.users[4]).await,
            Actor::Auditor => self.app.signed_in(self.users[5]).await,
        }
    }

    /// A row for a route of project `alpha`, with the path parameters filled in from the fixture.
    fn alpha(
        &self,
        method: &'static str,
        template: &'static str,
        fields: Vec<(&'static str, String)>,
    ) -> Spec {
        let ids = self.ids.alpha;
        let alert_ids = self.alerts;
        let path = template
            .replace("{slug}", "alpha")
            .replace("{user_id}", &self.target_id.to_string())
            .replace("{target_id}", &ids.root.to_string())
            .replace("{asset_id}", &ids.candidate.to_string())
            .replace("{tag_id}", "1")
            .replace("{run_id}", &ids.run.to_string())
            .replace("{finding_id}", &ids.finding.to_string())
            .replace("{request_id}", &ids.request.to_string())
            .replace("{integration_id}", &alert_ids.integration.to_string())
            .replace("{waiver_id}", &alert_ids.waiver.to_string())
            .replace("{rule_id}", &alert_ids.rule.to_string())
            .replace("{notification_id}", &alert_ids.notification.to_string())
            .replace("{report_id}", &alert_ids.report.to_string())
            .replace("{schedule_id}", &alert_ids.schedule.to_string())
            .replace("{header_id}", &alert_ids.identity_header.to_string())
            .replace("{subsidiary_id}", "1")
            .replace("{portfolio_id}", "1")
            .replace("{project_id}", &self.projects[1].to_string())
            .replace("{exclusion_id}", "1")
            .replace("{vendor_id}", "1")
            .replace("{questionnaire_id}", "1")
            .replace("{lookalike_id}", "1")
            .replace("{zone_id}", &self.zone.zone.to_string())
            .replace("{network_id}", &self.zone.network.to_string())
            .replace("{enrolment_id}", &self.zone.enrolment.to_string())
            .replace("{remote_worker_id}", &self.zone.worker.to_string())
            .replace("{remediation_rule_id}", "1");
        Spec {
            method,
            template,
            path,
            fields,
        }
    }

    /// Every route of the application with a valid request for it. Removal comes last because it is destructive.
    fn specs(&self) -> Vec<Spec> {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let ids = self.ids.alpha;
        let [alpha_id, _] = self.projects;
        let spec = |method, template, path: String, fields: Vec<(&'static str, String)>| Spec {
            method,
            template,
            path,
            fields,
        };
        let plain =
            |method, template: &'static str| spec(method, template, template.to_owned(), vec![]);
        let alpha = |method, template: &'static str, fields| self.alpha(method, template, fields);
        let older = vec![
            plain("GET", "/healthz"),
            plain("GET", "/login"),
            spec(
                "POST",
                "/login",
                "/login".into(),
                vec![("username", "nobody".into()), ("password", "x".into())],
            ),
            plain("GET", "/login/code"),
            spec(
                "POST",
                "/login/code",
                "/login/code".into(),
                vec![("code", "x".into())],
            ),
            plain("GET", "/login/oidc"),
            plain("GET", "/login/oidc/callback"),
            plain("GET", "/settings/tokens"),
            plain("GET", "/settings/account"),
            spec(
                "POST",
                "/settings/account/password",
                "/settings/account/password".into(),
                vec![
                    ("current", "x".into()),
                    ("password", "x".into()),
                    ("repeat", "x".into()),
                ],
            ),
            plain("POST", "/settings/account/sessions/end"),
            spec(
                "POST",
                "/settings/account/totp/start",
                "/settings/account/totp/start".into(),
                vec![("password", "x".into())],
            ),
            spec(
                "POST",
                "/settings/account/totp/confirm",
                "/settings/account/totp/confirm".into(),
                vec![("code", "x".into())],
            ),
            spec(
                "POST",
                "/settings/account/totp/codes",
                "/settings/account/totp/codes".into(),
                vec![("code", "x".into())],
            ),
            spec(
                "POST",
                "/settings/account/totp/disable",
                "/settings/account/totp/disable".into(),
                vec![("code", "x".into())],
            ),
            spec(
                "POST",
                "/settings/tokens",
                "/settings/tokens".into(),
                vec![
                    ("name", "matrix".into()),
                    ("scope", "read".into()),
                    ("lifetime_days", "30".into()),
                ],
            ),
            spec(
                "POST",
                "/settings/tokens/{token_id}/revoke",
                "/settings/tokens/1/revoke".into(),
                vec![],
            ),
            plain("GET", "/static/{file}").with_path("/static/app.css"),
            plain("GET", "/"),
            spec(
                "POST",
                "/projects",
                "/projects".into(),
                vec![
                    ("name", "Matrix".into()),
                    (
                        "slug",
                        format!("matrix-{}", COUNTER.fetch_add(1, Ordering::SeqCst)),
                    ),
                ],
            ),
            plain("GET", "/account/link"),
            spec(
                "POST",
                "/account/link",
                "/account/link".into(),
                vec![
                    ("code", "x".into()),
                    ("password", "x".into()),
                    ("repeat", "x".into()),
                ],
            ),
            plain("GET", "/admin/users"),
            spec(
                "POST",
                "/admin/users",
                "/admin/users".into(),
                vec![
                    ("username", "matrix".into()),
                    ("email", String::new()),
                    ("role", "user".into()),
                ],
            ),
            alpha(
                "POST",
                "/admin/users/{user_id}/role",
                vec![("role", "auditor".into())],
            ),
            alpha("POST", "/admin/users/{user_id}/disable", vec![]),
            alpha("POST", "/admin/users/{user_id}/enable", vec![]),
            alpha("POST", "/admin/users/{user_id}/link", vec![]),
            alpha("POST", "/admin/users/{user_id}/sessions/end", vec![]),
            alpha("POST", "/admin/users/{user_id}/totp/reset", vec![]),
            plain("GET", "/admin/system"),
            plain("GET", "/admin/workers"),
            spec(
                "GET",
                "/admin/workers/{worker_id}",
                format!("/admin/workers/{}", self.worker_id),
                vec![],
            ),
            plain("GET", "/admin/tools"),
            plain("GET", "/admin/sso"),
            plain("POST", "/admin/sso"),
            plain("POST", "/admin/sso/discover"),
            plain("POST", "/admin/sso/remove"),
            spec(
                "POST",
                "/admin/system/jobs/{job_id}/retry",
                "/admin/system/jobs/1/retry".into(),
                vec![],
            ),
            plain("GET", "/admin/audit"),
            plain("GET", "/admin/audit.csv"),
            plain("GET", "/admin/audit.ndjson"),
            plain("GET", "/admin/siem"),
            plain("POST", "/admin/siem"),
            plain("POST", "/admin/siem/remove"),
            spec(
                "GET",
                "/admin/audit/{event_id}",
                "/admin/audit/1".into(),
                vec![],
            ),
            alpha("GET", "/projects/{slug}/audit", vec![]),
            spec(
                "GET",
                "/projects/{slug}/audit/{event_id}",
                "/projects/alpha/audit/1".into(),
                vec![],
            ),
            alpha("GET", "/projects/{slug}/audit.csv", vec![]),
            alpha("GET", "/projects/{slug}", vec![]),
            alpha("GET", "/projects/{slug}/members", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/members",
                vec![("username", "newbie".into()), ("role", "read_only".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/members/{user_id}/role",
                vec![("role", "standard".into())],
            ),
            alpha("GET", "/projects/{slug}/attack-paths", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/tags",
                vec![("name", "matrix-tag".into())],
            ),
            alpha("POST", "/projects/{slug}/assets/{asset_id}/tags", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/assets/{asset_id}/tags/{tag_id}/remove",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/assets", vec![]),
            alpha("GET", "/projects/{slug}/assets/services", vec![]),
            alpha("GET", "/projects/{slug}/assets/services.csv", vec![]),
            alpha("GET", "/projects/{slug}/assets/waf", vec![]),
            alpha("GET", "/projects/{slug}/assets/waf.csv", vec![]),
            alpha("POST", "/projects/{slug}/assets/waf/audit", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/assets/waf/audit-switch",
                vec![("enabled", "off".into())],
            ),
            alpha("GET", "/projects/{slug}/assets/ports", vec![]),
            alpha("GET", "/projects/{slug}/assets/ports.csv", vec![]),
            alpha("GET", "/projects/{slug}/assets/technologies", vec![]),
            alpha("GET", "/projects/{slug}/assets/technologies.csv", vec![]),
            alpha("GET", "/projects/{slug}/assets/certificates", vec![]),
            alpha("GET", "/projects/{slug}/assets/certificates.csv", vec![]),
            alpha("GET", "/projects/{slug}/assets/ips", vec![]),
            alpha("GET", "/projects/{slug}/assets/ips.csv", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/assets",
                vec![
                    ("kind", "hostname".into()),
                    ("value", "new.example.com".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/assets/bulk",
                vec![
                    ("kind", "auto".into()),
                    ("values", "bulk.example.com".into()),
                ],
            ),
            alpha("GET", "/projects/{slug}/changes", vec![]),
            alpha("GET", "/projects/{slug}/targets", vec![]),
            alpha("GET", "/projects/{slug}/targets/{target_id}", vec![]),
            alpha("GET", "/projects/{slug}/search", vec![]),
            alpha("GET", "/projects/{slug}/subsidiaries", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/subsidiaries",
                vec![("name", "Matrix unit".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/targets/{target_id}/subsidiary",
                vec![("subsidiary_id", String::new())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/subsidiaries/{subsidiary_id}/delete",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/vendors", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/vendors",
                vec![
                    ("name", "Matrix vendor".into()),
                    ("domains", "vendor.example".into()),
                    ("tier", "low".into()),
                ],
            ),
            alpha("GET", "/projects/{slug}/vendors.csv", vec![]),
            alpha("POST", "/projects/{slug}/vendors/settings", vec![]),
            alpha("GET", "/projects/{slug}/vendors/{vendor_id}", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/vendors/{vendor_id}",
                vec![
                    ("name", "Seeded vendor".into()),
                    ("domains", "seeded.example".into()),
                    ("tier", "low".into()),
                ],
            ),
            alpha("POST", "/projects/{slug}/vendors/{vendor_id}/check", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/vendors/{vendor_id}/questionnaires",
                vec![],
            ),
            alpha(
                "GET",
                "/projects/{slug}/vendors/{vendor_id}/questionnaires/{questionnaire_id}",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/vendors/{vendor_id}/questionnaires/{questionnaire_id}",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/vendors/{vendor_id}/delete",
                vec![],
            ),
            plain("GET", "/portfolios"),
            spec(
                "POST",
                "/portfolios",
                "/portfolios".into(),
                vec![("name", "Matrix group".into())],
            ),
            alpha("GET", "/portfolios/{portfolio_id}", vec![]),
            alpha(
                "POST",
                "/portfolios/{portfolio_id}/projects",
                vec![("project_id", alpha_id.to_string())],
            ),
            alpha(
                "POST",
                "/portfolios/{portfolio_id}/projects/{project_id}/remove",
                vec![],
            ),
            alpha("POST", "/portfolios/{portfolio_id}/delete", vec![]),
            spec(
                "GET",
                "/projects/{slug}/screenshots/{screenshot_id}",
                format!("/projects/alpha/screenshots/{}", self.screenshot_id),
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/settings/screenshots",
                vec![("enabled", "yes".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/settings/oob",
                vec![("url", "https://oob.example.com".into())],
            ),
            alpha("GET", "/projects/{slug}/assets/{asset_id}", vec![]),
            alpha("POST", "/projects/{slug}/assets/{asset_id}/accept", vec![]),
            alpha("POST", "/projects/{slug}/assets/{asset_id}/reject", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/assets/{asset_id}/active-testing",
                vec![("action", "revoke".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/assets/{asset_id}/cadence",
                vec![("tier", "standard".into()), ("mode", "asm".into())],
            ),
            alpha("GET", "/projects/{slug}/review", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/review",
                vec![
                    ("asset_id", ids.candidate.to_string()),
                    ("decision", "accept".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/review/auto-approval",
                vec![("enabled", "off".into())],
            ),
            alpha("GET", "/projects/{slug}/scans", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/scans",
                vec![("asset_id", ids.root.to_string()), ("mode", "asm".into())],
            ),
            alpha("GET", "/projects/{slug}/scans/{run_id}", vec![]),
            alpha("GET", "/projects/{slug}/scans/{run_id}/status", vec![]),
            alpha("POST", "/projects/{slug}/scans/{run_id}/stop", vec![]),
            alpha("POST", "/projects/{slug}/scans/{run_id}/retry", vec![]),
            alpha("GET", "/projects/{slug}/findings", vec![]),
            alpha("GET", "/projects/{slug}/findings/{finding_id}", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/findings/{finding_id}/waive",
                vec![
                    ("kind", "accepted_risk".into()),
                    ("justification", "known and tracked".into()),
                    ("expires_days", "30".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/findings/waive",
                vec![
                    ("finding_id", ids.finding.to_string()),
                    ("kind", "accepted_risk".into()),
                    ("justification", "known and tracked".into()),
                    ("expires_days", "30".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/findings/{finding_id}/reopen",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/findings/{finding_id}/claim-fix",
                vec![("note", "patched and redeployed".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/findings/{finding_id}/resolve",
                vec![("note", "checked by hand".into())],
            ),
            spec(
                "GET",
                "/projects/{slug}/assets/{asset_id}/findings/new",
                format!("/projects/alpha/assets/{}/findings/new", ids.root),
                vec![],
            ),
            spec(
                "POST",
                "/projects/{slug}/assets/{asset_id}/findings",
                format!("/projects/alpha/assets/{}/findings", ids.root),
                vec![
                    ("name", "Found by hand".into()),
                    ("severity", "low".into()),
                    ("description", String::new()),
                    ("remediation", String::new()),
                    ("location", String::new()),
                    ("cve", String::new()),
                    ("cwe", String::new()),
                    ("references", String::new()),
                    ("request", String::new()),
                    ("response", String::new()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/findings/{finding_id}/accept-page",
                vec![("seen", "1".into())],
            ),
            alpha("GET", "/projects/{slug}/monitoring", vec![]),
            spec(
                "POST",
                "/projects/{slug}/monitoring/{asset_id}",
                format!("/projects/alpha/monitoring/{}", ids.root),
                vec![("enabled", "on".into())],
            ),
            alpha("GET", "/projects/{slug}/issues", vec![]),
            alpha("GET", "/projects/{slug}/vulnerabilities", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/findings/issues/waive",
                vec![
                    ("definition_id", "vigil:xss".into()),
                    ("kind", "accepted_risk".into()),
                    ("justification", "known and tracked".into()),
                    ("expires_days", "30".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/findings/{finding_id}/notes",
                vec![("body", "looked at it".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/assets/{asset_id}/notes",
                vec![("body", "a note".into())],
            ),
            alpha("GET", "/projects/{slug}/remediation", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/remediation",
                vec![
                    ("title", "Fix it".into()),
                    ("finding_id", ids.finding.to_string()),
                ],
            ),
            alpha("GET", "/projects/{slug}/remediation/{request_id}", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/notes",
                vec![("body", "a request note".into())],
            ),
            alpha("GET", "/projects/{slug}/findings/issues", vec![]),
            alpha("GET", "/projects/{slug}/findings/cves", vec![]),
            alpha("GET", "/projects/{slug}/findings/waivers", vec![]),
            alpha(
                "GET",
                "/projects/{slug}/findings/waivers/{waiver_id}",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/waivers", vec![]),
            alpha("GET", "/projects/{slug}/waivers/{waiver_id}", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/findings/waivers/{waiver_id}/notes",
                vec![("body", "a waiver note".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/messages",
                vec![("body", "working on it".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/status",
                vec![("status", "in_progress".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/owner",
                vec![("due_date", "2031-01-31".into())],
            ),
            alpha("GET", "/projects/{slug}/integrations", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/integrations",
                vec![
                    ("kind", "webhook".into()),
                    ("name", "matrix hook".into()),
                    ("url", "https://hooks.example.com/in".into()),
                ],
            ),
            alpha(
                "GET",
                "/projects/{slug}/integrations/{integration_id}/edit",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/integrations/{integration_id}/edit",
                vec![
                    ("kind", "email".into()),
                    ("name", "mail".into()),
                    ("recipients", "ops@example.com".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/integrations/{integration_id}/test",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/scan-identity", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/scan-identity",
                vec![("user_agent", "limes-matrix".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/scan-identity/headers",
                vec![
                    ("name", "X-Matrix".into()),
                    ("kind", "plain".into()),
                    ("value", "matrix".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/scan-identity/headers/{header_id}/delete",
                vec![],
            ),
            spec(
                "GET",
                "/projects/{slug}/scan-identity/override",
                format!(
                    "/projects/alpha/scan-identity/override?asset_id={}",
                    ids.candidate
                ),
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/scan-identity/override/headers",
                vec![
                    ("asset_id", ids.candidate.to_string()),
                    ("name", "X-Override".into()),
                    ("kind", "plain".into()),
                    ("value", "override".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/scan-identity/override/headers/{header_id}/delete",
                vec![("asset_id", ids.candidate.to_string())],
            ),
            alpha("GET", "/projects/{slug}/remediation-rules", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/remediation-rules",
                vec![
                    ("name", "matrix grouping".into()),
                    ("min_severity", "3".into()),
                    ("priority", "high".into()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation-rules/{remediation_rule_id}/toggle",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation-rules/{remediation_rule_id}/delete",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/priority",
                vec![("priority", "urgent".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/findings",
                vec![("finding_id", ids.finding.to_string())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/remediation/{request_id}/findings/{finding_id}/remove",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/sla", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/sla",
                vec![
                    ("days_critical", "7".into()),
                    ("days_high", "30".into()),
                    ("days_medium", "90".into()),
                    ("days_low", "180".into()),
                    ("days_info", "365".into()),
                ],
            ),
            alpha("GET", "/projects/{slug}/exclusions", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/exclusions",
                vec![
                    ("match_kind", "hostname".into()),
                    ("pattern", "matrix.example.com".into()),
                    ("reason", String::new()),
                ],
            ),
            alpha(
                "POST",
                "/projects/{slug}/exclusions/{exclusion_id}/delete",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/lookalikes", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/lookalikes/settings",
                vec![("enabled", "on".into())],
            ),
            alpha("POST", "/projects/{slug}/lookalikes/run", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/lookalikes/{lookalike_id}/state",
                vec![("state", "watching".into())],
            ),
            alpha("GET", "/projects/{slug}/leaked-credentials", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/leaked-credentials/settings",
                vec![("retention_days", "90".into())],
            ),
            alpha("POST", "/projects/{slug}/leaked-credentials/run", vec![]),
            alpha("POST", "/projects/{slug}/leaked-credentials/delete", vec![]),
            alpha("GET", "/projects/{slug}/zones", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/zones/{zone_id}/networks",
                vec![("network", "10.8.0.0/24".into()), ("days", "30".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/zones/{zone_id}/networks/{network_id}/revoke",
                vec![],
            ),
            spec(
                "POST",
                "/admin/zones",
                "/admin/zones".into(),
                vec![("project", "alpha".into()), ("name", "Matrix".into())],
            ),
            alpha(
                "POST",
                "/admin/zones/{zone_id}/workers",
                vec![("label", "matrix".into())],
            ),
            alpha(
                "POST",
                "/admin/worker-enrolments/{enrolment_id}/revoke",
                vec![],
            ),
            alpha(
                "POST",
                "/admin/remote-workers/{remote_worker_id}/approve",
                vec![],
            ),
            alpha(
                "POST",
                "/admin/remote-workers/{remote_worker_id}/revoke",
                vec![],
            ),
            alpha(
                "POST",
                "/admin/zones/{zone_id}/state",
                vec![("enabled", "false".into())],
            ),
            alpha("GET", "/projects/{slug}/alert-rules", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/alert-rules",
                vec![("name", "matrix rule".into()), ("min_severity", "3".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/alert-rules/{rule_id}/toggle",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/notifications", vec![]),
            alpha("POST", "/projects/{slug}/notifications/read-all", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/notifications/{notification_id}/read",
                vec![],
            ),
            alpha("GET", "/projects/{slug}/reports", vec![]),
            alpha("POST", "/projects/{slug}/reports", vec![]),
            alpha("GET", "/projects/{slug}/reports/findings.csv", vec![]),
            alpha("GET", "/projects/{slug}/reports/assets.csv", vec![]),
            alpha("GET", "/projects/{slug}/reports/findings.xlsx", vec![]),
            alpha("GET", "/projects/{slug}/reports/assets.xlsx", vec![]),
            alpha("GET", "/projects/{slug}/reports/{report_id}", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/reports/schedules",
                vec![("cadence", "weekly".into())],
            ),
            plain("POST", "/logout"),
            alpha(
                "POST",
                "/projects/{slug}/alert-rules/{rule_id}/delete",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/integrations/{integration_id}/delete",
                vec![],
            ),
            alpha(
                "POST",
                "/projects/{slug}/reports/schedules/{schedule_id}/delete",
                vec![],
            ),
            alpha("POST", "/projects/{slug}/members/{user_id}/remove", vec![]),
            alpha("GET", "/projects/{slug}/settings", vec![]),
            alpha(
                "POST",
                "/projects/{slug}/settings/name",
                vec![("name", "Alpha".into())],
            ),
            alpha("POST", "/projects/{slug}/settings/archive", vec![]),
            alpha("POST", "/projects/{slug}/settings/restore", vec![]),
            // A wrong name, so the project survives the rest of the matrix.
            alpha(
                "POST",
                "/projects/{slug}/settings/delete",
                vec![("confirm", "wrong".into())],
            ),
            alpha(
                "POST",
                "/projects/{slug}/reports/{report_id}/delete",
                vec![],
            ),
        ];
        let mut rows = access_rows::rows(self);
        rows.extend(older);
        rows
    }
}

impl Spec {
    fn with_path(mut self, path: &str) -> Self {
        self.path = path.to_owned();
        self
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn access_matrix_over_role_route_and_method(pool: PgPool) {
    let fixture = fixture(pool).await;
    let policies: std::collections::HashMap<(&str, String), Policy> = fixture
        .app
        .routes
        .iter()
        .map(|route| ((route.method, route.path.clone()), route.policy))
        .collect();

    for spec in fixture.specs() {
        let policy = policies[&(spec.method, spec.template.to_owned())];
        for actor in ACTORS {
            // Matrix requests run with a fresh session each, because logout and removal are destructive.
            let mut client = fixture.client(actor).await;
            if ["/login", "/login/code", "/account/link"].contains(&spec.template)
                && spec.method == "POST"
            {
                // These are the routes that take the signed form token instead of a session token.
                client.csrf = Some(signer().issue(now()).unwrap());
            }
            // The matrix rows are asserted through the real router, including CSRF: the token is always valid.
            let method: Method = spec.method.parse().unwrap();
            let response = if method == Method::GET {
                fixture.app.get(&client, &spec.path).await
            } else {
                let fields: Vec<(&str, &str)> =
                    spec.fields.iter().map(|(n, v)| (*n, v.as_str())).collect();
                fixture.app.post(&client, &spec.path, &fields).await
            };
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let status = response.status();
            let got = classify(status, location.as_deref());
            let mut wanted = expected(policy, actor, spec.method);
            // A portfolio is visible only through its projects, and the auditor has access to none.
            if spec.method == "GET"
                && spec.template == "/portfolios/{portfolio_id}"
                && matches!(actor, Actor::Auditor)
            {
                wanted = Outcome::NotFound;
            }
            // Public routes may answer 401/404 on their own terms (bad credentials), so only gate-level
            // answers are compared for the others.
            if policy == Policy::Public {
                assert!(
                    !matches!(status, StatusCode::FORBIDDEN)
                        && !(status == StatusCode::SEE_OTHER
                            && location
                                .as_deref()
                                .is_some_and(|l| l.starts_with("/login?next="))),
                    "{} {} as {actor:?}: public route was gated ({status})",
                    spec.method,
                    spec.path
                );
                continue;
            }
            assert_eq!(
                got, wanted,
                "{} {} as {actor:?} answered {status} {location:?}",
                spec.method, spec.path
            );
        }
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn router_walk_every_registered_route_has_a_policy_and_a_matrix_row(pool: PgPool) {
    let fixture = fixture(pool).await;
    let specs = fixture.specs();

    // Deny by default: the public surface is exactly this list; anything added must be argued for here.
    let mut public: Vec<String> = fixture
        .app
        .routes
        .iter()
        .filter(|route| route.policy == Policy::Public)
        .map(|route| format!("{} {}", route.method, route.path))
        .collect();
    public.sort();
    assert_eq!(
        public,
        [
            "GET /account/link",
            "GET /healthz",
            "GET /login",
            "GET /login/code",
            "GET /login/oidc",
            "GET /login/oidc/callback",
            "GET /static/{file}",
            "POST /account/link",
            "POST /login",
            "POST /login/code"
        ]
    );

    for route in &fixture.app.routes {
        assert!(
            specs
                .iter()
                .any(|spec| spec.method == route.method && spec.template == route.path),
            "{} {} has no row in the access matrix",
            route.method,
            route.path
        );
    }
    for spec in &specs {
        assert!(
            fixture
                .app
                .routes
                .iter()
                .any(|route| route.method == spec.method && route.path == spec.template),
            "matrix row {} {} is not a registered route",
            spec.method,
            spec.template
        );
    }

    // A route that is not registered answers 404/405 and never reaches a handler.
    let signed_in = fixture.app.signed_in(fixture.users[3]).await;
    assert_eq!(
        fixture
            .app
            .get(&signed_in, "/projects/alpha/secret")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[test]
fn routes_can_only_be_registered_through_the_policy_router() {
    fn rust_files(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    rust_files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    for file in files {
        if file.file_name().is_some_and(|name| name == "routing.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&file).unwrap();
        for forbidden in [
            ".route(",
            ".nest_service(",
            ".nest(",
            ".fallback",
            ".merge(",
        ] {
            assert!(
                !source.contains(forbidden),
                "{} uses {forbidden} outside routing.rs",
                file.display()
            );
        }
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_project_the_caller_cannot_see_looks_exactly_like_one_that_does_not_exist(pool: PgPool) {
    let fixture = fixture(pool).await;
    let outsider = fixture.client(Actor::OtherProjectAdmin).await;
    for path in ["/projects/{}", "/projects/{}/members"] {
        let hidden = fixture
            .app
            .get(&outsider, &path.replace("{}", "alpha"))
            .await;
        let missing = fixture
            .app
            .get(&outsider, &path.replace("{}", "no-such-project"))
            .await;
        assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
        assert_eq!(hidden.status(), missing.status());
        assert_eq!(
            hidden.headers().get("content-type"),
            missing.headers().get("content-type")
        );
        assert_eq!(text(hidden).await, text(missing).await, "{path}");
    }
    for path in [
        "/projects/{}/members",
        "/projects/{}/members/1/remove",
        "/projects/{}/members/1/role",
    ] {
        let fields = [("username", "newbie"), ("role", "admin")];
        let hidden = fixture
            .app
            .post(&outsider, &path.replace("{}", "alpha"), &fields)
            .await;
        let missing = fixture
            .app
            .post(&outsider, &path.replace("{}", "no-such-project"), &fields)
            .await;
        assert_eq!(hidden.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(text(hidden).await, text(missing).await, "{path}");
    }
    // The outsider's own project works, so the 404 is about alpha and not about the account.
    assert_eq!(
        fixture.app.get(&outsider, "/projects/beta").await.status(),
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_global_admin_acts_as_admin_in_every_project_and_sees_all_of_them(pool: PgPool) {
    let fixture = fixture(pool).await;
    let global = fixture.client(Actor::GlobalAdmin).await;
    let html = text(fixture.app.get(&global, "/").await).await;
    assert!(html.contains("/projects/alpha") && html.contains("/projects/beta"));
    assert_eq!(
        fixture
            .app
            .get(&global, "/projects/beta/members")
            .await
            .status(),
        StatusCode::OK
    );

    let admin = fixture.client(Actor::Admin).await;
    let html = text(fixture.app.get(&admin, "/").await).await;
    assert!(html.contains("/projects/alpha") && !html.contains("/projects/beta"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_inactive_user_is_refused_everywhere(pool: PgPool) {
    let fixture = fixture(pool.clone()).await;
    let client = fixture.client(Actor::Admin).await;
    sqlx::query("UPDATE users SET is_active = false WHERE username = 'admin'")
        .execute(&pool)
        .await
        .unwrap();
    for path in ["/", "/projects/alpha", "/projects/alpha/members"] {
        let response = fixture.app.get(&client, path).await;
        assert_eq!(
            classify(
                response.status(),
                response
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
            ),
            Outcome::NotSignedIn,
            "{path}"
        );
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_global_admins_create_projects_and_only_they_see_the_form(pool: PgPool) {
    let fixture = fixture(pool.clone()).await;
    for actor in [
        Actor::ReadOnly,
        Actor::Standard,
        Actor::Admin,
        Actor::OtherProjectAdmin,
    ] {
        let client = fixture.client(actor).await;
        let home = text(fixture.app.get(&client, "/").await).await;
        assert!(
            !home.contains("action=\"/projects\""),
            "{actor:?} sees the create form"
        );
        let response = fixture
            .app
            .post(&client, "/projects", &[("name", "Mine"), ("slug", "mine")])
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{actor:?}");
    }
    let created: i64 = sqlx::query_scalar("SELECT count(*) FROM projects WHERE slug = 'mine'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(created, 0);

    let global = fixture.client(Actor::GlobalAdmin).await;
    let home = text(fixture.app.get(&global, "/").await).await;
    assert!(home.contains("action=\"/projects\""));
    let response = fixture
        .app
        .post(&global, "/projects", &[("name", "Mine"), ("slug", "mine")])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

/// The text of the document's title. It is plain text for the browser, so markup in it is a misplaced block.
fn title_of(html: &str) -> &str {
    let start = html.find("<title>").expect("page has a title") + "<title>".len();
    html[start..].split("</title>").next().unwrap()
}

/// Every page of the route table, so that a new page is covered as soon as it is registered.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn no_page_title_contains_markup_or_the_csrf_token(pool: PgPool) {
    const MAX_TITLE_CHARS: usize = 200;
    let fixture = fixture(pool).await;
    let client = fixture.client(Actor::GlobalAdmin).await;
    let mut titles = 0;
    for spec in fixture.specs().iter().filter(|spec| spec.method == "GET") {
        let response = fixture.app.get(&client, &spec.path).await;
        let is_page = response
            .headers()
            .get("content-type")
            .is_some_and(|value| value.as_bytes().starts_with(b"text/html"));
        let is_fragment = spec.template.ends_with("/status");
        if !is_page || is_fragment {
            continue;
        }
        let html = text(response).await;
        let title = title_of(&html);
        assert!(title.ends_with("Limes"), "{}: {title}", spec.path);
        assert!(
            !title.contains(['<', '>', '\n']) && title.chars().count() <= MAX_TITLE_CHARS,
            "{}: {title}",
            spec.path
        );
        assert!(
            !title.contains(client.csrf.as_deref().unwrap()),
            "{}: {title}",
            spec.path
        );
        assert!(
            html.contains("href=\"/static/favicon.svg\""),
            "{}",
            spec.path
        );
        titles += 1;
    }
    assert!(titles >= 35, "only {titles} pages were checked");
}
