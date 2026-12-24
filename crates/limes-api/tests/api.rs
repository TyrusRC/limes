//! The REST API end to end: the real router over a real listener and a real Postgres. Covers authentication
//! failures, the cookie refusal, token scope, project scoping for every route, the write keys, pagination, the
//! OpenAPI document, redaction and the size budget.

use std::{collections::BTreeSet, net::SocketAddr};

use limes_api::{ApiContext, routes};
use limes_auth::api_tokens::{self, TokenScope};
use limes_core::{
    asset::AssetKind,
    finding::{Category, Confidence, Severity, Source},
    role::Role,
};
use limes_db::{
    assets, findings, monitoring, projects,
    scans::{self, RunMode, RunTrigger},
    users,
};
use limes_query::LimitConfig;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

const HOST: &str = "127.0.0.1";
const SECRET_IN_EVIDENCE: &str = "hunter2-evidence";

struct World {
    pool: PgPool,
    addr: SocketAddr,
    tokens: Tokens,
    alpha: Ids,
    beta: Ids,
}

struct Tokens {
    reader_rw: String,
    standard_read: String,
    standard_rw: String,
    auditor_rw: String,
    outsider_rw: String,
    global_admin_rw: String,
}

#[derive(Clone, Copy)]
struct Ids {
    root_asset: i64,
    finding: i64,
    run: i64,
}

struct Reply {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    text: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("not JSON: {}", self.text))
    }

    /// The `data` of a successful reply, after checking the envelope.
    fn data(&self) -> Value {
        assert_eq!(self.status, StatusCode::OK, "{}", self.text);
        let body = self.json();
        assert_eq!(body["untrusted_text"], true);
        body["data"].clone()
    }

    fn error_code(&self) -> String {
        self.json()["error"]["code"].as_str().unwrap().to_owned()
    }
}

async fn user(pool: &PgPool, name: &str, is_global_admin: bool) -> i64 {
    users::create(
        pool,
        &users::NewUser {
            username: name,
            email: None,
            password_hash: None,
            is_global_admin,
        },
    )
    .await
    .unwrap()
    .id
}

async fn token(pool: &PgPool, user_id: i64, scope: TokenScope) -> String {
    api_tokens::create(pool, user_id, "test", scope, 30)
        .await
        .unwrap()
        .secret
}

async fn seed_project(pool: &PgPool, slug: &str, admin: i64) -> (i64, Ids) {
    let project = projects::create(pool, slug, slug, admin).await.unwrap().id;
    let root = assets::add_manual(pool, project, AssetKind::RootDomain, "example.com", admin)
        .await
        .unwrap()
        .id;
    assets::add_manual(pool, project, AssetKind::Hostname, "stranger.org", admin)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let no_text: &[String] = &[];
    findings::upsert_definition(
        &mut connection,
        &findings::NewDefinition {
            id: "check:exposed_config",
            source: Source::Check,
            category: Category::Website,
            labels: no_text,
            title: "Exposed config, token=title-secret-value",
            description: "The config file is public.",
            why_it_matters: "It leaks settings.",
            remediation: "Remove it.",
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
    let evidence = json!({
        "body": format!("DB_PASSWORD={SECRET_IN_EVIDENCE}\n{}", "x".repeat(5000)),
        "headers": {"Authorization": "Bearer abcdefghijklmnop"},
    });
    let finding = findings::record_finding(
        &mut connection,
        project,
        &findings::Observation {
            asset_id: root,
            definition_id: "check:exposed_config",
            location: "/.env",
            severity: Severity::High,
            confidence: Confidence::Verified,
            evidence: &evidence,
            run_id: None,
        },
    )
    .await
    .unwrap()
    .id;
    let run = scans::create_run(
        &mut connection,
        project,
        Some(root),
        RunMode::Asm,
        RunTrigger::Manual,
        Some(admin),
    )
    .await
    .unwrap();
    (
        project,
        Ids {
            root_asset: root,
            finding,
            run,
        },
    )
}

async fn world_with(pool: PgPool, writes_enabled: bool, limits: LimitConfig) -> World {
    let owner = user(&pool, "owner", false).await;
    let reader = user(&pool, "reader", false).await;
    let standard = user(&pool, "standard", false).await;
    let auditor = user(&pool, "auditor", false).await;
    let outsider = user(&pool, "outsider", false).await;
    let global_admin = user(&pool, "gadmin", true).await;
    sqlx::query("UPDATE users SET global_role = 'auditor' WHERE id = $1")
        .bind(auditor)
        .execute(&pool)
        .await
        .unwrap();
    let (alpha_id, alpha) = seed_project(&pool, "alpha", owner).await;
    let (_, beta) = seed_project(&pool, "beta", outsider).await;
    for (member, role) in [
        (reader, Role::ReadOnly),
        (standard, Role::Standard),
        (auditor, Role::Standard),
    ] {
        projects::set_member_role(&pool, alpha_id, member, role)
            .await
            .unwrap();
    }
    let tokens = Tokens {
        reader_rw: token(&pool, reader, TokenScope::ReadWrite).await,
        standard_read: token(&pool, standard, TokenScope::Read).await,
        standard_rw: token(&pool, standard, TokenScope::ReadWrite).await,
        auditor_rw: token(&pool, auditor, TokenScope::ReadWrite).await,
        outsider_rw: token(&pool, outsider, TokenScope::ReadWrite).await,
        global_admin_rw: token(&pool, global_admin, TokenScope::ReadWrite).await,
    };
    let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = limes_api::router(
        ApiContext::with_limits(pool.clone(), writes_enabled, limits),
        vec![HOST.to_owned()],
        vec!["127.0.0.1/32".parse().unwrap()],
    );
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    World {
        pool,
        addr,
        tokens,
        alpha,
        beta,
    }
}

async fn world(pool: PgPool) -> World {
    world_with(pool, true, LimitConfig::default()).await
}

impl World {
    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<(&str, &str)>,
    ) -> Reply {
        let mut request =
            reqwest::Client::new().request(method, format!("http://{}{path}", self.addr));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some((content_type, text)) = body {
            request = request
                .header("content-type", content_type)
                .body(text.to_owned());
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        Reply {
            status,
            headers,
            text: response.text().await.unwrap(),
        }
    }

    async fn get(&self, token: &str, path: &str) -> Reply {
        self.send(Method::GET, path, Some(token), &[], None).await
    }

    async fn post_json(&self, token: &str, path: &str, body: &str) -> Reply {
        self.send(
            Method::POST,
            path,
            Some(token),
            &[],
            Some(("application/json", body)),
        )
        .await
    }
}

/// Every GET route with its placeholders filled for one project's ids.
fn get_paths(project: &str, ids: Ids) -> Vec<(String, String)> {
    routes()
        .into_iter()
        .filter(|route| route.method == limes_api::routes::Method::Get)
        .filter(|route| route.path.contains("{slug}"))
        .map(|route| {
            let path = route.path.replace("{slug}", project).replace(
                "{id}",
                &match route.id_field {
                    Some("asset_id") => ids.root_asset,
                    Some("finding_id") => ids.finding,
                    _ => ids.run,
                }
                .to_string(),
            );
            let path = if route.operation == "search" {
                format!("{path}?query=example")
            } else {
                path
            };
            (route.operation.to_owned(), path)
        })
        .collect()
}

async fn events(pool: &PgPool, project: &str, asset: i64, titles: &[String], pad: usize) {
    let project_id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = $1")
        .bind(project)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    for title in titles {
        let detail = json!({"a": "a".repeat(pad), "b": "b".repeat(pad), "c": "c".repeat(pad), "d": "d".repeat(pad)});
        monitoring::record_event(
            &mut connection,
            project_id,
            "dns_changed",
            asset,
            2,
            title,
            &detail,
        )
        .await
        .unwrap();
    }
}

// ---- authentication -------------------------------------------------------------------------------------------

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_kind_of_bad_credential_is_the_same_401_json(pool: PgPool) {
    let world = world(pool).await;
    let revoked = token(&world.pool, 1, TokenScope::Read).await;
    sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE public_id = $1")
        .bind(&revoked[4..12])
        .execute(&world.pool)
        .await
        .unwrap();
    let mut tampered = world.tokens.reader_rw.clone();
    tampered.pop();
    tampered.push('x');
    let mut bodies = BTreeSet::new();
    for presented in [
        None,
        Some("garbage".to_owned()),
        Some("lmk_aaaaaaaa_bbbb".to_owned()),
        Some(tampered),
        Some(revoked),
    ] {
        let reply = world
            .send(
                Method::GET,
                "/api/v1/projects",
                presented.as_deref(),
                &[],
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.error_code(), "unauthenticated");
        assert_eq!(reply.headers["www-authenticate"], "Bearer");
        bodies.insert(reply.text);
    }
    assert_eq!(bodies.len(), 1, "all refusals look the same");
    let basic = world
        .send(
            Method::GET,
            "/api/v1/projects",
            None,
            &[("authorization", "Basic abc")],
            None,
        )
        .await;
    assert_eq!(basic.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_request_with_a_cookie_is_refused_even_with_a_valid_token(pool: PgPool) {
    let world = world(pool).await;
    for cookie in ["__Host-limes_session=abc", "x=y"] {
        let reply = world
            .send(
                Method::GET,
                "/api/v1/projects",
                Some(&world.tokens.reader_rw),
                &[("cookie", cookie)],
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.error_code(), "cookies_not_accepted");
    }
    // Without the cookie the same token works.
    assert_eq!(
        world
            .get(&world.tokens.reader_rw, "/api/v1/projects")
            .await
            .status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_token_in_the_url_is_burned_and_refused(pool: PgPool) {
    let world = world(pool).await;
    let leaked = token(&world.pool, 1, TokenScope::Read).await;
    let reply = world
        .send(
            Method::GET,
            &format!("/api/v1/projects?access_token={leaked}"),
            Some(&leaked),
            &[],
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let after = world.get(&leaked, "/api/v1/projects").await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
    let burned: bool =
        sqlx::query_scalar("SELECT burned_at IS NOT NULL FROM api_tokens WHERE public_id = $1")
            .bind(&leaked[4..12])
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert!(burned);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn host_and_origin_are_checked_and_the_address_budget_comes_first(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    let bad_host = world
        .send(
            Method::GET,
            "/api/v1/projects",
            Some(token),
            &[("host", "evil.example.com")],
            None,
        )
        .await;
    assert_eq!(bad_host.status, StatusCode::MISDIRECTED_REQUEST);
    let bad_origin = world
        .send(
            Method::GET,
            "/api/v1/projects",
            Some(token),
            &[("origin", "https://evil.example.com")],
            None,
        )
        .await;
    assert_eq!(bad_origin.status, StatusCode::FORBIDDEN);
    // 300 requests from one address (via the trusted proxy header), then the limiter answers before any token work.
    let mut last = StatusCode::OK;
    for _ in 0..305 {
        last = world
            .send(
                Method::GET,
                "/api/v1/projects",
                Some("garbage"),
                &[("x-real-ip", "203.0.113.9")],
                None,
            )
            .await
            .status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let other = world
        .send(
            Method::GET,
            "/api/v1/projects",
            Some(token),
            &[("x-real-ip", "203.0.113.10")],
            None,
        )
        .await;
    assert_eq!(other.status, StatusCode::OK);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn calls_are_limited_per_token(pool: PgPool) {
    let world = world_with(
        pool,
        true,
        LimitConfig {
            calls_per_minute: 3,
            writes_per_minute: 10,
            max_in_flight: 4,
        },
    )
    .await;
    for _ in 0..3 {
        assert_eq!(
            world
                .get(&world.tokens.reader_rw, "/api/v1/projects")
                .await
                .status,
            StatusCode::OK
        );
    }
    let limited = world.get(&world.tokens.reader_rw, "/api/v1/projects").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
    // Another token is unaffected.
    assert_eq!(
        world
            .get(&world.tokens.outsider_rw, "/api/v1/projects")
            .await
            .status,
        StatusCode::OK
    );
}

// ---- responses ------------------------------------------------------------------------------------------------

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_response_is_uncacheable_json_even_errors(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    let replies = [
        world.get(token, "/api/v1/projects").await,
        world.get(token, "/api/v1/projects/no-such").await,
        world.get(token, "/api/v1/nope").await,
        world
            .send(Method::GET, "/api/v1/projects", None, &[], None)
            .await,
        world
            .send(Method::DELETE, "/api/v1/projects", Some(token), &[], None)
            .await,
        world.get(token, "/api/v1/openapi.json").await,
    ];
    for reply in replies {
        assert_eq!(reply.headers["cache-control"], "no-store", "{}", reply.text);
        assert_eq!(reply.headers["x-content-type-options"], "nosniff");
        assert!(
            reply.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        reply.json();
    }
    let missing = world.get(token, "/api/v1/nope").await;
    assert_eq!(
        (missing.status, missing.error_code().as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );
    let method = world
        .send(Method::DELETE, "/api/v1/projects", Some(token), &[], None)
        .await;
    assert_eq!(method.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(method.error_code(), "method_not_allowed");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn errors_never_echo_input_or_internals(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    for path in [
        "/api/v1/projects/alpha/findings?status=<script>alert(1)</script>",
        "/api/v1/projects/alpha/findings?limit=abc",
        "/api/v1/projects/alpha/findings?bogus=1",
        "/api/v1/projects/alpha/findings?project=beta",
        "/api/v1/projects/alpha/assets/0",
        "/api/v1/projects/alpha/assets/abc",
        "/api/v1/projects/alpha/assets/99999999999999999999",
    ] {
        let reply = world.get(token, path).await;
        assert!(reply.status.is_client_error(), "{path}: {}", reply.status);
        assert!(
            !reply.text.contains("script") && !reply.text.contains("bogus"),
            "{path}: {}",
            reply.text
        );
        let error = &reply.json()["error"];
        assert!(error["code"].is_string() && error["message"].is_string());
    }
}

// ---- scoping --------------------------------------------------------------------------------------------------

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_project_route_answers_alike_for_unknown_and_hidden_projects(pool: PgPool) {
    let world = world(pool).await;
    let hidden = get_paths("alpha", world.alpha);
    let missing = get_paths("no-such-project", world.alpha);
    assert!(hidden.len() >= 14, "{} routes walked", hidden.len());
    for ((operation, hidden_path), (_, missing_path)) in hidden.iter().zip(&missing) {
        let hidden_reply = world.get(&world.tokens.outsider_rw, hidden_path).await;
        let missing_reply = world.get(&world.tokens.outsider_rw, missing_path).await;
        assert_eq!(
            hidden_reply.status,
            StatusCode::NOT_FOUND,
            "{operation}: {}",
            hidden_reply.text
        );
        assert_eq!(hidden_reply.text, missing_reply.text, "{operation}");
    }
    // Writes look the same too.
    let start = format!("{{\"asset_id\":{}}}", world.alpha.root_asset);
    let hidden_start = world
        .post_json(
            &world.tokens.outsider_rw,
            "/api/v1/projects/alpha/scan-runs",
            &start,
        )
        .await;
    let missing_start = world
        .post_json(
            &world.tokens.outsider_rw,
            "/api/v1/projects/nope/scan-runs",
            &start,
        )
        .await;
    assert_eq!(
        (hidden_start.status, &hidden_start.text),
        (StatusCode::NOT_FOUND, &missing_start.text)
    );
    let stop = format!("/api/v1/projects/alpha/scan-runs/{}/stop", world.alpha.run);
    assert_eq!(
        world
            .post_json(&world.tokens.outsider_rw, &stop, "")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_member_reads_every_route_and_other_projects_ids_are_not_found(pool: PgPool) {
    let world = world(pool).await;
    for (operation, path) in get_paths("alpha", world.alpha) {
        let reply = world.get(&world.tokens.reader_rw, &path).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{operation} {path}: {}",
            reply.text
        );
        assert_eq!(reply.json()["untrusted_text"], true, "{operation}");
    }
    // Ids that belong to the other project are absent inside this one.
    for route in routes()
        .into_iter()
        .filter(|route| route.id_field.is_some() && route.method == limes_api::routes::Method::Get)
    {
        let foreign = match route.id_field {
            Some("asset_id") => world.beta.root_asset,
            Some("finding_id") => world.beta.finding,
            _ => world.beta.run,
        };
        let path = route
            .path
            .replace("{slug}", "alpha")
            .replace("{id}", &foreign.to_string());
        let reply = world.get(&world.tokens.reader_rw, &path).await;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "{} {path}",
            route.operation
        );
    }
    let projects = world
        .get(&world.tokens.reader_rw, "/api/v1/projects")
        .await
        .data();
    let slugs: Vec<&str> = projects["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["alpha"]);
    let global = world
        .get(&world.tokens.global_admin_rw, "/api/v1/projects")
        .await
        .data();
    assert_eq!(global["projects"].as_array().unwrap().len(), 2);
    for (operation, path) in get_paths("beta", world.beta) {
        let reply = world.get(&world.tokens.global_admin_rw, &path).await;
        assert_eq!(reply.status, StatusCode::OK, "global admin {operation}");
    }
}

// ---- writes ---------------------------------------------------------------------------------------------------

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn writes_need_all_four_keys(pool: PgPool) {
    let world = world(pool).await;
    let start_path = "/api/v1/projects/alpha/scan-runs";
    let start = format!("{{\"asset_id\":{}}}", world.alpha.root_asset);
    let stop = format!("/api/v1/projects/alpha/scan-runs/{}/stop", world.alpha.run);
    for (name, token) in [
        ("read-only token", &world.tokens.standard_read),
        ("read-only role", &world.tokens.reader_rw),
        ("auditor", &world.tokens.auditor_rw),
    ] {
        let started = world.post_json(token, start_path, &start).await;
        assert_eq!(
            (started.status, started.error_code().as_str()),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{name}"
        );
        assert_eq!(
            world.post_json(token, &stop, "").await.status,
            StatusCode::FORBIDDEN,
            "{name}"
        );
    }
    let status: String = sqlx::query_scalar("SELECT status FROM scan_runs WHERE id = $1")
        .bind(world.alpha.run)
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(status, "queued", "nothing changed");
    // A seeded run is in flight for the root, so a start is a clean refusal, then stopping it frees the root.
    let busy = world
        .post_json(&world.tokens.standard_rw, start_path, &start)
        .await;
    assert_eq!(busy.status, StatusCode::BAD_REQUEST);
    let stopped = world.post_json(&world.tokens.standard_rw, &stop, "").await;
    assert_eq!(stopped.status, StatusCode::OK, "{}", stopped.text);
    sqlx::query("UPDATE scan_runs SET status = 'cancelled', finished_at = now() WHERE id = $1")
        .bind(world.alpha.run)
        .execute(&world.pool)
        .await
        .unwrap();
    let started = world
        .post_json(&world.tokens.standard_rw, start_path, &start)
        .await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.text);
    assert_eq!(started.json()["data"]["status"], "queued");
    assert_eq!(started.json()["data"]["message"], "Scan queued (via API)");
    let trigger: String =
        sqlx::query_scalar("SELECT trigger FROM scan_runs ORDER BY id DESC LIMIT 1")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(trigger, "api");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_instance_switch_must_be_on_for_any_write(pool: PgPool) {
    let world = world_with(pool, false, LimitConfig::default()).await;
    let reply = world
        .post_json(
            &world.tokens.standard_rw,
            "/api/v1/projects/alpha/scan-runs",
            &format!("{{\"asset_id\":{}}}", world.alpha.root_asset),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn write_bodies_are_strict(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.standard_rw;
    let path = "/api/v1/projects/alpha/scan-runs";
    let wrong_type = world
        .send(
            Method::POST,
            path,
            Some(token),
            &[],
            Some(("text/plain", "{\"asset_id\":1}")),
        )
        .await;
    assert_eq!(wrong_type.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let form = world
        .send(
            Method::POST,
            path,
            Some(token),
            &[],
            Some(("application/x-www-form-urlencoded", "asset_id=1")),
        )
        .await;
    assert_eq!(form.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for body in [
        "{",
        "[]",
        "{\"asset_id\":\"1\"}",
        "{\"asset_id\":1,\"extra\":true}",
        "{\"asset_id\":1,\"project\":\"beta\"}",
        "{\"asset_id\":0}",
        "{\"asset_id\":1,\"mode\":\"nuke\"}",
        "{}",
    ] {
        let reply = world.post_json(token, path, body).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            reply.text
        );
    }
    let big = format!("{{\"asset_id\":1,\"pad\":\"{}\"}}", "x".repeat(20_000));
    assert_eq!(
        world.post_json(token, path, &big).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let query = world
        .post_json(token, &format!("{path}?x=1"), "{\"asset_id\":1}")
        .await;
    assert_eq!(query.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn add_assets_over_rest_needs_the_four_keys_and_answers_per_item(pool: PgPool) {
    let world = world(pool.clone()).await;
    let path = "/api/v1/projects/alpha/assets";
    let body = r#"{"assets":[{"kind":"hostname","value":"api.example.com"},{"kind":"root_domain","value":"example.com"},{"kind":"ip","value":"192.168.0.1"}]}"#;
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM assets")
        .fetch_one(&pool)
        .await
        .unwrap();
    for (name, token) in [
        ("read-only token", &world.tokens.standard_read),
        ("read-only role", &world.tokens.reader_rw),
        ("auditor", &world.tokens.auditor_rw),
    ] {
        let reply = world.post_json(token, path, body).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{name}"
        );
    }
    let hidden = world.post_json(&world.tokens.outsider_rw, path, body).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let unchanged: i64 = sqlx::query_scalar("SELECT count(*) FROM assets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(unchanged, before);

    let reply = world.post_json(&world.tokens.standard_rw, path, body).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let data = reply.json()["data"].clone();
    assert_eq!(
        (
            data["created"].as_i64(),
            data["exists"].as_i64(),
            data["rejected"].as_i64()
        ),
        (Some(1), Some(1), Some(1))
    );
    assert_eq!(data["results"][0]["status"], "created");
    assert_eq!(data["results"][0]["scope_tier"], "candidate");
    assert_eq!(data["results"][1]["status"], "exists");
    assert_eq!(data["results"][2]["status"], "rejected");
    assert!(data["message"].as_str().unwrap().ends_with("(via API)"));
    let authorised: bool =
        sqlx::query_scalar("SELECT active_authorized FROM assets WHERE value = 'api.example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!authorised);
    let unnamed: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action IN ('api.add_assets', 'asset_added') AND client_ip IS NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(unnamed, 0);
    let audited: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_events WHERE action IN ('api.add_assets', 'asset_added') ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(
        audited.contains(&"asset_added".to_owned())
            && audited.iter().filter(|a| *a == "api.add_assets").count() >= 1
    );

    // Strict bodies: unknown fields, a missing list, too many items.
    for bad in [
        r#"{"assets":[{"kind":"hostname","value":"a.example.com","tier":"owned_root"}]}"#,
        r#"{"assets":[]}"#,
        r#"{}"#,
        r#"{"assets":[{"kind":"hostname"}]}"#,
        r#"{"project":"beta","assets":[{"kind":"hostname","value":"a.example.com"}]}"#,
    ] {
        let reply = world.post_json(&world.tokens.standard_rw, path, bad).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let many: Vec<Value> = (0..51)
        .map(|n| json!({"kind": "hostname", "value": format!("h{n}.example.com")}))
        .collect();
    let reply = world
        .post_json(
            &world.tokens.standard_rw,
            path,
            &json!({"assets": many}).to_string(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let full: Vec<Value> = (0..50)
        .map(|n| json!({"kind": "hostname", "value": format!("{}{n}.example.com", "a".repeat(55))}))
        .collect();
    let reply = world
        .post_json(
            &world.tokens.standard_rw,
            path,
            &json!({"assets": full}).to_string(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    assert_eq!(reply.json()["data"]["created"], 50);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn add_assets_needs_the_instance_switch(pool: PgPool) {
    let world = world_with(pool.clone(), false, LimitConfig::default()).await;
    let body = r#"{"assets":[{"kind":"hostname","value":"api.example.com"}]}"#;
    let reply = world
        .post_json(
            &world.tokens.standard_rw,
            "/api/v1/projects/alpha/assets",
            body,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM assets WHERE value = 'api.example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn add_assets_is_limited_like_every_other_write(pool: PgPool) {
    let world = world_with(
        pool,
        true,
        LimitConfig {
            calls_per_minute: 50,
            writes_per_minute: 1,
            max_in_flight: 4,
        },
    )
    .await;
    let path = "/api/v1/projects/alpha/assets";
    let body = r#"{"assets":[{"kind":"hostname","value":"one.example.com"}]}"#;
    assert_eq!(
        world
            .post_json(&world.tokens.standard_rw, path, body)
            .await
            .status,
        StatusCode::CREATED
    );
    let second = world.post_json(&world.tokens.standard_rw, path, body).await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn assets_carry_tags_and_filter_by_tag_over_rest(pool: PgPool) {
    let world = world(pool.clone()).await;
    let alpha: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'alpha'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let tag = limes_db::tags::create(&pool, alpha, "crown-jewel", None)
        .await
        .unwrap()
        .tag;
    limes_db::tags::assign(&pool, alpha, world.alpha.root_asset, tag.id, None)
        .await
        .unwrap();
    let token = &world.tokens.reader_rw;
    let all = world
        .get(token, "/api/v1/projects/alpha/assets")
        .await
        .data();
    assert_eq!(all["assets"][0]["tags"], json!(["crown-jewel"]));
    let filtered = world
        .get(token, "/api/v1/projects/alpha/assets?tag=crown-jewel")
        .await
        .data();
    assert_eq!(filtered["assets"].as_array().unwrap().len(), 1);
    let none = world
        .get(token, "/api/v1/projects/alpha/assets?tag=staging")
        .await
        .data();
    assert!(none["assets"].as_array().unwrap().is_empty());
    assert_eq!(
        world
            .get(token, "/api/v1/projects/alpha/assets?tag=%3Cb%3E")
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let one = world
        .get(
            token,
            &format!("/api/v1/projects/alpha/assets/{}", world.alpha.root_asset),
        )
        .await
        .data();
    assert_eq!(one["tags"], json!(["crown-jewel"]));
}

// ---- data -----------------------------------------------------------------------------------------------------

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn keyset_pagination_walks_every_page_once(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    let titles: Vec<String> = (0..5).map(|n| format!("event {n}")).collect();
    events(&world.pool, "alpha", world.alpha.root_asset, &titles, 5).await;
    let mut seen = Vec::new();
    let mut path = "/api/v1/projects/alpha/changes?kind=dns_changed&limit=2".to_owned();
    loop {
        let page = world.get(token, &path).await.data();
        seen.extend(
            page["change_events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["title"].as_str().unwrap().to_owned()),
        );
        match page["next_before_id"].as_i64() {
            Some(next) => {
                path = format!(
                    "/api/v1/projects/alpha/changes?kind=dns_changed&limit=2&before_id={next}"
                )
            }
            None => break,
        }
    }
    assert_eq!(
        seen,
        ["event 4", "event 3", "event 2", "event 1", "event 0"]
    );
    let assets = world
        .get(token, "/api/v1/projects/alpha/assets?limit=1")
        .await
        .data();
    assert_eq!(assets["assets"].as_array().unwrap().len(), 1);
    let next = assets["next_after_id"].as_i64().unwrap();
    let second = world
        .get(
            token,
            &format!("/api/v1/projects/alpha/assets?limit=1&after_id={next}"),
        )
        .await
        .data();
    assert_ne!(assets["assets"][0]["id"], second["assets"][0]["id"]);
    for bad in ["limit=0", "limit=101", "limit=-1", "after_id=-4"] {
        let reply = world
            .get(token, &format!("/api/v1/projects/alpha/assets?{bad}"))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn untrusted_text_is_redacted_capped_and_marked(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    let finding = world
        .get(
            token,
            &format!("/api/v1/projects/alpha/findings/{}", world.alpha.finding),
        )
        .await;
    assert!(!finding.text.contains(SECRET_IN_EVIDENCE));
    assert!(!finding.text.contains("title-secret-value"));
    assert!(!finding.text.contains("abcdefghijklmnop"));
    let data = finding.data();
    assert!(data["evidence"].to_string().len() < 2200);
    assert!(finding.text.contains("[REDACTED]"));
    let list = world
        .get(
            token,
            "/api/v1/projects/alpha/findings?status=open&min_severity=high",
        )
        .await
        .data();
    assert_eq!(list["findings"].as_array().unwrap().len(), 1);
    let none = world
        .get(
            token,
            "/api/v1/projects/alpha/findings?min_severity=critical",
        )
        .await
        .data();
    assert!(none["findings"].as_array().unwrap().is_empty());
    let asset = world
        .get(
            token,
            &format!("/api/v1/projects/alpha/assets/{}", world.alpha.root_asset),
        )
        .await
        .data();
    assert_eq!(asset["open_findings"][0]["severity"], "high");
    let context = world
        .get(token, "/api/v1/projects/alpha/context?since=2000-01-01")
        .await
        .data();
    assert_eq!(context["top_open_issues"][0]["remediation"], "Remove it.");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_response_over_the_budget_is_shortened_and_says_so(pool: PgPool) {
    let world = world(pool).await;
    let titles: Vec<String> = (0..100).map(|n| format!("event {n}")).collect();
    events(&world.pool, "alpha", world.alpha.root_asset, &titles, 480).await;
    let reply = world
        .get(
            &world.tokens.reader_rw,
            "/api/v1/projects/alpha/changes?limit=100&kind=dns_changed",
        )
        .await;
    assert!(reply.text.len() <= limes_query::output::MAX_RESPONSE_BYTES);
    let body = reply.json();
    assert_eq!(body["truncated"], true);
    assert!(body["truncated_note"].is_string());
    let kept = body["data"]["change_events"].as_array().unwrap();
    assert!(!kept.is_empty() && kept.len() < 100);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn search_is_literal_and_scoped(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    let hits = world
        .get(token, "/api/v1/projects/alpha/search?query=EXAMPLE.com")
        .await
        .data();
    assert_eq!(hits["assets"].as_array().unwrap().len(), 1);
    let wildcard = world
        .get(token, "/api/v1/projects/alpha/search?query=%25%25")
        .await
        .data();
    assert!(wildcard["assets"].as_array().unwrap().is_empty());
    assert_eq!(
        world
            .get(token, "/api/v1/projects/alpha/search?query=a")
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        world
            .get(token, "/api/v1/projects/alpha/search")
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

// ---- OpenAPI --------------------------------------------------------------------------------------------------

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_openapi_document_lists_every_route_and_only_those(pool: PgPool) {
    let world = world(pool).await;
    let served = world
        .get(&world.tokens.reader_rw, "/api/v1/openapi.json")
        .await;
    assert_eq!(served.status, StatusCode::OK);
    let document = served.json();
    assert_eq!(document["openapi"], "3.1.0");
    let mut documented = BTreeSet::new();
    for (path, item) in document["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            documented.insert((method.to_uppercase(), path.clone()));
        }
    }
    let table: BTreeSet<(String, String)> = routes()
        .iter()
        .map(|route| (route.method.as_str().to_uppercase(), route.path.to_owned()))
        .collect();
    assert_eq!(documented, table);
    assert!(table.contains(&(
        "POST".to_owned(),
        "/api/v1/projects/{slug}/scan-runs".to_owned()
    )));
    assert!(table.contains(&(
        "POST".to_owned(),
        "/api/v1/projects/{slug}/assets".to_owned()
    )));
    let add = &document["paths"]["/api/v1/projects/{slug}/assets"]["post"];
    assert_eq!(
        add["requestBody"]["content"]["application/json"]["schema"]["required"],
        json!(["assets"])
    );
    let tag_filter: Vec<&str> =
        document["paths"]["/api/v1/projects/{slug}/assets"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
    assert!(tag_filter.contains(&"tag"));
    // Every operation names its query parameters from the validated types, and writes have a body schema.
    let findings = &document["paths"]["/api/v1/projects/{slug}/findings"]["get"];
    let names: Vec<&str> = findings["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    for expected in ["slug", "status", "min_severity", "after_id", "limit"] {
        assert!(names.contains(&expected), "{expected} in {names:?}");
    }
    assert!(!names.contains(&"project"));
    let issues = &document["paths"]["/api/v1/projects/{slug}/issues"]["get"];
    let names: Vec<&str> = issues["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    for expected in [
        "after_severity",
        "after_finding_count",
        "after_definition_id",
        "limit",
    ] {
        assert!(names.contains(&expected), "{expected} in {names:?}");
    }
    let start = &document["paths"]["/api/v1/projects/{slug}/scan-runs"]["post"];
    assert_eq!(
        start["requestBody"]["content"]["application/json"]["schema"]["required"],
        json!(["asset_id"])
    );
    // The document is behind the token like everything else.
    let anonymous = world
        .send(Method::GET, "/api/v1/openapi.json", None, &[], None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_documented_route_is_served_by_the_router(pool: PgPool) {
    let world = world(pool).await;
    // A route in the table that the router lacks would answer with the catch-all 404 and a bad-id probe would not
    // be a 400 for id routes: probe each with an invalid id and expect 400, not 404.
    for route in routes()
        .into_iter()
        .filter(|route| route.id_field.is_some())
    {
        let path = route.path.replace("{slug}", "alpha").replace("{id}", "0");
        let method = if route.method == limes_api::routes::Method::Get {
            Method::GET
        } else {
            Method::POST
        };
        let reply = world
            .send(method, &path, Some(&world.tokens.standard_rw), &[], None)
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{} {path}",
            route.operation
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn malformed_authorities_are_refused(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    let bad_port = world
        .send(
            Method::GET,
            "/api/v1/projects",
            Some(token),
            &[("host", "127.0.0.1:anything")],
            None,
        )
        .await;
    assert_eq!(bad_port.status, StatusCode::MISDIRECTED_REQUEST);
    for origin in [
        "http://127.0.0.1:@evil.com",
        "http://127.0.0.1@evil.com",
        "http://127.0.0.1/evil",
    ] {
        let reply = world
            .send(
                Method::GET,
                "/api/v1/projects",
                Some(token),
                &[("origin", origin)],
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{origin}");
    }
    let fine = world
        .send(
            Method::GET,
            "/api/v1/projects",
            Some(token),
            &[("origin", "http://127.0.0.1:8080")],
            None,
        )
        .await;
    assert_eq!(fine.status, StatusCode::OK);
}

async fn add_issue(pool: &PgPool, project: &str, id: &str, severity: Severity, locations: usize) {
    let project_id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = $1")
        .bind(project)
        .fetch_one(pool)
        .await
        .unwrap();
    let asset: i64 =
        sqlx::query_scalar("SELECT id FROM assets WHERE project_id = $1 AND kind = 'root_domain'")
            .bind(project_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let no_text: &[String] = &[];
    findings::upsert_definition(
        &mut connection,
        &findings::NewDefinition {
            id,
            source: Source::Check,
            category: Category::Website,
            labels: no_text,
            title: id,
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
    for index in 0..locations {
        findings::record_finding(
            &mut connection,
            project_id,
            &findings::Observation {
                asset_id: asset,
                definition_id: id,
                location: &format!("/p{index}"),
                severity,
                confidence: Confidence::Verified,
                evidence: &json!({}),
                run_id: None,
            },
        )
        .await
        .unwrap();
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn issues_are_paged_by_a_keyset_cursor_without_gaps_or_repeats(pool: PgPool) {
    let world = world(pool).await;
    let token = &world.tokens.reader_rw;
    // Ties on severity and on count must still give one stable order.
    for (id, severity, count) in [
        ("check:a.one", Severity::Medium, 2),
        ("check:b.two", Severity::Medium, 2),
        ("check:c.three", Severity::Medium, 1),
        ("check:d.four", Severity::Critical, 1),
        ("check:e.five", Severity::Low, 3),
    ] {
        add_issue(&world.pool, "alpha", id, severity, count).await;
    }
    let all = world
        .get(token, "/api/v1/projects/alpha/issues?limit=100")
        .await
        .data();
    assert!(all["next_after_definition_id"].is_null());
    let expected: Vec<String> = all["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|issue| issue["definition_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(expected.len(), 6, "{expected:?}");
    assert_eq!(expected[0], "check:d.four");

    let mut seen = Vec::new();
    let mut path = "/api/v1/projects/alpha/issues?limit=2".to_owned();
    loop {
        let page = world.get(token, &path).await.data();
        seen.extend(
            page["issues"]
                .as_array()
                .unwrap()
                .iter()
                .map(|issue| issue["definition_id"].as_str().unwrap().to_owned()),
        );
        match page["next_after_definition_id"].as_str() {
            Some(id) => {
                path = format!(
                    "/api/v1/projects/alpha/issues?limit=2&after_severity={}&after_finding_count={}&after_definition_id={id}",
                    page["next_after_severity"], page["next_after_finding_count"]
                )
            }
            None => break,
        }
    }
    assert_eq!(seen, expected);

    for bad in [
        "after_severity=1",
        "after_severity=1&after_finding_count=1",
        "after_severity=9&after_finding_count=1&after_definition_id=x",
        "after_severity=1&after_finding_count=0&after_definition_id=x",
        "after_severity=1&after_finding_count=1&after_definition_id=",
        "limit=0",
        "limit=101",
    ] {
        let reply = world
            .get(token, &format!("/api/v1/projects/alpha/issues?{bad}"))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn automatic_approval_applies_to_names_under_an_owned_root_over_rest(pool: PgPool) {
    let world = world(pool.clone()).await;
    let project: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'alpha'")
        .fetch_one(&pool)
        .await
        .unwrap();
    limes_db::assets::set_auto_approval(&pool, project, true)
        .await
        .unwrap();
    let body = r#"{"assets":[{"kind":"hostname","value":"auto.example.com"},{"kind":"hostname","value":"demo.vercel.app"},{"kind":"ip","value":"8.8.8.8"},{"kind":"root_domain","value":"vercel.app"}]}"#;
    let reply = world
        .post_json(
            &world.tokens.standard_rw,
            "/api/v1/projects/alpha/assets",
            body,
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let results = reply.json()["data"]["results"].clone();
    assert_eq!(results[0]["scope_tier"], "owned_host");
    assert_eq!(results[1]["scope_tier"], "candidate");
    assert_eq!(results[2]["scope_tier"], "candidate");
    assert_eq!(results[3]["status"], "rejected");
    let audited: Vec<String> =
        sqlx::query_scalar("SELECT target FROM audit_events WHERE action = 'asset_auto_approved'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(audited, [results[0]["asset_id"].to_string()]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn assets_are_tagged_over_rest_with_the_write_keys(pool: PgPool) {
    let world = world(pool.clone()).await;
    let path = "/api/v1/projects/alpha/assets/tags";
    let id: i64 = sqlx::query_scalar(
        "SELECT a.id FROM assets a JOIN projects p ON p.id = a.project_id WHERE p.slug = 'alpha' ORDER BY a.id LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let body = json!({"asset_ids": [id], "add": ["demo"]}).to_string();
    let refused = world
        .post_json(&world.tokens.standard_read, path, &body)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let reply = world
        .post_json(&world.tokens.standard_rw, path, &body)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json()["data"]["results"][0]["tags"], json!(["demo"]));
}
