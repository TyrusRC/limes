//! Shared helpers: a real router over a `sqlx::test` database, driven with `oneshot`.
#![allow(dead_code)]

pub mod idp;

use std::net::SocketAddr;

use axum::{
    Router,
    body::Body,
    extract::connect_info::MockConnectInfo,
    http::{Method, Request, Response, header},
};
use http_body_util::BodyExt;
use limes_auth::{password::hash_password, session};
use limes_core::role::Role;
use limes_crypto::LoginTokenSigner;
use limes_db::{projects, users};
use limes_web::{App, AppState, WebConfig};
use sqlx::PgPool;
use tower::ServiceExt;

pub const HOST: &str = "limes.example.com";
pub const PASSWORD: &str = "correct horse battery staple";
pub const PLAIN_COOKIE: &str = "limes_session";

pub struct TestApp {
    pub router: Router,
    pub pool: PgPool,
    pub routes: Vec<limes_web::RouteInfo>,
}

pub fn config(cookie_secure: bool) -> WebConfig {
    WebConfig {
        allowed_hosts: vec![HOST.to_owned()],
        cookie_secure,
        trusted_proxies: Vec::new(),
    }
}

pub fn app(pool: PgPool) -> TestApp {
    app_with(pool, config(false))
}

pub fn signer() -> LoginTokenSigner {
    LoginTokenSigner::new(b"test master key of 32 bytes......")
}

pub fn app_with(pool: PgPool, config: WebConfig) -> TestApp {
    app_with_state(AppState::new(pool, config, signer()))
}

pub fn app_with_state(state: AppState) -> TestApp {
    let pool = state.pool.clone();
    let App { router, routes } = limes_web::build(state);
    let peer: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    TestApp {
        router: router.layer(MockConnectInfo(peer)),
        pool,
        routes,
    }
}

/// A browser: its cookie and the CSRF token of its session.
#[derive(Clone, Default)]
pub struct Client {
    pub cookie: Option<String>,
    pub csrf: Option<String>,
}

impl TestApp {
    pub async fn send(&self, request: Request<Body>) -> Response<Body> {
        self.router.clone().oneshot(request).await.unwrap()
    }

    pub async fn get(&self, client: &Client, uri: &str) -> Response<Body> {
        self.send(request(Method::GET, uri, client, None)).await
    }

    /// A POST with the client's CSRF token in the form body.
    pub async fn post(
        &self,
        client: &Client,
        uri: &str,
        fields: &[(&str, &str)],
    ) -> Response<Body> {
        let mut all: Vec<(&str, &str)> = Vec::new();
        if let Some(token) = client.csrf.as_deref() {
            all.push(("csrf_token", token));
        }
        all.extend_from_slice(fields);
        self.send(request(Method::POST, uri, client, Some(form_body(&all))))
            .await
    }

    /// A browser that has opened the login page: no cookie, but the signed token of the form.
    pub async fn anonymous(&self) -> Client {
        let response = self.get(&Client::default(), "/login").await;
        assert!(
            session_cookie(&response).is_none(),
            "the login page must not start a session"
        );
        let html = text(response).await;
        Client {
            cookie: None,
            csrf: Some(csrf_from(&html)),
        }
    }

    /// A browser signed in as this user, without going through the login form.
    pub async fn signed_in(&self, user_id: i64) -> Client {
        let (id, live) = session::start(&self.pool, Some(user_id)).await.unwrap();
        Client {
            cookie: Some(format!("{PLAIN_COOKIE}={}", id.as_str())),
            csrf: Some(live.csrf_token),
        }
    }
}

pub fn request(method: Method, uri: &str, client: &Client, body: Option<String>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, HOST);
    if let Some(cookie) = &client.cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

pub fn form_body(fields: &[(&str, &str)]) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

pub async fn text(response: Response<Body>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub fn header_value(response: &Response<Body>, name: &str) -> String {
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing header {name}"))
        .to_str()
        .unwrap()
        .to_owned()
}

pub fn location(response: &Response<Body>) -> String {
    header_value(response, "location")
}

/// `name=value` of the first session cookie the response sets.
pub fn session_cookie(response: &Response<Body>) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.contains("limes_session="))
        .map(|value| value.split(';').next().unwrap().to_owned())
}

pub fn csrf_from(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html.find(marker).expect("page has a csrf field") + marker.len();
    html[start..].split('"').next().unwrap().to_owned()
}

pub async fn user(pool: &PgPool, name: &str, is_global_admin: bool) -> i64 {
    let hash = hash_password(PASSWORD).unwrap();
    users::create(
        pool,
        &users::NewUser {
            username: name,
            email: None,
            password_hash: Some(&hash),
            is_global_admin,
        },
    )
    .await
    .unwrap()
    .id
}

/// A user whose password hash is a dummy, for tests that never log in through the form (hashing is slow).
pub async fn user_without_password(pool: &PgPool, name: &str, is_global_admin: bool) -> i64 {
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

pub async fn project(pool: &PgPool, slug: &str, name: &str, admin: i64) -> i64 {
    projects::create(pool, slug, name, admin).await.unwrap().id
}

pub async fn member(pool: &PgPool, project_id: i64, user_id: i64, role: Role) {
    projects::set_member_role(pool, project_id, user_id, role)
        .await
        .unwrap();
}
