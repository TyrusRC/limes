//! View models and their Askama templates. Templates take these structs, never database rows, so a field such as a
//! password hash cannot reach a page by accident. Every `{{ }}` is auto-escaped; `|safe` is not used.

use askama::Template;
use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use limes_db::api_tokens::TokenSummary;
use limes_db::projects::{Member, Project};
use limes_db::users::User;

/// What the layout needs on every page.
#[derive(Clone, Default)]
pub struct Page {
    /// The session's CSRF token; empty when there is no session. It goes into forms and the `hx-headers` of `<body>`.
    pub csrf_token: String,
    /// The signed-in user's name, for the header.
    pub username: Option<String>,
}

impl Page {
    pub fn anonymous() -> Self {
        Self::default()
    }
}

pub fn render(status: StatusCode, template: &impl Template) -> Response {
    match template.render() {
        Ok(body) => (status, Html(body)).into_response(),
        Err(error) => {
            tracing::error!(%error, "template rendering failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage<'a> {
    page: Page,
    title: &'a str,
    message: &'a str,
}

pub fn message_page(status: StatusCode, page: Page, title: &str, message: &str) -> Response {
    render(
        status,
        &MessagePage {
            page,
            title,
            message,
        },
    )
}

/// The answer for a project that does not exist and for one the caller may not see. One function, so the two
/// can never differ.
pub fn not_found(page: Page) -> Response {
    message_page(
        StatusCode::NOT_FOUND,
        page,
        "Not found",
        "There is nothing here.",
    )
}

pub fn forbidden(page: Page) -> Response {
    message_page(
        StatusCode::FORBIDDEN,
        page,
        "Forbidden",
        "You are not allowed to do this.",
    )
}

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginPage {
    pub page: Page,
    pub next: String,
    pub errors: Vec<String>,
    /// Show the single sign-on button.
    pub sso_enabled: bool,
    /// Show the password form.
    pub local_login: bool,
}

pub struct ProjectLink {
    pub slug: String,
    pub name: String,
}

impl From<Project> for ProjectLink {
    fn from(project: Project) -> Self {
        Self {
            slug: project.slug,
            name: project.name,
        }
    }
}

#[derive(Template)]
#[template(path = "home.html")]
pub struct HomePage {
    pub page: Page,
    pub projects: Vec<ProjectLink>,
    pub is_global_admin: bool,
    pub errors: Vec<String>,
    pub name_value: String,
    pub slug_value: String,
}

#[derive(Template)]
#[template(path = "project.html")]
pub struct ProjectPage {
    pub page: Page,
    pub name: String,
    pub slug: String,
    pub role: &'static str,
    pub can_manage_members: bool,
}

pub struct MemberRow {
    pub user_id: i64,
    pub username: String,
    pub role: &'static str,
}

impl MemberRow {
    pub fn new(member: Member, role: &'static str) -> Self {
        Self {
            user_id: member.user_id,
            username: member.username,
            role,
        }
    }
}

#[derive(Template)]
#[template(path = "members.html")]
pub struct MembersPage {
    pub page: Page,
    pub name: String,
    pub slug: String,
    pub members: Vec<MemberRow>,
    pub roles: [&'static str; 3],
    pub errors: Vec<String>,
}

pub struct UserRow {
    pub username: String,
    pub is_active: bool,
    pub is_global_admin: bool,
}

impl From<User> for UserRow {
    fn from(user: User) -> Self {
        Self {
            username: user.username,
            is_active: user.is_active,
            is_global_admin: user.is_global_admin,
        }
    }
}

#[derive(Template)]
#[template(path = "admin_users.html")]
pub struct AdminUsersPage {
    pub page: Page,
    pub users: Vec<UserRow>,
}

/// A token as listed: no secret and no hash, only what identifies and describes it.
pub struct TokenRow {
    pub id: i64,
    pub public_id: String,
    pub name: String,
    pub scope: String,
    pub expires: String,
    pub last_used: String,
    pub status: &'static str,
    pub is_usable: bool,
}

/// `2026-12-17 10:00:00+00` shown as its date.
fn date_of(timestamp: &str) -> String {
    timestamp.chars().take(10).collect()
}

impl From<TokenSummary> for TokenRow {
    fn from(token: TokenSummary) -> Self {
        let status = if token.burned_at.is_some() {
            "burned"
        } else if token.revoked_at.is_some() {
            "revoked"
        } else if token.is_expired {
            "expired"
        } else {
            "active"
        };
        Self {
            id: token.id,
            is_usable: token.is_usable(),
            expires: token.expires_at.as_deref().map(date_of).unwrap_or_default(),
            last_used: token
                .last_used_at
                .as_deref()
                .map_or_else(|| "never".to_owned(), date_of),
            public_id: token.public_id,
            name: token.name,
            scope: token.scope,
            status,
        }
    }
}

/// The just-created token, shown once.
pub struct NewTokenView {
    pub name: String,
    pub secret: String,
}

#[derive(Template)]
#[template(path = "tokens.html")]
pub struct TokensPage {
    pub page: Page,
    pub tokens: Vec<TokenRow>,
    pub errors: Vec<String>,
    pub new_token: Option<NewTokenView>,
    pub scopes: [&'static str; 2],
    pub lifetimes: [i64; 3],
}
