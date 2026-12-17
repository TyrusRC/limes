//! View models and their Askama templates. Templates take these structs, never database rows, so a field such as a
//! password hash cannot reach a page by accident. Every `{{ }}` is auto-escaped; `|safe` is not used.

use askama::Template;
use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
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
