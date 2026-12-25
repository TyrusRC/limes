//! View models and their Askama templates. Templates take these structs, never database rows, so a field such as a
//! password hash cannot reach a page by accident. Every `{{ }}` is auto-escaped; `|safe` is not used.

use askama::Template;
use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use limes_db::api_tokens::TokenSummary;
use limes_db::projects::{Member, Project};
use std::sync::Arc;

use crate::{filters, flash::Flash, pages::support::Sorter};

/// What the layout needs on every page.
#[derive(Clone, Default)]
pub struct Page {
    /// The session's CSRF token; empty when there is no session. It goes into forms and the `hx-headers` of `<body>`.
    pub csrf_token: String,
    /// The signed-in user's name, for the header.
    pub username: Option<String>,
    /// A one-time notice from the previous request.
    pub flash: Option<Flash>,
    /// The projects the user may open, for the switcher in the header.
    pub projects: Arc<Vec<ProjectLink>>,
    /// Set on pages inside a project: its name and the section links.
    pub project: Option<ProjectNav>,
    /// Set on pages inside a project when no worker is alive.
    pub no_worker: bool,
    /// Offers the links to the instance pages (users, system, audit).
    pub is_global_admin: bool,
    /// Offers the links to the workers and tool pages (global admins and auditors).
    pub reads_instance: bool,
    /// Which of the links outside projects is this page, for example `users`; empty for none.
    pub here: &'static str,
}

/// The project a page belongs to and the links between its sections.
#[derive(Clone)]
pub struct ProjectNav {
    pub name: String,
    pub slug: String,
    pub items: Vec<NavItem>,
    /// The pages under Settings, as tabs; empty outside them.
    pub settings: Vec<NavItem>,
    pub is_archived: bool,
}

#[derive(Clone)]
pub struct NavItem {
    pub label: &'static str,
    /// The icon's name in `src/icons.svg`.
    pub icon: &'static str,
    pub href: String,
    pub is_current: bool,
    /// The group heading, set on the first link of each group.
    pub heading: Option<&'static str>,
    /// An unread count shown next to the label, already capped (`99+`); `None` when there is nothing to show.
    pub badge: Option<String>,
}

const MAX_BADGE_COUNT: i64 = 99;

fn badge_text(count: i64) -> Option<String> {
    match count {
        i64::MIN..=0 => None,
        1..=MAX_BADGE_COUNT => Some(count.to_string()),
        _ => Some(format!("{MAX_BADGE_COUNT}+")),
    }
}

/// The sections of a project, in navigation order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Overview,
    Targets,
    Subsidiaries,
    Vendors,
    Assets,
    Technologies,
    Review,
    Scans,
    Findings,
    AttackPaths,
    Monitoring,
    Lookalikes,
    Changes,
    Remediation,
    Notifications,
    Reports,
    Integrations,
    AlertRules,
    ScanIdentity,
    Sla,
    Exclusions,
    Zones,
    RemediationRules,
    Members,
    Audit,
    LeakedCredentials,
    Settings,
    /// Reached from the search box in the header, so it has no link of its own.
    Search,
}

/// The four navigation groups the shell is moving to. The sidebar still shows the older headings
/// ([`Section::heading`]) until it is rebuilt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the sidebar does not use it yet")
)]
enum NavGroup {
    Overview,
    AttackSurface,
    Security,
    Management,
}

impl Section {
    /// Where the section belongs; `None` for one without a link.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the sidebar does not use it yet")
    )]
    fn group(self) -> Option<NavGroup> {
        match self {
            Self::Overview | Self::Notifications => Some(NavGroup::Overview),
            Self::Targets
            | Self::Subsidiaries
            | Self::Assets
            | Self::Technologies
            | Self::Review
            | Self::AttackPaths
            | Self::Monitoring
            | Self::Lookalikes
            | Self::LeakedCredentials
            | Self::Vendors
            | Self::Changes => Some(NavGroup::AttackSurface),
            Self::Findings | Self::Remediation | Self::Reports => Some(NavGroup::Security),
            Self::Scans
            | Self::Integrations
            | Self::AlertRules
            | Self::ScanIdentity
            | Self::Sla
            | Self::Exclusions
            | Self::Zones
            | Self::RemediationRules
            | Self::Members
            | Self::Audit
            | Self::Settings => Some(NavGroup::Management),
            Self::Search => None,
        }
    }

    fn is_admin_only(self) -> bool {
        matches!(
            self,
            Self::Members
                | Self::Integrations
                | Self::AlertRules
                | Self::ScanIdentity
                | Self::Sla
                | Self::Exclusions
                | Self::Zones
                | Self::RemediationRules
                | Self::Audit
                | Self::LeakedCredentials
                | Self::Settings
        )
    }

    const ALL: [(Self, &'static str, &'static str); 27] = [
        (Self::Overview, "Overview", ""),
        (Self::Findings, "Findings", "/findings"),
        (Self::AttackPaths, "Attack paths", "/attack-paths"),
        (Self::Targets, "Targets", "/targets"),
        (Self::Subsidiaries, "Subsidiaries", "/subsidiaries"),
        (Self::Vendors, "Vendors", "/vendors"),
        (Self::Assets, "Assets", "/assets"),
        (Self::Technologies, "Technologies", "/assets/technologies"),
        (Self::Review, "Review", "/review"),
        (Self::Scans, "Scans", "/scans"),
        (Self::Monitoring, "Monitoring", "/monitoring"),
        (Self::Lookalikes, "Lookalike domains", "/lookalikes"),
        (Self::Changes, "Changes", "/changes"),
        (Self::Remediation, "Remediation", "/remediation"),
        (Self::Notifications, "Notifications", "/notifications"),
        (Self::Reports, "Reports", "/reports"),
        (Self::Settings, "Project", "/settings"),
        (Self::Integrations, "Integrations", "/integrations"),
        (Self::AlertRules, "Alert rules", "/alert-rules"),
        (Self::ScanIdentity, "Scan identity", "/scan-identity"),
        (Self::Exclusions, "Exclusions", "/exclusions"),
        (Self::Zones, "Internal zones", "/zones"),
        (Self::Sla, "SLA policy", "/sla"),
        (
            Self::RemediationRules,
            "Remediation rules",
            "/remediation-rules",
        ),
        (Self::Members, "Members", "/members"),
        (Self::Audit, "Audit log", "/audit"),
        (
            Self::LeakedCredentials,
            "Leaked credentials",
            "/leaked-credentials",
        ),
    ];

    /// The navigation group a section starts, if it is the first of one.
    fn heading(self) -> Option<&'static str> {
        match self {
            Self::Overview => Some("Posture"),
            Self::Targets => Some("Inventory"),
            Self::Remediation => Some("Respond"),
            _ => None,
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Overview => "layout-dashboard",
            Self::Findings => "shield-alert",
            Self::AttackPaths => "route",
            Self::Targets => "globe",
            Self::Subsidiaries | Self::Vendors => "building-2",
            Self::Assets => "boxes",
            Self::Technologies => "cpu",
            Self::Review => "inbox",
            Self::Scans => "radar",
            Self::Monitoring => "activity",
            Self::Changes => "history",
            Self::Remediation => "wrench",
            Self::Notifications => "bell",
            Self::Reports => "file-text",
            Self::Integrations => "plug",
            Self::AlertRules => "siren",
            Self::ScanIdentity => "fingerprint",
            Self::Sla => "calendar-clock",
            Self::Exclusions => "ban",
            Self::Zones => "network",
            Self::RemediationRules => "list-checks",
            Self::Members => "users",
            Self::Audit => "scroll-text",
            Self::Settings => "sliders-horizontal",
            Self::Search => "search",
            Self::Lookalikes => "globe",
            Self::LeakedCredentials => "fingerprint",
        }
    }

    /// The links for `slug`. The pages under Settings are only offered to admins: one link in the sidebar leads to
    /// them, and on each of them `settings` holds the way to the others.
    pub fn nav(
        self,
        name: &str,
        slug: &str,
        can_manage: bool,
        unread_notifications: i64,
    ) -> ProjectNav {
        let link = |(section, label, path): &(Self, &'static str, &'static str)| NavItem {
            label,
            icon: section.icon(),
            href: format!("/projects/{slug}{path}"),
            is_current: *section == self,
            heading: section.heading(),
            badge: if *section == Self::Notifications {
                badge_text(unread_notifications)
            } else {
                None
            },
        };
        let (settings, sections): (Vec<_>, Vec<_>) = Self::ALL
            .iter()
            .partition(|(section, _, _)| section.is_admin_only());
        let mut items: Vec<NavItem> = sections.into_iter().map(link).collect();
        if can_manage {
            items.push(NavItem {
                label: "Settings",
                icon: "settings",
                href: format!("/projects/{slug}/settings"),
                is_current: self.is_admin_only(),
                heading: Some("Project"),
                badge: None,
            });
        }
        let settings = if can_manage && self.is_admin_only() {
            settings.into_iter().map(link).collect()
        } else {
            Vec::new()
        };
        ProjectNav {
            name: name.to_owned(),
            slug: slug.to_owned(),
            items,
            settings,
            is_archived: false,
        }
    }
}

impl Page {
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// Marks one of the links outside projects as the current page.
    pub fn at(mut self, here: &'static str) -> Self {
        self.here = here;
        self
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
    /// The name on the single sign-on button; `None` shows no button.
    pub sso_label: Option<String>,
    /// Show the password form.
    pub local_login: bool,
}

#[derive(Clone)]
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

/// A project on the start page, with how it stands.
pub struct ProjectCard {
    pub link: ProjectLink,
    pub score: Option<i16>,
    pub grade: Option<String>,
    pub urgent_findings: i64,
    pub assets: i64,
    pub last_scan: Option<String>,
}

#[derive(Template)]
#[template(path = "home.html")]
pub struct HomePage {
    pub page: Page,
    pub projects: Vec<ProjectCard>,
    /// Archived projects the reader may restore.
    pub archived: Vec<ProjectLink>,
    pub is_global_admin: bool,
    pub errors: Vec<String>,
    pub name_value: String,
    pub slug_value: String,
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
    pub sort: Sorter,
    pub roles: [&'static str; 3],
    pub errors: Vec<String>,
}

#[derive(Template)]
#[template(path = "admin_system.html")]
pub struct AdminSystemPage {
    pub page: Page,
    pub online: Vec<limes_db::system::Worker>,
    pub offline: Vec<limes_db::system::Worker>,
    pub counts: Vec<limes_db::system::JobCount>,
    pub failed: Vec<limes_db::system::FailedJob>,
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
    /// Copy-ready commands that contain the secret; they are rendered on the creation answer only.
    pub snippets: Vec<Snippet>,
}

/// One command to copy, with a label for it.
pub struct Snippet {
    pub label: &'static str,
    pub command: String,
}

#[derive(Template)]
#[template(path = "tokens.html")]
pub struct TokensPage {
    pub page: Page,
    pub tokens: Vec<TokenRow>,
    pub sort: Sorter,
    pub errors: Vec<String>,
    pub new_token: Option<NewTokenView>,
    pub scopes: [&'static str; 2],
    pub lifetimes: [i64; 3],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_linked_section_is_in_a_navigation_group() {
        for (section, label, _) in Section::ALL {
            assert!(section.group().is_some(), "{label}");
        }
    }
}
