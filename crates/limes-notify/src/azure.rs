//! Azure DevOps work items, for Azure DevOps Services and Server. The title ends with a random reference; a retry
//! finds a work item whose reply was lost by asking for that reference with WIQL. The title is used because it is
//! searchable at once (long text fields are indexed later) and needs no permission to create tags.

use crate::tracker::{NewIssue, read_reply};
use crate::{HttpTransport, SendError, single_line};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use limes_net::vet_url;
use serde_json::{Value, json};

/// 6.0 is served by Azure DevOps Services and by Server 2020 and later.
const API_VERSION: &str = "6.0";
const DEFAULT_TYPE: &str = "Issue";
const SERVICES_HOST: &str = "dev.azure.com";
const MAX_BASE_CHARS: usize = 200;
const MAX_PROJECT_CHARS: usize = 64;
const MAX_TYPE_CHARS: usize = 50;
const MAX_AREA_CHARS: usize = 400;
/// The limit of `System.Title`, counted in UTF-16 units.
const MAX_TITLE_UNITS: usize = 255;
/// Characters that Azure DevOps refuses in the names of projects and areas.
const REFUSED_IN_NAMES: &str = "/\\:*?\"<>|;#$%&{},+=[]~";

fn is_name(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with(['.', '_'])
        && !text.ends_with('.')
        && !text
            .chars()
            .any(|c| c.is_control() || REFUSED_IN_NAMES.contains(c))
}

/// The non-secret settings, normalised.
pub(crate) fn validate(config: &Value) -> Result<Value, &'static str> {
    let text = |key: &str| {
        config
            .get(key)
            .and_then(Value::as_str)
            .map_or("", str::trim)
    };
    // A collection of an Azure DevOps Server may have a space in its name; the URL policy takes none unencoded.
    let url = vet_url(&text("base_url").replace(' ', "%20"))
        .map_err(|_| "Enter the organization URL.")?;
    if url.scheme() != "https" || url.query().is_some() || url.fragment().is_some() {
        return Err("The organization URL must be a plain https URL.");
    }
    let base = url.as_str().trim_end_matches('/');
    let segments = url.path().split('/').filter(|s| !s.is_empty()).count();
    let is_services = url
        .host_str()
        .is_some_and(|host| host.trim_end_matches('.') == SERVICES_HOST);
    if is_services && segments != 1 {
        return Err("Give the address as https://dev.azure.com/your-organization.");
    }
    if base.len() > MAX_BASE_CHARS {
        return Err("The URL is too long.");
    }
    let project = text("project");
    if project.chars().count() > MAX_PROJECT_CHARS || !is_name(project) {
        return Err("Give the name of the Azure DevOps project.");
    }
    let work_item_type = Some(text("work_item_type"))
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_TYPE);
    let is_type = work_item_type.chars().count() <= MAX_TYPE_CHARS
        && work_item_type
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'));
    if !is_type {
        return Err("The work item type has unexpected characters.");
    }
    let area_path = text("area_path").trim_matches('\\');
    if !area_path.is_empty()
        && (area_path.chars().count() > MAX_AREA_CHARS || !area_path.split('\\').all(is_name))
    {
        return Err("Give the area path as Project\\Area.");
    }
    Ok(json!({
        "base_url": base,
        "project": project,
        "work_item_type": work_item_type,
        "area_path": area_path,
    }))
}

/// Percent-encodes everything but unreserved characters, for one segment of a URL path.
fn segment(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// A WIQL string literal: a quote inside it is doubled.
fn wiql_literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

struct Project<'a> {
    /// The web address of the project.
    web: String,
    base: &'a str,
    name: String,
    work_item_type: &'a str,
    area_path: &'a str,
    authorization: String,
}

impl<'a> Project<'a> {
    fn new(config: &'a Value, token: &str) -> Result<Self, SendError> {
        let text = |key: &str| {
            config
                .get(key)
                .and_then(Value::as_str)
                .ok_or(SendError::permanent("not_configured"))
        };
        let base = text("base_url")?;
        let name = segment(text("project")?);
        Ok(Self {
            web: format!("{base}/{name}"),
            base,
            name,
            work_item_type: text("work_item_type")?,
            area_path: text("area_path")?,
            // A personal access token is the password of an empty user name.
            authorization: format!("Basic {}", STANDARD.encode(format!(":{token}"))),
        })
    }

    fn api(&self, path: &str) -> String {
        format!("{}/{}/_apis/wit/{path}", self.base, self.name)
    }

    async fn request(
        &self,
        http: &dyn HttpTransport,
        url: &str,
        body: Option<(&str, &[u8])>,
    ) -> Result<Value, SendError> {
        let content_type = body.map_or("application/json", |(content_type, _)| content_type);
        let headers = [
            ("content-type", content_type),
            ("accept", "application/json"),
            ("authorization", self.authorization.as_str()),
        ];
        let reply = http
            .exchange(url, &headers, body.map(|(_, bytes)| bytes))
            .await?;
        // A token that is wrong or expired gets 401, or 203 with a sign-in page.
        if matches!(reply.status, 203 | 401) {
            return Err(SendError::permanent("http_401"));
        }
        read_reply(&reply)
    }

    /// Built from the number, so that nothing in a reply becomes a link.
    fn work_item_url(&self, item: &Value) -> Result<String, SendError> {
        let id = item
            .get("id")
            .and_then(Value::as_u64)
            .ok_or(SendError::transient("bad_reply"))?;
        Ok(format!("{}/_workitems/edit/{id}", self.web))
    }

    async fn find(
        &self,
        http: &dyn HttpTransport,
        marker: &str,
    ) -> Result<Option<String>, SendError> {
        let query = format!(
            "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project \
             AND [System.Title] CONTAINS {}",
            wiql_literal(marker)
        );
        let url = self.api(&format!("wiql?$top=1&api-version={API_VERSION}"));
        let body = json!({ "query": query }).to_string();
        let reply = self
            .request(http, &url, Some(("application/json", body.as_bytes())))
            .await?;
        let items = reply
            .get("workItems")
            .and_then(Value::as_array)
            .ok_or(SendError::transient("bad_reply"))?;
        items
            .first()
            .map(|item| self.work_item_url(item))
            .transpose()
    }
}

/// The title, shortened so that the reference always fits after it.
fn title_of(issue: &NewIssue<'_>, marker: &str) -> String {
    let suffix = format!(" [{marker}]");
    let room = MAX_TITLE_UNITS.saturating_sub(suffix.len());
    let mut units = 0;
    let mut title: String = format!("[Limes] [{}] {}", issue.severity, single_line(issue.title))
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= room
        })
        .collect();
    title.push_str(&suffix);
    title
}

/// Returns the address of the work item with this reference, creating it first if the project has none.
pub(crate) async fn open_work_item(
    config: &Value,
    token: &str,
    issue: &NewIssue<'_>,
    http: &dyn HttpTransport,
) -> Result<String, SendError> {
    let project = Project::new(config, token)?;
    let marker = format!("limes-ref:{}", issue.reference);
    if !issue.is_first_attempt
        && let Some(url) = project.find(http, &marker).await?
    {
        return Ok(url);
    }
    let mut description = format!("<div>Severity: {}</div>", html_escape(issue.severity));
    if let Some(link) = issue.link {
        let link = html_escape(link);
        description.push_str(&format!(
            "<div>Finding: <a href=\"{link}\">{link}</a></div>"
        ));
    }
    let field = |name: &str, value: &str| json!({ "op": "add", "path": format!("/fields/{name}"), "value": value });
    let mut patch = vec![
        field("System.Title", &title_of(issue, &marker)),
        field("System.Description", &description),
    ];
    // The form of a bug shows Repro Steps in place of the description.
    if project.work_item_type.eq_ignore_ascii_case("bug") {
        patch.push(field("Microsoft.VSTS.TCM.ReproSteps", &description));
    }
    if !project.area_path.is_empty() {
        patch.push(field("System.AreaPath", project.area_path));
    }
    let url = project.api(&format!(
        "workitems/${}?api-version={API_VERSION}",
        segment(project.work_item_type)
    ));
    let body = Value::from(patch).to_string();
    let reply = project
        .request(
            http,
            &url,
            Some(("application/json-patch+json", body.as_bytes())),
        )
        .await?;
    project.work_item_url(&reply)
}

/// The test button: reads the work item type with the token and creates nothing.
pub(crate) async fn check_access(
    config: &Value,
    token: &str,
    http: &dyn HttpTransport,
) -> Result<(), SendError> {
    let project = Project::new(config, token)?;
    let url = project.api(&format!(
        "workitemtypes/{}?api-version={API_VERSION}",
        segment(project.work_item_type)
    ));
    project.request(http, &url, None).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(base: &str, project: &str, area: &str) -> Result<Value, &'static str> {
        validate(&json!({ "base_url": base, "project": project, "area_path": area }))
    }

    #[test]
    fn settings_are_checked_and_normalised() {
        let ok = config(
            "https://dev.azure.com/acme/",
            "Web Shop",
            "Web Shop\\Edge\\",
        )
        .unwrap();
        assert_eq!(ok["base_url"], "https://dev.azure.com/acme");
        assert_eq!(ok["work_item_type"], "Issue");
        assert_eq!(ok["area_path"], "Web Shop\\Edge");
        assert!(
            config(
                "https://devops.example.com/tfs/Default Collection",
                "Sec",
                ""
            )
            .is_ok()
        );
        for base in [
            "",
            "http://dev.azure.com/acme",
            "https://dev.azure.com",
            "https://dev.azure.com/acme/project",
            "https://10.0.0.1/tfs",
            "https://u:p@dev.azure.com/acme",
            "https://dev.azure.com/acme?x=1",
        ] {
            assert!(config(base, "Sec", "").is_err(), "{base}");
        }
        for project in ["", "a/b", "..", "a?b", "a#b", "a%2F", "a\nb"] {
            assert!(
                config("https://dev.azure.com/acme", project, "").is_err(),
                "{project:?}"
            );
        }
        assert!(config("https://dev.azure.com/acme", "Sec", "Sec\\\\x").is_err());
        let typed = json!({ "base_url": "https://dev.azure.com/acme", "project": "Sec", "work_item_type": "Bug?x" });
        assert!(validate(&typed).is_err());
    }

    #[test]
    fn text_for_queries_pages_and_paths_is_escaped() {
        assert_eq!(wiql_literal("a' OR 'b"), "'a'' OR ''b'");
        assert_eq!(
            html_escape("<a href='x'>&\""),
            "&lt;a href=&#39;x&#39;&gt;&amp;&quot;"
        );
        assert_eq!(segment("Web Shop/?#"), "Web%20Shop%2F%3F%23");
    }

    #[test]
    fn a_long_title_keeps_the_reference() {
        let title = "\u{1f600}".repeat(400);
        let issue = NewIssue {
            title: &title,
            severity: "high",
            link: None,
            reference: "r",
            since: "",
            is_first_attempt: true,
        };
        let made = title_of(&issue, "limes-ref:r");
        assert!(made.encode_utf16().count() <= MAX_TITLE_UNITS);
        assert!(made.ends_with(" [limes-ref:r]"), "{made}");
    }
}
