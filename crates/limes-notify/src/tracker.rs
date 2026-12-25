//! GitHub and GitLab issues (Azure DevOps work items are in [`crate::azure`]). The issue carries a title, a severity, a link to Limes and a random reference; the
//! reference is how a retry finds an issue that was opened although its reply never arrived.

use crate::{HttpTransport, SendError, azure};
use limes_db::alerts::IntegrationKind;
use limes_net::{Fetched, vet_url};
use serde_json::{Value, json};

const GITHUB_WEB: &str = "https://github.com";
const GITHUB_API: &str = "https://api.github.com";
const GITLAB_WEB: &str = "https://gitlab.com";
const MAX_BASE_CHARS: usize = 200;
const MAX_REPOSITORY_CHARS: usize = 200;
/// GitLab groups may be nested; this is far more than anyone uses.
const MAX_SEGMENTS: usize = 10;
const MAX_TITLE_CHARS: usize = 250;
/// How many pages of recently created GitHub issues are searched for the reference before giving up.
const LOOKUP_PAGES: usize = 10;
const PAGE_SIZE: usize = 30;
/// Waits after a rate limit that names no time, and the shortest and longest waits obeyed.
const DEFAULT_LIMIT_SECONDS: u64 = 5 * 60;
const MIN_LIMIT_SECONDS: u64 = 30;
const MAX_LIMIT_SECONDS: u64 = 24 * 60 * 60;

/// The non-secret settings, normalised. An empty base address means the public service. A self-hosted address
/// must be a public https address: requests only go through the guarded client.
pub(crate) fn validate(kind: IntegrationKind, config: &Value) -> Result<Value, &'static str> {
    if kind == IntegrationKind::AzureDevops {
        return azure::validate(config);
    }
    let text = |key: &str| config.get(key).and_then(Value::as_str).map(str::trim);
    let is_github = kind == IntegrationKind::Github;
    let public = if is_github { GITHUB_WEB } else { GITLAB_WEB };
    let base = text("base_url")
        .filter(|v| !v.is_empty())
        .unwrap_or(public)
        .trim_end_matches('/');
    let url = vet_url(base).map_err(|_| "That is not an acceptable public URL.")?;
    if url.scheme() != "https" || url.query().is_some() || url.fragment().is_some() {
        return Err("The server address must be a plain https URL.");
    }
    // `www.`, `api.` and capital letters all mean the public service, which has one API address.
    let is_public_github = matches!(
        url.host_str().map(|host| host.trim_end_matches('.')),
        Some("github.com" | "www.github.com" | "api.github.com")
    );
    let base = if is_github && is_public_github && url.port().is_none() {
        GITHUB_WEB
    } else {
        base
    };
    if base.len() > MAX_BASE_CHARS {
        return Err("The URL is too long.");
    }
    let repository = text("repository").unwrap_or_default().trim_matches('/');
    let segments: Vec<&str> = repository.split('/').collect();
    let is_segment = |s: &&str| {
        !matches!(*s, "" | "." | "..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    };
    let count_is_right = if is_github {
        segments.len() == 2
    } else {
        (2..=MAX_SEGMENTS).contains(&segments.len())
    };
    if repository.len() > MAX_REPOSITORY_CHARS
        || !count_is_right
        || !segments.iter().all(is_segment)
    {
        return Err(if is_github {
            "Give the repository as owner/name."
        } else {
            "Give the project as group/name."
        });
    }
    Ok(json!({ "base_url": base, "repository": repository }))
}

struct Tracker<'a> {
    kind: IntegrationKind,
    web: &'a str,
    repository: &'a str,
    authorization: String,
}

impl<'a> Tracker<'a> {
    fn new(kind: IntegrationKind, config: &'a Value, token: &str) -> Result<Self, SendError> {
        let text = |key: &str| {
            config
                .get(key)
                .and_then(Value::as_str)
                .ok_or(SendError::permanent("not_configured"))
        };
        Ok(Self {
            kind,
            web: text("base_url")?,
            repository: text("repository")?,
            authorization: if kind == IntegrationKind::Github {
                format!("Bearer {token}")
            } else {
                token.to_owned()
            },
        })
    }

    /// The API address of the repository or project.
    fn api(&self) -> String {
        let (web, repository) = (self.web, self.repository);
        if self.kind != IntegrationKind::Github {
            format!("{web}/api/v4/projects/{}", repository.replace('/', "%2F"))
        } else if web == GITHUB_WEB {
            format!("{GITHUB_API}/repos/{repository}")
        } else {
            format!("{web}/api/v3/repos/{repository}")
        }
    }

    fn headers(&self) -> [(&str, &str); 3] {
        let authorization = if self.kind == IntegrationKind::Github {
            "authorization"
        } else {
            "private-token"
        };
        [
            ("content-type", "application/json"),
            ("accept", "application/json"),
            (authorization, &self.authorization),
        ]
    }

    async fn request(
        &self,
        http: &dyn HttpTransport,
        url: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, SendError> {
        read_reply(&http.exchange(url, &self.headers(), body).await?)
    }

    /// The address of an issue, built from its number so that nothing in a reply becomes a link.
    fn issue_url(&self, issue: &Value) -> Result<String, SendError> {
        let (key, path) = if self.kind == IntegrationKind::Github {
            ("number", "issues")
        } else {
            ("iid", "-/issues")
        };
        let number = issue
            .get(key)
            .and_then(Value::as_u64)
            .ok_or(SendError::transient("bad_reply"))?;
        Ok(format!("{}/{}/{path}/{number}", self.web, self.repository))
    }

    async fn find(
        &self,
        http: &dyn HttpTransport,
        marker: &str,
        since: &str,
    ) -> Result<Option<String>, SendError> {
        let (field, pages) = if self.kind == IntegrationKind::Github {
            ("body", LOOKUP_PAGES)
        } else {
            ("description", 1)
        };
        for page in 1..=pages {
            let url = if self.kind == IntegrationKind::Github {
                format!(
                    "{}/issues?state=all&sort=created&direction=desc&since={since}&per_page={PAGE_SIZE}&page={page}",
                    self.api()
                )
            } else {
                format!(
                    "{}/issues?scope=all&in=description&search={}",
                    self.api(),
                    marker.replace(':', "%3A")
                )
            };
            let reply = self.request(http, &url, None).await?;
            let issues = reply.as_array().ok_or(SendError::transient("bad_reply"))?;
            let found = issues.iter().find(|issue| {
                issue
                    .get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|text| text.contains(marker))
            });
            if let Some(issue) = found {
                return self.issue_url(issue).map(Some);
            }
            // Newest first: once an issue is older than the claim, the rest are too.
            let is_past_claim = issues.iter().any(|issue| {
                issue
                    .get("created_at")
                    .and_then(Value::as_str)
                    .is_some_and(|created| created < since)
            });
            if self.kind != IntegrationKind::Github || issues.len() < PAGE_SIZE || is_past_claim {
                return Ok(None);
            }
        }
        // Too many issues to be sure that there is none: better no issue than two.
        Err(SendError::transient("lookup_incomplete"))
    }
}

/// The JSON of a successful tracker reply, or what the failure means for a retry.
pub(crate) fn read_reply(reply: &Fetched) -> Result<Value, SendError> {
    if let Some(seconds) = rate_limit_wait(reply) {
        return Err(SendError::rate_limited(seconds));
    }
    match reply.status {
        200..=299 => {
            serde_json::from_slice(&reply.body).map_err(|_| SendError::transient("bad_reply"))
        }
        300..=399 => Err(SendError::permanent("redirect_refused")),
        403 => Err(SendError::permanent("http_403")),
        500..=599 => Err(SendError::transient("http_5xx")),
        _ => Err(SendError::permanent("http_4xx")),
    }
}

/// How long to wait, when the reply is a rate limit. GitHub also uses 403, which without rate-limit headers is a
/// refusal that no retry will change.
fn rate_limit_wait(reply: &Fetched) -> Option<u32> {
    let is_exhausted = reply.rate_limit_remaining == Some(0);
    let is_limit = reply.status == 429
        || (reply.status == 403 && (reply.retry_after_seconds.is_some() || is_exhausted));
    if !is_limit {
        return None;
    }
    let until_reset = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        reply
            .rate_limit_reset
            .filter(|_| is_exhausted)
            .map(|reset| reset.saturating_sub(now))
    };
    let seconds = reply
        .retry_after_seconds
        .or_else(until_reset)
        .unwrap_or(DEFAULT_LIMIT_SECONDS)
        .clamp(MIN_LIMIT_SECONDS, MAX_LIMIT_SECONDS);
    u32::try_from(seconds).ok()
}

pub(crate) struct NewIssue<'a> {
    pub title: &'a str,
    pub severity: &'a str,
    pub link: Option<&'a str>,
    /// Random and stored before the first request.
    pub reference: &'a str,
    /// No issue with this reference can have been opened before this time (UTC, RFC 3339).
    pub since: &'a str,
    /// Nothing was ever sent for this reference, so there is nothing to look up.
    pub is_first_attempt: bool,
}

/// Returns the address of the issue with this reference, opening it first if the tracker has none.
pub(crate) async fn open_issue(
    kind: IntegrationKind,
    config: &Value,
    token: &str,
    issue: &NewIssue<'_>,
    http: &dyn HttpTransport,
) -> Result<String, SendError> {
    if kind == IntegrationKind::AzureDevops {
        return azure::open_work_item(config, token, issue, http).await;
    }
    let tracker = Tracker::new(kind, config, token)?;
    let marker = format!("limes-ref:{}", issue.reference);
    if !issue.is_first_attempt
        && let Some(url) = tracker.find(http, &marker, issue.since).await?
    {
        return Ok(url);
    }
    let title: String = format!(
        "[Limes] [{}] {}",
        issue.severity,
        crate::single_line(issue.title)
    )
    .chars()
    .take(MAX_TITLE_CHARS)
    .collect();
    let mut body = format!("Severity: {}\n", issue.severity);
    if let Some(link) = issue.link {
        body.push_str(&format!("Finding: {link}\n"));
    }
    body.push_str(&format!("\n{marker}\n"));
    let field = if kind == IntegrationKind::Github {
        "body"
    } else {
        "description"
    };
    let payload = json!({ "title": title, field: body }).to_string();
    let url = format!("{}/issues", tracker.api());
    let reply = tracker
        .request(http, &url, Some(payload.as_bytes()))
        .await?;
    tracker.issue_url(&reply)
}

/// The test button: reads the repository with the token and opens nothing.
pub(crate) async fn check_access(
    kind: IntegrationKind,
    config: &Value,
    token: &str,
    http: &dyn HttpTransport,
) -> Result<(), SendError> {
    if kind == IntegrationKind::AzureDevops {
        return azure::check_access(config, token, http).await;
    }
    let tracker = Tracker::new(kind, config, token)?;
    tracker
        .request(http, &tracker.api(), None)
        .await
        .map(|_| ())
}
