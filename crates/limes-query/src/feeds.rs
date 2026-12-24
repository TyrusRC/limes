//! Feeds and details beyond the first read tools: scan run detail, issues, attack paths, remediation requests,
//! change events, Certificate Transparency sightings and text search. Same rules as [`crate::read`]: a [`Scope`],
//! validated bounded parameters, a cleaned JSON value out.

use limes_db::{briefing, findings, remediation, scans};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    failure::ToolFailure,
    output::{clean_text, clean_value},
    read::{optional_cursor, page_size, positive_id, severity_name},
    scope::Scope,
};

const MAX_KIND_CHARS: usize = 60;
const MIN_SEARCH_CHARS: usize = 2;
const MAX_SEARCH_CHARS: usize = 100;
const DEFAULT_SEARCH_HITS: u32 = 20;
const MAX_SEARCH_HITS: u32 = 50;
const MAX_TIMESTAMP_CHARS: usize = 40;
/// Issue groups returned at most: the worst ones, since groups have no stable keyset.
const MAX_DEFINITION_ID_CHARS: usize = 200;
const MAX_JOBS_SHOWN: usize = 50;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunParams {
    /// The project's slug.
    pub project: String,
    pub run_id: i64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListIssuesParams {
    /// The project's slug.
    pub project: String,
    /// Cursor from the previous page: all of `next_after_severity`, `next_after_finding_count` and
    /// `next_after_definition_id`, or none of them.
    pub after_severity: Option<i16>,
    pub after_finding_count: Option<i64>,
    pub after_definition_id: Option<String>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListAttackPathsParams {
    /// The project's slug.
    pub project: String,
    /// Include paths whose finding is fixed, waived or a false positive (default false: unresolved only).
    pub include_resolved: Option<bool>,
    /// Return paths with a finding id greater than this (the `next_after_finding_id` of the previous page).
    pub after_finding_id: Option<i64>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListRemediationParams {
    /// The project's slug.
    pub project: String,
    /// One of open, in_progress, resolved, verified, wont_fix.
    pub status: Option<String>,
    /// Only active requests past their due date (most overdue first, no paging).
    pub overdue: Option<bool>,
    /// Return requests with an id below this (the `next_before_id` of the previous page).
    pub before_id: Option<i64>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListChangeEventsParams {
    /// The project's slug.
    pub project: String,
    /// Only events of this kind, for example dns_changed or ct_new_name.
    pub kind: Option<String>,
    /// Only events at or after this time (RFC 3339, or a date such as 2026-01-31).
    pub since: Option<String>,
    /// Return events with an id below this (the `next_before_id` of the previous page).
    pub before_id: Option<i64>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListCtParams {
    /// The project's slug.
    pub project: String,
    /// Return sightings with an id below this (the `next_before_id` of the previous page).
    pub before_id: Option<i64>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchParams {
    /// The project's slug.
    pub project: String,
    /// Text to look for, 2 to 100 characters, matched literally and case-insensitively.
    pub query: String,
    /// Hits per kind, 1 to 50 (default 20).
    pub limit: Option<u32>,
}

/// A time filter, checked for shape here and for value by the database.
pub(crate) async fn checked_timestamp<'a>(
    scope: &Scope,
    text: Option<&'a str>,
) -> Result<Option<&'a str>, ToolFailure> {
    let Some(text) = text else {
        return Ok(None);
    };
    let is_shaped = text.len() <= MAX_TIMESTAMP_CHARS
        && text.starts_with(|character: char| character.is_ascii_digit())
        && text
            .chars()
            .all(|character| character.is_ascii_digit() || "-:+.TZ ".contains(character));
    if is_shaped && briefing::is_valid_timestamp(&scope.pool, text).await? {
        Ok(Some(text))
    } else {
        Err(ToolFailure::Invalid(
            "since must be an RFC 3339 time or a date",
        ))
    }
}

pub async fn get_scan_run(scope: &Scope, params: &RunParams) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let run_id = positive_id(params.run_id)?;
    let run = scans::find_run(&scope.pool, project_id, run_id)
        .await?
        .ok_or(ToolFailure::NotFound)?;
    let jobs = scans::list_scan_jobs(&scope.pool, project_id, run_id).await?;
    let shown: Vec<Value> = jobs
        .iter()
        .take(MAX_JOBS_SHOWN)
        .map(|job| {
            json!({
                "id": job.id, "asset_id": job.asset_id, "stage": job.stage, "status": job.status,
                "attempt": job.attempt, "failed": job.error.is_some(),
            })
        })
        .collect();
    Ok(clean_value(&json!({
        "id": run.id, "root_asset_id": run.root_asset_id, "mode": run.mode, "status": run.status,
        "trigger": run.trigger, "created_at": run.created_at, "started_at": run.started_at,
        "finished_at": run.finished_at,
        // Stored errors can carry tool output, so only a short class leaves.
        "error": run.error.as_deref().map(|_| crate::read::RUN_FAILED_CODE),
        "jobs": shown, "jobs_total": jobs.len(),
    })))
}

pub async fn list_issues(scope: &Scope, params: &ListIssuesParams) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let after = match (
        params.after_severity,
        params.after_finding_count,
        params.after_definition_id.as_deref(),
    ) {
        (None, None, None) => None,
        (Some(severity), Some(count), Some(definition_id))
            if (0..=4).contains(&severity)
                && count > 0
                && !definition_id.is_empty()
                && definition_id.len() <= MAX_DEFINITION_ID_CHARS =>
        {
            Some(findings::IssueCursor {
                severity,
                finding_count: count,
                definition_id: definition_id.to_owned(),
            })
        }
        _ => {
            return Err(ToolFailure::Invalid(
                "send all of after_severity (0 to 4), after_finding_count and after_definition_id, or none",
            ));
        }
    };
    let groups =
        findings::list_issue_groups_page(&scope.pool, scope.project_id()?, after.as_ref(), limit)
            .await?;
    let next = (groups.len() as i64 == limit)
        .then(|| groups.last().map(findings::IssueGroup::cursor))
        .flatten();
    let items: Vec<Value> = groups
        .into_iter()
        .map(|group| {
            json!({
                "definition_id": group.definition_id, "title": group.title, "category": group.category,
                "worst_severity": severity_name(group.worst_severity),
                "finding_count": group.finding_count, "asset_count": group.asset_count,
                "informational": group.informational, "provisional": group.provisional,
                "manual": group.manual,
            })
        })
        .collect();
    Ok(clean_value(&json!({
        "issues": items,
        "next_after_severity": next.as_ref().map(|cursor| cursor.severity),
        "next_after_finding_count": next.as_ref().map(|cursor| cursor.finding_count),
        "next_after_definition_id": next.as_ref().map(|cursor| cursor.definition_id.as_str()),
    })))
}

pub async fn list_attack_paths(
    scope: &Scope,
    params: &ListAttackPathsParams,
) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let after = optional_cursor(params.after_finding_id)?.unwrap_or(0);
    let rows = briefing::attack_paths_page(
        &scope.pool,
        scope.project_id()?,
        !params.include_resolved.unwrap_or(false),
        after,
        limit,
    )
    .await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|row| row.finding_id))
        .flatten();
    let items: Vec<Value> = rows.iter().map(attack_path_json).collect();
    Ok(clean_value(
        &json!({"attack_paths": items, "next_after_finding_id": next}),
    ))
}

pub(crate) fn attack_path_json(row: &briefing::AttackPathRow) -> Value {
    json!({
        "finding_id": row.finding_id, "rule_id": row.rule_id, "title": row.title,
        "severity": severity_name(row.severity), "status": row.status,
        "asset_id": row.asset_id, "asset": row.asset_value,
        "nodes": row.node_count, "edges": row.edge_count,
        "contributing_finding_ids": row.contributing_finding_ids,
        "why_it_matters": row.why_it_matters, "remediation": row.remediation,
        "evaluated_at": row.evaluated_at,
    })
}

pub(crate) fn request_json(row: &remediation::RequestRow) -> Value {
    json!({
        "id": row.id, "title": row.title, "status": row.status, "priority": row.priority,
        "owner": row.owner,
        "due_date": row.due_date, "is_overdue": row.is_overdue, "findings": row.item_count,
        "findings_fixed": row.fixed_count, "ready_to_verify": row.is_ready_to_verify(),
        "created_at": row.created_at,
    })
}

pub async fn list_remediation(
    scope: &Scope,
    params: &ListRemediationParams,
) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let limit = page_size(params.limit)?;
    if params.overdue.unwrap_or(false) {
        let rows = remediation::list_overdue(&scope.pool, project_id, limit).await?;
        let items: Vec<Value> = rows.iter().map(request_json).collect();
        return Ok(clean_value(
            &json!({"remediation_requests": items, "next_before_id": null}),
        ));
    }
    let status = params
        .status
        .as_deref()
        .map(str::parse::<remediation::RequestStatus>)
        .transpose()
        .map_err(|_| ToolFailure::Invalid("unknown remediation status"))?;
    let before = optional_cursor(params.before_id)?.unwrap_or(0);
    let rows = remediation::list_requests(&scope.pool, project_id, status, before, limit).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|row| row.id))
        .flatten();
    let items: Vec<Value> = rows.iter().map(request_json).collect();
    Ok(clean_value(
        &json!({"remediation_requests": items, "next_before_id": next}),
    ))
}

fn is_valid_event_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= MAX_KIND_CHARS
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(crate) fn event_json(row: &briefing::ChangeEventRow) -> Value {
    json!({
        "id": row.id, "kind": row.kind, "asset_id": row.asset_id, "asset": row.asset_value,
        "severity": severity_name(row.severity), "title": row.title, "detail": row.detail,
        "created_at": row.created_at,
    })
}

pub async fn list_change_events(
    scope: &Scope,
    params: &ListChangeEventsParams,
) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let before = optional_cursor(params.before_id)?.filter(|id| *id > 0);
    if let Some(kind) = params.kind.as_deref()
        && !is_valid_event_kind(kind)
    {
        return Err(ToolFailure::Invalid("unknown event kind"));
    }
    let since = checked_timestamp(scope, params.since.as_deref()).await?;
    let rows = briefing::change_events_page(
        &scope.pool,
        scope.project_id()?,
        params.kind.as_deref(),
        since,
        before.unwrap_or(i64::MAX),
        limit,
    )
    .await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|row| row.id))
        .flatten();
    let items: Vec<Value> = rows.iter().map(event_json).collect();
    Ok(clean_value(
        &json!({"change_events": items, "next_before_id": next}),
    ))
}

pub async fn list_ct_sightings(scope: &Scope, params: &ListCtParams) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let before = optional_cursor(params.before_id)?.filter(|id| *id > 0);
    let rows = briefing::sightings_page(
        &scope.pool,
        scope.project_id()?,
        before.unwrap_or(i64::MAX),
        limit,
    )
    .await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|row| row.id))
        .flatten();
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id, "root": row.root, "names": row.names, "other_names": row.other_names,
                "wildcard": row.wildcard, "issuer": row.issuer, "not_after": row.not_after,
                "first_seen_at": row.first_seen_at,
            })
        })
        .collect();
    Ok(clean_value(
        &json!({"ct_sightings": items, "next_before_id": next}),
    ))
}

pub async fn search(scope: &Scope, params: &SearchParams) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let query = params.query.trim();
    let length = query.chars().count();
    if !(MIN_SEARCH_CHARS..=MAX_SEARCH_CHARS).contains(&length)
        || query.chars().any(char::is_control)
    {
        return Err(ToolFailure::Invalid(
            "query must be 2 to 100 characters without control characters",
        ));
    }
    let hits = match params.limit {
        None => i64::from(DEFAULT_SEARCH_HITS),
        Some(limit) if (1..=MAX_SEARCH_HITS).contains(&limit) => i64::from(limit),
        Some(_) => return Err(ToolFailure::Invalid("limit must be between 1 and 50")),
    };
    let asset_hits = briefing::search_assets(&scope.pool, project_id, query, hits).await?;
    let finding_hits = briefing::search_findings(&scope.pool, project_id, query, hits).await?;
    let assets: Vec<Value> = asset_hits
        .iter()
        .map(|asset| json!({"id": asset.id, "kind": asset.kind, "value": asset.value, "scope_tier": asset.scope_tier}))
        .collect();
    let found: Vec<Value> = finding_hits
        .iter()
        .map(|finding| {
            json!({
                "id": finding.id, "asset_id": finding.asset_id, "asset": finding.asset_value,
                "title": finding.title, "severity": severity_name(finding.severity), "status": finding.status,
            })
        })
        .collect();
    Ok(clean_value(&json!({
        "query": clean_text(query, MAX_SEARCH_CHARS),
        "assets": assets, "findings": found,
        "note": "Hits are capped; narrow the query to see others.",
    })))
}
