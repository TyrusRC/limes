//! The route table. Both the router and the OpenAPI document are built from it, so a route cannot exist without
//! being documented. Every entry names the shared operation it runs (the same function an MCP tool runs), what
//! kind of call it is, and the parameter type that is validated for it.

use std::{future::Future, pin::Pin};

use limes_query::{Kind, Scope, Surface, ToolFailure, briefing, feeds, read, write};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub const SLUG_PARAM: &str = "slug";
pub const ID_PARAM: &str = "id";
const INVALID_PARAMETERS: &str = "invalid or unknown parameter";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
        }
    }
}

/// What a handler receives: the validated request, as a query string (reads) or a JSON object (writes). The
/// project slug and the path id are put in by the dispatcher, never read from the caller's own text.
pub struct Input {
    pub form: String,
    pub json: Option<Value>,
}

impl Input {
    pub fn parse<P: DeserializeOwned>(&self) -> Result<P, ToolFailure> {
        let parsed = match &self.json {
            Some(value) => serde_json::from_value(value.clone()).ok(),
            None => serde_urlencoded::from_str(&self.form).ok(),
        };
        parsed.ok_or(ToolFailure::Invalid(INVALID_PARAMETERS))
    }
}

pub type RunFuture = Pin<Box<dyn Future<Output = Result<Value, ToolFailure>> + Send>>;
pub type Runner = fn(Scope, Input) -> RunFuture;

#[derive(Clone, Copy)]
pub struct Route {
    pub method: Method,
    pub path: &'static str,
    pub operation: &'static str,
    pub summary: &'static str,
    pub kind: Kind,
    /// The field of the parameter type that the `{id}` path segment fills.
    pub id_field: Option<&'static str>,
    /// The JSON schema of the parameter type, for the OpenAPI document.
    pub schema: Option<fn() -> Value>,
    /// `None` only for the OpenAPI document itself.
    pub run: Option<Runner>,
}

impl Route {
    pub fn has_project(&self) -> bool {
        self.path.contains("{slug}")
    }
}

fn schema_of<P: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(P)).unwrap_or(Value::Null)
}

/// A reader that takes parameters, `function(&scope, &params)`.
macro_rules! with_params {
    ($params:ty, $function:path) => {
        (
            Some(schema_of::<$params> as fn() -> Value),
            Some(
                (|scope: Scope, input: Input| -> RunFuture {
                    Box::pin(async move {
                        let params: $params = input.parse()?;
                        $function(&scope, &params).await
                    })
                }) as Runner,
            ),
        )
    };
}

/// A write that takes parameters, `function(&scope, &params, Surface::Api)`.
macro_rules! write_params {
    ($params:ty, $function:path) => {
        (
            Some(schema_of::<$params> as fn() -> Value),
            Some(
                (|scope: Scope, input: Input| -> RunFuture {
                    Box::pin(async move {
                        let params: $params = input.parse()?;
                        $function(&scope, &params, Surface::Api).await
                    })
                }) as Runner,
            ),
        )
    };
}

/// A reader that takes only the project, `function(&scope)`; unknown parameters are still refused.
macro_rules! project_only {
    ($function:path) => {
        (
            Some(schema_of::<read::ProjectParams> as fn() -> Value),
            Some(
                (|scope: Scope, input: Input| -> RunFuture {
                    Box::pin(async move {
                        let _: read::ProjectParams = input.parse()?;
                        $function(&scope).await
                    })
                }) as Runner,
            ),
        )
    };
}

/// The parameter schema and the runner of a route.
type Handling = (Option<fn() -> Value>, Option<Runner>);

fn route(
    method: Method,
    path: &'static str,
    operation: &'static str,
    summary: &'static str,
    kind: Kind,
    id_field: Option<&'static str>,
    (schema, run): Handling,
) -> Route {
    Route {
        method,
        path,
        operation,
        summary,
        kind,
        id_field,
        schema,
        run,
    }
}

/// Every route of the API.
pub fn route_table() -> Vec<Route> {
    use Kind::{Read, Write};
    use Method::{Get, Post};
    vec![
        route(
            Get,
            "/api/v1/openapi.json",
            "openapi",
            "This document.",
            Read,
            None,
            (None, None),
        ),
        route(
            Get,
            "/api/v1/projects",
            "list_projects",
            "The projects you can access, with your role in each.",
            Read,
            None,
            (
                None,
                Some(
                    (|scope: Scope, _input: Input| -> RunFuture {
                        Box::pin(async move { read::list_projects(&scope).await })
                    }) as Runner,
                ),
            ),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}",
            "get_project",
            "One project with open findings by severity.",
            Read,
            None,
            project_only!(briefing::get_project),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/score",
            "get_score",
            "The latest security score.",
            Read,
            None,
            project_only!(read::get_score),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/context",
            "get_project_context",
            "A compact briefing of the project.",
            Read,
            None,
            with_params!(briefing::ContextParams, briefing::get_project_context),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/assets",
            "list_assets",
            "Assets, oldest first, in pages.",
            Read,
            None,
            with_params!(read::ListAssetsParams, read::list_assets),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/assets/{id}",
            "get_asset",
            "One asset with facts, history and open findings.",
            Read,
            Some("asset_id"),
            with_params!(read::AssetParams, read::get_asset),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/assets/{id}/context",
            "get_asset_context",
            "One asset with graph neighbours and blast radius.",
            Read,
            Some("asset_id"),
            with_params!(read::AssetParams, briefing::get_asset_context),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/findings",
            "list_findings",
            "Findings, most severe first, in pages, with filters.",
            Read,
            None,
            with_params!(read::ListFindingsParams, read::list_findings),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/findings/{id}",
            "get_finding",
            "One finding with description, remediation and capped evidence.",
            Read,
            Some("finding_id"),
            with_params!(read::FindingParams, read::get_finding),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/issues",
            "list_issues",
            "Open issues grouped by finding definition, worst first, in pages.",
            Read,
            None,
            with_params!(feeds::ListIssuesParams, feeds::list_issues),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/scan-runs",
            "list_scan_runs",
            "Scan runs, newest first, in pages.",
            Read,
            None,
            with_params!(read::ListRunsParams, read::list_scan_runs),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/scan-runs/{id}",
            "get_scan_run",
            "One scan run with its jobs.",
            Read,
            Some("run_id"),
            with_params!(feeds::RunParams, feeds::get_scan_run),
        ),
        route(
            Post,
            "/api/v1/projects/{slug}/scan-runs",
            "start_scan",
            "Start a scan of an owned root domain, or of an authorised host outside them. Needs a read_write token, the standard role and writes enabled.",
            Write,
            None,
            write_params!(write::StartScanParams, write::start_scan),
        ),
        route(
            Post,
            "/api/v1/projects/{slug}/scan-runs/{id}/stop",
            "stop_scan",
            "Stop a running scan. Needs a read_write token, the standard role and writes enabled.",
            Write,
            Some("run_id"),
            write_params!(write::StopScanParams, write::stop_scan),
        ),
        route(
            Post,
            "/api/v1/projects/{slug}/assets",
            "add_assets",
            "Add up to 50 assets for review. Needs a read_write token, the standard role and writes enabled.",
            Write,
            None,
            write_params!(write::AddAssetsParams, write::add_assets),
        ),
        route(
            Post,
            "/api/v1/projects/{slug}/assets/tags",
            "tag_assets",
            "Add and remove tags on up to 50 assets. Needs a read_write token, the standard role and writes enabled.",
            Write,
            None,
            write_params!(write::TagAssetsParams, write::tag_assets),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/attack-paths",
            "list_attack_paths",
            "Attack paths with why they matter and how to break them.",
            Read,
            None,
            with_params!(feeds::ListAttackPathsParams, feeds::list_attack_paths),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/remediation",
            "list_remediation",
            "Remediation requests, newest first, in pages.",
            Read,
            None,
            with_params!(feeds::ListRemediationParams, feeds::list_remediation),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/changes",
            "list_change_events",
            "The change feed, newest first, in pages.",
            Read,
            None,
            with_params!(feeds::ListChangeEventsParams, feeds::list_change_events),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/monitoring/ct",
            "list_ct_sightings",
            "Certificate Transparency sightings, newest first, in pages.",
            Read,
            None,
            with_params!(feeds::ListCtParams, feeds::list_ct_sightings),
        ),
        route(
            Get,
            "/api/v1/projects/{slug}/search",
            "search",
            "Literal text search over asset values and finding titles.",
            Read,
            None,
            with_params!(feeds::SearchParams, feeds::search),
        ),
    ]
}
