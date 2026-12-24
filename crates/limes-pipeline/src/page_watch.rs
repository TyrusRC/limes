//! Feeds the page change watch from the probe stage: keeps the accepted page of each web service and raises or
//! closes its finding. Only a probe that got the page itself counts, so a refused or challenged request neither
//! raises nor closes anything. A service that no longer answers at all is closed by the removal of its `http` fact
//! (see [`limes_db::page_watch::close_vanished`]).

use limes_checks::page::{self, Page};
use limes_core::finding::{Confidence, Source, normalise_location};
use limes_db::findings::{self, FindingChange, Observation};
use limes_scanners::HttpService;
use serde_json::json;
use sqlx::PgConnection;

use crate::error::PipelineError;
use crate::ingest::UrlParts;

/// Headers by which an edge says the answer is its own challenge, not the site's page.
const CHALLENGE_HEADERS: [&str; 2] = ["cf-mitigated", "x-amzn-waf-action"];

/// The page a probe can vouch for: a `200` answer of this very service that no edge marked as its own.
fn page_of<'a>(parts: &UrlParts, service: &'a HttpService) -> Option<Page<'a>> {
    // Zero is the simhash of an empty body.
    let body_simhash = service.body_simhash.filter(|hash| *hash != 0)?;
    let is_challenge = service.headers.as_ref().is_some_and(|headers| {
        CHALLENGE_HEADERS
            .iter()
            .any(|name| headers.contains_key(*name))
    });
    // After a redirect to another service (http to https), that service is watched on its own.
    let is_elsewhere = service.final_url.as_deref().is_some_and(|url| {
        UrlParts::parse(url)
            .is_none_or(|last| last.scheme != parts.scheme || last.port != parts.port)
    });
    (service.status == Some(200) && !is_challenge && !is_elsewhere).then(|| Page {
        title: service.title.as_deref().unwrap_or_default(),
        body_simhash,
    })
}

pub(crate) async fn observe(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    parts: &UrlParts,
    service: &HttpService,
) -> Result<Option<i64>, PipelineError> {
    let Some(current) = page_of(parts, service) else {
        return Ok(None);
    };
    let key = format!("{}:{}", parts.scheme, parts.port);
    let title = page::normalise_title(current.title);
    let Some(watch) = limes_db::page_watch::observe(
        connection,
        project_id,
        asset_id,
        &key,
        &title,
        current.body_simhash,
    )
    .await?
    else {
        return Ok(None);
    };
    let accepted = Page {
        title: &watch.accepted_title,
        body_simhash: watch.accepted_simhash,
    };
    let differing_bits = page::differing_bits(accepted.body_simhash, current.body_simhash);
    if differing_bits < page::FAR_BITS {
        // The accepted body is back (or what is there now is close enough to it): proven gone.
        if let Some(finding_id) = watch.finding_id {
            limes_db::page_watch::close(connection, project_id, finding_id).await?;
        }
        return Ok(None);
    }
    // A replaced body under the accepted title raises nothing, and closes nothing either: restoring the title alone
    // proves nothing.
    if !page::is_replaced(accepted, current) {
        return Ok(None);
    }
    let definition =
        limes_checks::definition(page::PAGE_CHANGED).ok_or(PipelineError::InvalidPayload)?;
    crate::checks::seed_definition(connection, definition).await?;
    let location = normalise_location(Source::Check, &service.url, None)
        .map_err(|_| PipelineError::InvalidPayload)?;
    let evidence = json!({
        "url": location,
        "accepted_title": watch.accepted_title,
        "current_title": title,
        "differing_bits_of_64": differing_bits,
    });
    let recorded = findings::record_keyed_finding(
        connection,
        project_id,
        &Observation {
            asset_id,
            definition_id: definition.id,
            location: &location,
            severity: definition.default_severity,
            confidence: Confidence::Likely,
            evidence: &evidence,
            run_id: None,
        },
        &key,
    )
    .await?;
    limes_db::page_watch::link(connection, project_id, asset_id, &key, recorded.id).await?;
    Ok((recorded.change != FindingChange::Seen).then_some(recorded.id))
}
