//! The attack paths page: the map of how the internet reaches each asset (drawn by `static/map.js`), the combined
//! weaknesses and the blast radius of a chosen asset.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::graph_view::{self, GraphAsset, GraphFinding, GraphLink};
use serde::{Deserialize, Serialize};

use super::{
    attack_paths::{self, DEPTHS, PathRow, Radius},
    support::base_url,
};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const PICKER_ASSETS: i64 = 500;
const MAP_ASSETS: i64 = 3000;
const MAP_FINDINGS: usize = 6;

#[derive(Debug, Default, Deserialize)]
pub struct GraphQuery {
    asset: Option<i64>,
    depth: Option<String>,
    after: Option<i64>,
}

/// What `static/map.js` draws.
#[derive(Serialize)]
struct MapData {
    base: String,
    hosts: Vec<MapHost>,
    /// Why a high or critical finding matters and how to fix it, by title.
    advice: BTreeMap<String, (String, String)>,
}

#[derive(Serialize, Default)]
struct MapHost {
    id: i64,
    name: String,
    /// The worst open severity, -1 without findings.
    sev: i16,
    findings: usize,
    /// The worst few findings.
    top: Vec<MapFinding>,
    front: BTreeSet<String>,
    ips: BTreeSet<String>,
    cnames: BTreeSet<String>,
    takeover: bool,
    services: BTreeSet<String>,
    tech: BTreeSet<String>,
}

#[derive(Serialize)]
struct MapFinding {
    id: i64,
    sev: i16,
    title: String,
}

fn map_data(
    base: &str,
    assets: Vec<GraphAsset>,
    findings: Vec<GraphFinding>,
    links: Vec<GraphLink>,
) -> MapData {
    let mut hosts: Vec<MapHost> = assets
        .into_iter()
        .map(|asset| MapHost {
            id: asset.id,
            // An address asset is its own address: nothing resolves to it by name.
            ips: asset
                .value
                .parse::<IpAddr>()
                .iter()
                .map(IpAddr::to_string)
                .collect(),
            name: asset.value,
            sev: -1,
            ..MapHost::default()
        })
        .collect();
    let index: HashMap<i64, usize> = hosts.iter().map(|h| h.id).zip(0..).collect();
    let mut advice = BTreeMap::new();
    // Worst first already, so the first ones kept are the ones to show.
    for finding in findings {
        let Some(&at) = index.get(&finding.asset_id) else {
            continue;
        };
        let host = &mut hosts[at];
        host.findings += 1;
        host.sev = host.sev.max(finding.severity);
        if host.top.len() < MAP_FINDINGS {
            if finding.severity >= 3 {
                advice
                    .entry(finding.title.clone())
                    .or_insert((finding.why_it_matters, finding.remediation));
            }
            host.top.push(MapFinding {
                id: finding.id,
                sev: finding.severity,
                title: finding.title,
            });
        }
    }
    for link in links {
        let Some(&at) = index.get(&link.asset_id) else {
            continue;
        };
        let host = &mut hosts[at];
        match (link.edge_kind.as_str(), link.node_kind.as_str()) {
            ("fronted_by", _) => {
                host.front.insert(link.value);
            }
            (_, "service") => {
                let (protocol, port) = link.value.split_once(':').unwrap_or(("", &link.value));
                let name = link.service.as_deref().unwrap_or(protocol);
                host.services.insert(format!("{name} {port}"));
            }
            (_, "tech") => {
                host.tech.insert(link.value);
            }
            ("resolves_to", _) => {
                host.ips.insert(link.value);
            }
            _ => {
                host.takeover |= link.labels.iter().any(|label| label == "takeover_capable");
                host.cnames.insert(link.value);
            }
        }
    }
    MapData {
        base: base.to_owned(),
        hosts,
        advice,
    }
}

#[derive(Template)]
#[template(path = "graph.html")]
struct GraphPage {
    page: Page,
    base: String,
    picker: Vec<GraphAsset>,
    selected_asset: i64,
    /// An asset was asked for that is not one of this project.
    asset_missing: bool,
    /// What the script draws, as JSON; `None` when there is no asset.
    map: Option<String>,
    rows: Vec<PathRow>,
    next_query: Option<String>,
    depths: &'static [&'static str],
    selected_depth: String,
    radius: Option<Radius>,
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<GraphQuery>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let paths = attack_paths::load(
        &state,
        project_id,
        query.after,
        query.asset,
        query.depth.as_deref(),
    )
    .await?;
    let base = base_url(&scope);
    let mut picker = graph_view::picker(&state.pool, project_id, PICKER_ASSETS).await?;
    // An id that is not an asset of this project draws nothing.
    let (assets, selected) = match query.asset {
        Some(id) => {
            let focus = graph_view::asset(&state.pool, project_id, id).await?;
            // The focused asset stays selectable even when the list is cut off before it.
            if let Some(asset) = &focus
                && !picker.iter().any(|item| item.id == asset.id)
            {
                picker.insert(0, asset.clone());
            }
            let selected = focus.as_ref().map_or(0, |asset| asset.id);
            (focus.into_iter().collect(), selected)
        }
        None => (
            graph_view::inventory(&state.pool, project_id, MAP_ASSETS).await?,
            0,
        ),
    };
    let map = if assets.is_empty() {
        None
    } else {
        let ids: Vec<i64> = assets.iter().map(|asset| asset.id).collect();
        let findings = graph_view::open_findings(&state.pool, project_id, &ids).await?;
        let links = graph_view::links(&state.pool, project_id, &ids).await?;
        // Strings and numbers only: serialising cannot fail.
        serde_json::to_string(&map_data(&base, assets, findings, links)).ok()
    };
    Ok(views::render(
        StatusCode::OK,
        &GraphPage {
            map,
            page: principal.page_in(&scope, Section::AttackPaths),
            base,
            picker,
            selected_asset: selected,
            asset_missing: query.asset.is_some() && selected == 0,
            rows: paths.rows,
            next_query: paths.next_query,
            depths: &DEPTHS,
            selected_depth: paths.selected_depth,
            radius: paths.radius,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(edge_kind: &str, node_kind: &str, value: &str) -> GraphLink {
        GraphLink {
            asset_id: 1,
            edge_kind: edge_kind.to_owned(),
            node_kind: node_kind.to_owned(),
            value: value.to_owned(),
            service: None,
            labels: vec![],
        }
    }

    fn finding(id: i64, severity: i16, title: &str) -> GraphFinding {
        GraphFinding {
            asset_id: 1,
            id,
            severity,
            title: title.to_owned(),
            why_it_matters: format!("why {title}"),
            remediation: format!("fix {title}"),
        }
    }

    fn host() -> Vec<GraphAsset> {
        vec![GraphAsset {
            id: 1,
            value: "a.example".to_owned(),
        }]
    }

    #[test]
    fn an_address_asset_is_its_own_address() {
        let asset = GraphAsset {
            id: 1,
            value: "203.0.113.7".to_owned(),
        };
        let data = map_data("/projects/p", vec![asset], vec![], vec![]);
        assert!(data.hosts[0].ips.contains("203.0.113.7"));
        assert!(
            map_data("/projects/p", host(), vec![], vec![]).hosts[0]
                .ips
                .is_empty()
        );
    }

    #[test]
    fn the_map_keeps_addresses_apart_from_outside_names() {
        let links = vec![
            link("resolves_to", "external", "203.0.113.7"),
            link("cname", "external", "acme.github.io"),
            link("fronted_by", "tech", "cloudflare"),
            link("serves", "service", "tcp:443"),
        ];
        let data = map_data(
            "/projects/p",
            host(),
            vec![finding(1, 1, "a"), finding(2, 4, "b")],
            links,
        );
        let [only] = data.hosts.as_slice() else {
            panic!("one host");
        };
        assert_eq!((only.sev, only.findings), (4, 2));
        assert!(only.ips.contains("203.0.113.7") && only.cnames.contains("acme.github.io"));
        assert!(only.front.contains("cloudflare") && only.services.contains("tcp 443"));
        // Advice travels only for what an attack path can start from.
        assert_eq!(data.advice.keys().collect::<Vec<_>>(), ["b"]);
    }
}
