//! The security graph: the riskiest assets drawn as paths from the internet, left to right, with their open
//! findings hanging below. The layout is computed here and drawn as SVG, so it needs no script and no inline style.

use std::collections::{BTreeSet, HashMap};

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::graph_view::{self, GraphAsset, GraphFinding, GraphLink};
use serde::{Deserialize, Serialize};

use super::support::{base_url, severity_label, shorten};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const LANES: i64 = 8;
const MAX_EXPOSED: usize = 8;
const MAX_FINDINGS: usize = 5;
const PICKER_ASSETS: i64 = 500;
const MAP_ASSETS: i64 = 3000;
const MAP_FINDINGS: usize = 6;

const WIDTH: i32 = 1100;
const X_INTERNET: i32 = 40;
const X_FRONT: i32 = 180;
const X_HOST: i32 = 370;
const X_EXPOSED: i32 = 700;
const RADIUS: i32 = 18;
const EXPOSED_STEP: i32 = 52;
const FINDING_STEP: i32 = 44;
const LANE_GAP: i32 = 36;

#[derive(Debug, Default, Deserialize)]
pub struct GraphQuery {
    asset: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Node {
    x: i32,
    y: i32,
    /// The CSS class that colours it.
    class: String,
    /// Up to five characters drawn inside the circle.
    glyph: String,
    label: String,
    /// The full text, shown on hover.
    title: String,
    href: Option<String>,
    label_x: i32,
    label_y: i32,
    anchor: &'static str,
}

#[derive(Debug, Clone)]
pub struct Edge {
    path: String,
    class: &'static str,
}

#[derive(Debug, Default)]
pub struct Scene {
    width: i32,
    height: i32,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
}

enum Side {
    Above,
    Right,
    Left,
}

#[allow(clippy::too_many_arguments)]
fn node(
    x: i32,
    y: i32,
    class: impl Into<String>,
    glyph: impl Into<String>,
    text: &str,
    href: Option<String>,
    side: &Side,
) -> Node {
    let (label_x, label_y, anchor) = match side {
        Side::Above => (x, y - RADIUS - 8, "middle"),
        Side::Right => (x + RADIUS + 8, y + 4, "start"),
        Side::Left => (x - RADIUS - 8, y + 4, "end"),
    };
    Node {
        x,
        y,
        class: class.into(),
        glyph: glyph.into(),
        label: shorten(text, 44),
        title: text.to_owned(),
        href,
        label_x,
        label_y,
        anchor,
    }
}

fn line(from: (i32, i32), to: (i32, i32), class: &'static str) -> Edge {
    let (x1, y1) = (from.0 + RADIUS, from.1);
    let (x2, y2) = (to.0 - RADIUS, to.1);
    let middle = x1 + (x2 - x1) / 2;
    Edge {
        path: format!("M{x1} {y1} C{middle} {y1} {middle} {y2} {x2} {y2}"),
        class,
    }
}

/// What an asset exposes: services first, then outside names, then technologies; each once.
fn exposed(links: &[&GraphLink]) -> Vec<(&'static str, String, String)> {
    let mut services = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut technologies = BTreeSet::new();
    for link in links.iter().filter(|link| link.edge_kind != "fronted_by") {
        match link.node_kind.as_str() {
            "service" => {
                let (protocol, port) = link.value.split_once(':').unwrap_or(("", &link.value));
                let name = link.service.as_deref().unwrap_or(protocol);
                // Keyed by number so 80 sorts before 443.
                services.insert((
                    port.parse::<u32>().unwrap_or(u32::MAX),
                    port.to_owned(),
                    format!("{name} on {protocol}/{port}"),
                ));
            }
            "tech" => {
                technologies.insert(link.value.clone());
            }
            _ => {
                let takeover = link.labels.iter().any(|label| label == "takeover_capable");
                names.insert((link.value.clone(), takeover));
            }
        }
    }
    services
        .into_iter()
        .map(|(_, port, text)| ("g-service", port, text))
        .chain(names.into_iter().map(|(value, takeover)| {
            let class = if takeover { "g-takeover" } else { "g-external" };
            (class, "DNS".to_owned(), value)
        }))
        .chain(
            technologies
                .into_iter()
                .map(|value| ("g-tech", "</>".to_owned(), value)),
        )
        .collect()
}

/// One lane per asset: internet, what stands in front, the host, what it exposes; findings below the host.
pub fn layout(
    base: &str,
    assets: &[GraphAsset],
    findings: &[GraphFinding],
    links: &[GraphLink],
) -> Scene {
    let mut scene = Scene {
        width: WIDTH,
        ..Scene::default()
    };
    let mut top = 0;
    for asset in assets {
        let y = top + RADIUS + 26;
        let mine: Vec<&GraphLink> = links.iter().filter(|l| l.asset_id == asset.id).collect();
        let problems: Vec<&GraphFinding> =
            findings.iter().filter(|f| f.asset_id == asset.id).collect();
        let worst = problems.iter().map(|f| f.severity).max();
        let path_class = if worst >= Some(3) {
            "g-edge risk"
        } else {
            "g-edge"
        };
        let asset_href = format!("{base}/assets/{}", asset.id);

        scene.nodes.push(node(
            X_INTERNET,
            y,
            "g-internet",
            "WWW",
            "Internet",
            None,
            &Side::Above,
        ));
        let fronts: BTreeSet<&str> = mine
            .iter()
            .filter(|l| l.edge_kind == "fronted_by")
            .map(|l| l.value.as_str())
            .collect();
        if fronts.is_empty() {
            scene
                .edges
                .push(line((X_INTERNET, y), (X_HOST, y), path_class));
        } else {
            let names = fronts.into_iter().collect::<Vec<_>>().join(", ");
            let mut front = node(X_FRONT, y, "g-front", "CDN", &names, None, &Side::Above);
            front.label = shorten(&names, 24);
            scene.nodes.push(front);
            scene
                .edges
                .push(line((X_INTERNET, y), (X_FRONT, y), path_class));
            scene
                .edges
                .push(line((X_FRONT, y), (X_HOST, y), path_class));
        }
        let host_class = worst.map_or_else(
            || "g-host".to_owned(),
            |severity| format!("g-host ring-{}", severity_label(severity)),
        );
        scene.nodes.push(node(
            X_HOST,
            y,
            host_class,
            "HOST",
            &asset.value,
            Some(asset_href.clone()),
            &Side::Above,
        ));

        let targets = exposed(&mine);
        let hidden = targets.len().saturating_sub(MAX_EXPOSED);
        let mut row = y;
        for (class, glyph, text) in targets.into_iter().take(MAX_EXPOSED) {
            scene.nodes.push(node(
                X_EXPOSED,
                row,
                class,
                glyph,
                &text,
                Some(asset_href.clone()),
                &Side::Right,
            ));
            scene
                .edges
                .push(line((X_HOST, y), (X_EXPOSED, row), "g-edge"));
            row += EXPOSED_STEP;
        }
        if hidden > 0 {
            scene.nodes.push(node(
                X_EXPOSED,
                row,
                "g-more",
                format!("+{hidden}"),
                "more, on the asset page",
                Some(asset_href.clone()),
                &Side::Right,
            ));
            row += EXPOSED_STEP;
        }

        // Findings hang under the host, one line per title, with their labels to the left.
        let mut titles: Vec<(&GraphFinding, usize)> = Vec::new();
        for finding in problems {
            match titles.iter_mut().find(|(f, _)| f.title == finding.title) {
                Some((_, count)) => *count += 1,
                None => titles.push((finding, 1)),
            }
        }
        let more = titles.len().saturating_sub(MAX_FINDINGS);
        let mut hang = y;
        for (finding, count) in titles.into_iter().take(MAX_FINDINGS) {
            hang += FINDING_STEP;
            let severity = severity_label(finding.severity);
            let text = if count > 1 {
                format!("{} ({count})", finding.title)
            } else {
                finding.title.clone()
            };
            scene.nodes.push(node(
                X_HOST,
                hang,
                format!("g-finding sev-fill-{severity}"),
                "!",
                &text,
                Some(format!("{base}/findings/{}", finding.id)),
                &Side::Left,
            ));
        }
        if more > 0 {
            hang += FINDING_STEP;
            scene.nodes.push(node(
                X_HOST,
                hang,
                "g-more",
                format!("+{more}"),
                "more findings",
                Some(asset_href),
                &Side::Left,
            ));
        }
        if hang > y {
            scene.edges.push(Edge {
                path: format!("M{X_HOST} {} V{}", y + RADIUS, hang - RADIUS),
                class: path_class,
            });
        }

        top = (row - EXPOSED_STEP).max(hang) + RADIUS + LANE_GAP;
    }
    scene.height = top.max(1);
    scene
}

/// What `static/map.js` draws.
#[derive(Serialize)]
struct MapData {
    base: String,
    hosts: Vec<MapHost>,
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
            name: asset.value,
            sev: -1,
            ..MapHost::default()
        })
        .collect();
    let index: HashMap<i64, usize> = hosts.iter().map(|h| h.id).zip(0..).collect();
    // Worst first already, so the first ones kept are the ones to show.
    for finding in findings {
        let Some(&at) = index.get(&finding.asset_id) else {
            continue;
        };
        let host = &mut hosts[at];
        host.findings += 1;
        host.sev = host.sev.max(finding.severity);
        if host.top.len() < MAP_FINDINGS {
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
    }
}

#[derive(Template)]
#[template(path = "graph.html")]
struct GraphPage {
    page: Page,
    base: String,
    scene: Scene,
    picker: Vec<GraphAsset>,
    selected_asset: i64,
    /// The map as JSON, only on the page that is not focused on one asset.
    map: Option<String>,
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<GraphQuery>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    // An id that is not an asset of this project draws nothing.
    let focus = match query.asset {
        Some(id) => graph_view::asset(&state.pool, project_id, id)
            .await?
            .into_iter()
            .collect(),
        None => graph_view::riskiest_assets(&state.pool, project_id, LANES).await?,
    };
    let ids: Vec<i64> = focus.iter().map(|asset| asset.id).collect();
    let findings = graph_view::open_findings(&state.pool, project_id, &ids).await?;
    let links = graph_view::links(&state.pool, project_id, &ids).await?;
    let base = base_url(&scope);
    let mut picker = graph_view::picker(&state.pool, project_id, PICKER_ASSETS).await?;
    // The focused asset stays selectable even when the list is cut off before it.
    let selected = match (query.asset, focus.first()) {
        (Some(_), Some(asset)) => {
            if !picker.iter().any(|item| item.id == asset.id) {
                picker.insert(0, asset.clone());
            }
            asset.id
        }
        _ => 0,
    };
    let map = if query.asset.is_none() {
        let assets = graph_view::inventory(&state.pool, project_id, MAP_ASSETS).await?;
        let ids: Vec<i64> = assets.iter().map(|asset| asset.id).collect();
        let findings = graph_view::open_findings(&state.pool, project_id, &ids).await?;
        let links = graph_view::links(&state.pool, project_id, &ids).await?;
        // Strings and numbers only: serialising cannot fail, and without it the static drawing stays.
        serde_json::to_string(&map_data(&base, assets, findings, links)).ok()
    } else {
        None
    };
    Ok(views::render(
        StatusCode::OK,
        &GraphPage {
            map,
            page: principal.page_in(&scope, Section::Graph),
            scene: layout(&base, &focus, &findings, &links),
            base,
            picker,
            selected_asset: selected,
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
        }
    }

    fn host() -> Vec<GraphAsset> {
        vec![GraphAsset {
            id: 1,
            value: "a.example".to_owned(),
        }]
    }

    #[test]
    fn a_lane_runs_from_the_internet_to_what_the_host_exposes() {
        let links = [
            link("runs", "tech", "nginx"),
            link("serves", "service", "tcp:443"),
            link("serves", "service", "tcp:80"),
            link("fronted_by", "tech", "cloudflare"),
        ];
        let findings = [finding(5, 4, "Bad"), finding(6, 4, "Bad")];
        let scene = layout("/projects/p", &host(), &findings, &links);
        let labels: Vec<&str> = scene.nodes.iter().map(|n| n.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Internet",
                "cloudflare",
                "a.example",
                "tcp on tcp/80",
                "tcp on tcp/443",
                "nginx",
                "Bad (2)"
            ]
        );
        assert!(scene.edges.iter().any(|e| e.class == "g-edge risk"));
        assert!(scene.nodes.iter().all(|n| n.y < scene.height));
    }

    #[test]
    fn long_lists_are_folded_and_a_quiet_host_has_no_risk_edge() {
        let links: Vec<GraphLink> = (0..MAX_EXPOSED + 3)
            .map(|i| link("runs", "tech", &format!("t{i:02}")))
            .collect();
        let scene = layout("/projects/p", &host(), &[], &links);
        assert!(scene.nodes.iter().any(|n| n.glyph == "+3"));
        assert!(scene.edges.iter().all(|e| e.class == "g-edge"));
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
    }

    #[test]
    fn nothing_to_draw_gives_an_empty_scene() {
        let scene = layout("/projects/p", &[], &[], &[]);
        assert!(scene.nodes.is_empty() && scene.edges.is_empty());
    }
}
