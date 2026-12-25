//! The project overview: how bad things are, what needs attention, what to fix first and what changed.

use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{
    briefing,
    dashboard::{self, TargetProblem, WeekChanges, WeekTotal},
    findings,
    inventory::{self, PortFilter, Slice, TechnologyFilter},
    manual_findings,
    overview::{self, CategoryView, PreviewView, SnapshotRow},
};

use super::support::{base_url, query_string, severity_label};
use crate::{
    AppState,
    error::AppError,
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const HISTORY_ROWS: i64 = 30;
const FIX_FIRST_ROWS: usize = 5;
const HOST_ROWS: i64 = 8;
const PORT_ROWS: i64 = 8;
const ACTIVITY_ROWS: i64 = 8;
const TREND_WEEKS: i32 = 12;
/// Target names written out in one "needs attention" line.
const NAMED_TARGETS: usize = 2;
/// The width of every bar chart's coordinate system.
const BAR_WIDTH: i64 = 1000;
const SEVERITY_ORDER: [(usize, &str); 5] = [
    (4, "critical"),
    (3, "high"),
    (2, "medium"),
    (1, "low"),
    (0, "info"),
];

pub struct SeverityCount {
    pub label: &'static str,
    pub count: i64,
    pub href: String,
}

/// A labelled number that links to the list behind it. `width` is its bar against the largest of its group.
pub struct Item {
    pub label: String,
    pub count: i64,
    pub href: String,
    pub width: i64,
    /// The colour of the bar; empty for a neutral one.
    pub class: &'static str,
}

pub struct FixRow {
    pub title: String,
    pub severity: &'static str,
    pub assets: i64,
    /// Points the rating gains, and points all assets gain together.
    pub gain: u16,
    pub asset_gain: u32,
    pub href: String,
    pub manual: bool,
    /// An open finding of this issue has a CVE that attackers use now.
    pub exploited: bool,
}

pub struct HostRow {
    pub value: String,
    pub href: String,
    pub score: Option<i16>,
    pub severity: &'static str,
    pub findings: i64,
}

pub struct CategoryRow {
    pub name: &'static str,
    pub score: Option<u16>,
    /// Open findings, the number the linked list has.
    pub open_findings: i64,
    pub checked: i64,
    pub href: String,
}

impl CategoryRow {
    /// Something is known: a score, a check or a finding.
    pub fn is_checked(&self) -> bool {
        self.score.is_some() || self.checked > 0 || self.open_findings > 0
    }
}

/// Gives every item a bar in proportion to the largest one; a non-zero count is always visible.
fn scale(mut items: Vec<Item>) -> Vec<Item> {
    let largest = items.iter().map(|item| item.count).max().unwrap_or(0);
    for item in &mut items {
        item.width = match item.count {
            0 => 0,
            count => (count * BAR_WIDTH / largest.max(1)).max(8),
        };
    }
    items
}

/// SVG points for the score history, oldest to the left, in a 1000 by 950 box.
pub struct Trend {
    line: String,
    area: String,
    first_date: String,
    last_date: String,
}

/// `newest_first` is the stored order. A line needs two assessed snapshots.
fn trend(newest_first: &[SnapshotRow]) -> Option<Trend> {
    let assessed: Vec<&SnapshotRow> = newest_first
        .iter()
        .rev()
        .filter(|snapshot| snapshot.score.is_some())
        .collect();
    let scores: Vec<i32> = assessed
        .iter()
        .filter_map(|snapshot| snapshot.score.map(i32::from))
        .collect();
    let date =
        |snapshot: Option<&&SnapshotRow>| snapshot.map_or_else(String::new, |s| s.date.clone());
    let last = i32::try_from(scores.len()).ok()?.checked_sub(1)?;
    if last < 1 {
        return None;
    }
    let line = (0..)
        .zip(&scores)
        .map(|(index, score)| format!("{},{}", index * 1000 / last, 950 - score))
        .collect::<Vec<_>>()
        .join(" ");
    let area = format!("0,950 {line} 1000,950");
    Some(Trend {
        line,
        area,
        first_date: date(assessed.first()),
        last_date: date(assessed.last()),
    })
}

/// One weekly line, in a 1000 by 950 box whose bottom is zero and whose top is a little above the largest week.
pub struct WeeklyLine {
    title: &'static str,
    line: String,
    area: String,
    latest: i64,
    peak: i64,
}

fn weekly_line(title: &'static str, values: &[i64]) -> WeeklyLine {
    let peak = values.iter().copied().max().unwrap_or(0);
    let last = i64::try_from(values.len()).unwrap_or(1) - 1;
    let line = (0..)
        .zip(values)
        .map(|(index, value): (i64, &i64)| {
            format!(
                "{},{}",
                index * 1000 / last.max(1),
                950 - value * 900 / peak.max(1)
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    let area = format!("0,950 {line} 1000,950");
    WeeklyLine {
        title,
        area,
        line,
        latest: values.last().copied().unwrap_or(0),
        peak,
    }
}

/// The weekly lines of assets and findings; they need two weeks.
struct Weekly {
    lines: [WeeklyLine; 2],
    weeks: Vec<WeekTotal>,
    first_week: String,
    last_week: String,
}

fn weekly(weeks: Vec<WeekTotal>) -> Option<Weekly> {
    let [first, .., last] = weeks.as_slice() else {
        return None;
    };
    let assets: Vec<i64> = weeks.iter().map(|week| week.assets).collect();
    let findings: Vec<i64> = weeks.iter().map(|week| week.findings).collect();
    Some(Weekly {
        lines: [
            weekly_line("Assets", &assets),
            weekly_line("Open findings", &findings),
        ],
        first_week: first.week.clone(),
        last_week: last.week.clone(),
        weeks,
    })
}

pub struct Activity {
    title: String,
    severity: &'static str,
    created_at: String,
    /// The asset's page, or the change list for an event about no asset.
    href: String,
    asset: Option<String>,
}

/// A "needs attention" line about scan targets: how many, the first names, and where to go.
fn target_item(label: &str, targets: &[&TargetProblem], one: String, many: String) -> Option<Item> {
    let count = i64::try_from(targets.len()).unwrap_or(i64::MAX);
    if count == 0 {
        return None;
    }
    let mut names = targets
        .iter()
        .take(NAMED_TARGETS)
        .map(|target| target.value.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if targets.len() > NAMED_TARGETS {
        names.push_str(", ...");
    }
    Some(Item {
        label: format!("{label}: {names}"),
        count,
        href: if count == 1 { one } else { many },
        width: 0,
        class: "",
    })
}

fn target_items(problems: &[TargetProblem], base: &str) -> impl Iterator<Item = Item> {
    let of = |wanted: fn(&TargetProblem) -> bool| -> Vec<&TargetProblem> {
        problems.iter().filter(|target| wanted(target)).collect()
    };
    let asset_page = |targets: &[&TargetProblem]| {
        targets.first().map_or_else(String::new, |target| {
            format!("{base}/assets/{}", target.asset_id)
        })
    };
    let failed = of(|target| target.failed_run_id.is_some());
    let unscheduled = of(|target| target.is_unscheduled);
    let stale = of(|target| target.is_stale);
    let failed_run = failed
        .first()
        .and_then(|target| target.failed_run_id)
        .map_or_else(String::new, |id| format!("{base}/scans/{id}"));
    [
        target_item(
            "Targets whose last scan failed",
            &failed,
            failed_run,
            format!("{base}/scans?sort=status"),
        ),
        target_item(
            "Targets with no scheduled scan",
            &unscheduled,
            asset_page(&unscheduled),
            format!("{base}/assets?scope=owned_root"),
        ),
        target_item(
            "Targets not scanned in 30 days",
            &stale,
            asset_page(&stale),
            format!("{base}/scans"),
        ),
    ]
    .into_iter()
    .flatten()
}

#[derive(askama::Template)]
#[template(path = "overview.html")]
pub struct OverviewPage {
    page: Page,
    can_act: bool,
    score: Option<u16>,
    grade: Option<String>,
    preview: PreviewView,
    coverage_percent: u16,
    unscored_assets: u32,
    delta: Option<Delta>,
    scored_assets: i64,
    total_assets: i64,
    has_assets: bool,
    open_findings: i64,
    /// Open findings of high or critical severity.
    urgent: i64,
    /// Open findings with a CVE that is known to be exploited.
    exploited: i64,
    expired_certificates: i64,
    expiring_certificates: i64,
    /// A good grade beside serious findings, which looks wrong without an explanation.
    explain_grade: bool,
    /// Some issue to fix gives the rating no points.
    has_asset_only_fix: bool,
    severities: Vec<SeverityCount>,
    /// The technologies seen on the most hosts.
    technologies: Vec<Item>,
    technologies_href: String,
    attention: Vec<Item>,
    fixes: Vec<FixRow>,
    week: WeekChanges,
    categories: Vec<CategoryRow>,
    /// The categories left out of the table.
    unchecked: String,
    unrated: Option<Unrated>,
    hosts: Vec<HostRow>,
    ports: Vec<Item>,
    certificates: Vec<Item>,
    history: Vec<SnapshotRow>,
    /// Open manual findings, which the scores and their issue counts leave out.
    manual_open: i64,
    trend: Option<Trend>,
    weekly: Option<Weekly>,
    activity: Vec<Activity>,
    base: String,
}

/// How far the score moved since the previous stored snapshot.
#[derive(Debug, PartialEq, Eq)]
pub struct Delta {
    points: u16,
    down: bool,
}

fn delta(history: &[SnapshotRow]) -> Option<Delta> {
    let [latest, previous, ..] = history else {
        return None;
    };
    let (latest, previous) = (latest.score?, previous.score?);
    Some(Delta {
        points: latest.abs_diff(previous),
        down: latest < previous,
    })
}

async fn fix_first(state: &AppState, project_id: i64, base: &str) -> Result<Vec<FixRow>, AppError> {
    let mut groups = findings::list_issue_groups(&state.pool, project_id).await?;
    let gains = overview::issue_gains(&state.pool, project_id).await?;
    let exploited = dashboard::exploited_definitions(&state.pool, project_id).await?;
    let gain = |id: &str| gains.get(id).copied();
    groups.sort_by_key(|group| {
        let gain = gain(&group.definition_id);
        std::cmp::Reverse((
            exploited.contains(&group.definition_id),
            group.worst_severity,
            gain.map_or(0, |gain| gain.project),
            gain.map_or(0, |gain| gain.assets),
        ))
    });
    Ok(groups
        .into_iter()
        .take(FIX_FIRST_ROWS)
        .map(|group| FixRow {
            severity: severity_label(group.worst_severity),
            assets: group.asset_count,
            gain: gain(&group.definition_id).map_or(0, |gain| gain.project),
            asset_gain: gain(&group.definition_id).map_or(0, |gain| gain.assets),
            href: format!(
                "{base}/findings?{}",
                query_string(&[("definition", &group.definition_id)])
            ),
            exploited: exploited.contains(&group.definition_id),
            title: group.title,
            manual: group.manual,
        })
        .collect())
}

fn category_rows(
    categories: Vec<CategoryView>,
    open: &[(String, i64)],
    checked: &[(String, i64)],
    base: &str,
) -> Vec<CategoryRow> {
    let count_of = |counts: &[(String, i64)], category: &str| {
        counts
            .iter()
            .find(|(name, _)| name == category)
            .map_or(0, |(_, count)| *count)
    };
    categories
        .into_iter()
        .map(|entry| CategoryRow {
            href: format!(
                "{base}/findings?{}",
                query_string(&[("category", entry.category)])
            ),
            checked: count_of(checked, entry.category),
            name: entry.category,
            score: entry.score,
            open_findings: count_of(open, entry.category),
        })
        .collect()
}

/// Open findings in categories without a score, which cost the rating no points.
struct Unrated {
    findings: i64,
    categories: String,
}

fn unrated(categories: &[CategoryRow]) -> Option<Unrated> {
    let rows: Vec<&CategoryRow> = categories
        .iter()
        .filter(|row| row.score.is_none() && row.open_findings > 0)
        .collect();
    (!rows.is_empty()).then(|| Unrated {
        findings: rows.iter().map(|row| row.open_findings).sum(),
        categories: rows
            .iter()
            .map(|row| row.name)
            .collect::<Vec<_>>()
            .join(", "),
    })
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let pool = &state.pool;
    let score = overview::current_score(pool, project_id).await?;
    let counts = findings::severity_counts(pool, project_id).await?;
    let history = overview::snapshots(pool, project_id, HISTORY_ROWS).await?;
    let base = base_url(&scope);
    let findings_link =
        |key: &str, value: &str| format!("{base}/findings?{}", query_string(&[(key, value)]));

    let certificates_link = |expiry: &str| {
        format!(
            "{base}/assets/certificates?{}",
            query_string(&[("expiry", expiry)])
        )
    };

    let severities: Vec<SeverityCount> = SEVERITY_ORDER
        .iter()
        .map(|(index, label)| SeverityCount {
            label,
            count: counts[*index],
            href: findings_link("severity", label),
        })
        .collect();

    let technologies = inventory::technologies(
        pool,
        project_id,
        &TechnologyFilter {
            search: None,
            source: None,
            sort: None,
        },
        Slice {
            limit: 8,
            offset: 0,
        },
    )
    .await?;
    let certificates = inventory::certificate_expiry(pool, project_id).await?;
    let waiting = dashboard::waiting(pool, project_id).await?;
    let exploited = dashboard::known_exploited(pool, project_id).await?;
    let overdue = dashboard::overdue_findings(pool, project_id).await?;
    let urgent = counts[3] + counts[4];
    let targets = dashboard::target_problems(pool, project_id, None).await?;
    // The counts beside this list (exploited, severe, certificates) are not repeated in it.
    let mut attention: Vec<Item> = [
        (
            "Findings past their SLA due date",
            overdue,
            findings_link("overdue", "yes"),
        ),
        (
            "Overdue remediation requests",
            waiting.overdue_requests,
            format!("{base}/remediation"),
        ),
        (
            "Assets waiting for review",
            waiting.candidates,
            format!("{base}/review"),
        ),
    ]
    .into_iter()
    .filter(|(_, count, _)| *count > 0)
    .map(|(label, count, href)| Item {
        label: label.to_owned(),
        count,
        href,
        width: 0,
        class: "",
    })
    .collect();
    attention.extend(target_items(&targets, &base));

    let activity =
        briefing::change_events_page(pool, project_id, None, None, i64::MAX, ACTIVITY_ROWS)
            .await?
            .into_iter()
            .map(|event| Activity {
                href: event.asset_id.map_or_else(
                    || format!("{base}/changes"),
                    |id| format!("{base}/assets/{id}"),
                ),
                severity: severity_label(event.severity),
                title: event.title,
                created_at: event.created_at,
                asset: event.asset_value,
            })
            .collect();
    let weekly = weekly(dashboard::weekly_totals(pool, project_id, TREND_WEEKS).await?);

    let top_ports = Slice {
        limit: PORT_ROWS,
        offset: 0,
    };
    let ports = scale(
        inventory::ports(pool, project_id, &PortFilter::default(), top_ports)
            .await?
            .into_iter()
            .map(|port| Item {
                label: format!("{}/{}", port.port, port.protocol),
                count: port.host_count,
                href: format!(
                    "{base}/assets/services?{}",
                    query_string(&[
                        ("port", &port.port.to_string()),
                        ("protocol", &port.protocol)
                    ])
                ),
                width: 0,
                class: "",
            })
            .collect(),
    );
    let certificate_bars = scale(
        [
            ("Expired", certificates.expired, "expired", "fill-critical"),
            (
                "Within 30 days",
                certificates.within_30_days,
                "30_days",
                "fill-high",
            ),
            (
                "31 to 90 days",
                certificates.within_90_days,
                "90_days",
                "fill-medium",
            ),
            ("Later", certificates.later, "later", ""),
        ]
        .into_iter()
        .map(|(label, count, expiry, class)| Item {
            label: label.to_owned(),
            count,
            href: certificates_link(expiry),
            width: 0,
            class,
        })
        .collect(),
    );
    let hosts = dashboard::riskiest_hosts(pool, project_id, HOST_ROWS)
        .await?
        .into_iter()
        .map(|host| HostRow {
            href: format!("{base}/assets/{}", host.asset_id),
            value: host.value,
            score: host.score,
            severity: severity_label(host.worst_severity),
            findings: host.open_findings,
        })
        .collect();
    let (checked, scored_assets, total_assets) =
        dashboard::assessed_per_category(pool, project_id).await?;
    // Scores appear only after a scoring run, so they cannot tell whether the project is empty.
    let has_assets = dashboard::has_assets(pool, project_id).await?;
    let open = findings::category_counts(pool, project_id).await?;
    let categories = category_rows(score.categories, &open, &checked, &base);
    let fixes = fix_first(&state, project_id, &base).await?;

    Ok(views::render(
        StatusCode::OK,
        &OverviewPage {
            page: principal.page_in(&scope, Section::Overview),
            can_act: scope.role().allows(Role::Standard),
            explain_grade: matches!(score.grade.as_deref(), Some("A" | "B"))
                && urgent + exploited > 0,
            score: score.score,
            grade: score.grade,
            preview: score.preview,
            coverage_percent: score.coverage_permille / 10,
            unscored_assets: score.unscored_assets,
            delta: delta(&history),
            scored_assets,
            total_assets,
            has_assets,
            open_findings: counts.iter().sum(),
            urgent,
            exploited,
            expired_certificates: certificates.expired,
            expiring_certificates: certificates.within_30_days,
            has_asset_only_fix: fixes.iter().any(|fix| fix.gain == 0),
            severities,
            technologies: technologies
                .into_iter()
                .map(|technology| Item {
                    href: format!(
                        "{base}/assets/services?{}",
                        query_string(&[("technology", &technology.name)])
                    ),
                    label: technology.name,
                    count: technology.host_count,
                    width: 0,
                    class: "",
                })
                .collect(),
            technologies_href: format!("{base}/assets/technologies"),
            attention,
            fixes,
            week: dashboard::week_changes(pool, project_id).await?,
            unrated: unrated(&categories),
            unchecked: categories
                .iter()
                .filter(|category| !category.is_checked())
                .map(|category| filters::words(category.name))
                .collect::<Vec<_>>()
                .join(", "),
            categories,
            hosts,
            ports,
            certificates: certificate_bars,
            trend: trend(&history),
            weekly,
            activity,
            history,
            manual_open: manual_findings::open_count(pool, project_id).await?,
            base,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(score: Option<i16>) -> SnapshotRow {
        SnapshotRow {
            date: String::new(),
            score,
            grade: None,
            open_issues: 0,
            coverage_permille: 0,
        }
    }

    #[test]
    fn the_trend_runs_oldest_to_newest_and_skips_unassessed_snapshots() {
        let newest_first = [snapshot(Some(900)), snapshot(None), snapshot(Some(500))];
        let trend = trend(&newest_first).expect("two assessed snapshots draw a line");
        assert_eq!(trend.line, "0,450 1000,50");
        assert_eq!(trend.area, "0,950 0,450 1000,50 1000,950");
    }

    #[test]
    fn bars_are_scaled_to_the_largest_and_never_hide_a_count() {
        let item = |count| Item {
            label: String::new(),
            count,
            href: String::new(),
            width: 0,
            class: "",
        };
        let widths: Vec<i64> = scale(vec![item(1000), item(1), item(0)])
            .iter()
            .map(|item| item.width)
            .collect();
        assert_eq!(widths, [1000, 8, 0]);
    }

    #[test]
    fn the_delta_compares_the_two_newest_snapshots() {
        assert_eq!(
            delta(&[snapshot(Some(880)), snapshot(Some(900))]),
            Some(Delta {
                points: 20,
                down: true
            })
        );
        assert_eq!(delta(&[snapshot(None), snapshot(Some(900))]), None);
        assert_eq!(delta(&[snapshot(Some(900))]), None);
    }

    #[test]
    fn weekly_lines_share_the_bottom_at_zero_and_need_two_weeks() {
        let week = |assets, findings| WeekTotal {
            week: String::new(),
            assets,
            findings,
        };
        assert!(weekly(vec![week(1, 1)]).is_none());
        let both = weekly(vec![week(5, 0), week(10, 0)]).expect("two weeks draw a line");
        assert_eq!(both.lines[0].line, "0,500 1000,50");
        assert_eq!(both.lines[0].latest, 10);
        assert_eq!(both.lines[1].line, "0,950 1000,950");
    }

    #[test]
    fn one_snapshot_draws_no_line() {
        assert!(trend(&[snapshot(Some(900))]).is_none());
        assert!(trend(&[]).is_none());
    }
}
