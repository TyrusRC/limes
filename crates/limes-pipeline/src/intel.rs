//! Keeps `cve_intel` current from the two public feeds. Both are downloaded whole, so nothing about which CVEs
//! this deployment has leaves it.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::time::Duration;

use limes_db::findings::recompute_project_scores;
use limes_db::intel::{self, FeedEntry};
use limes_net::{FetchLimits, pinned_get};
use serde::Deserialize;
use sqlx::PgPool;

use crate::error::PipelineError;
use crate::sink::BoxFuture;

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const DOWNLOAD_LIMITS: FetchLimits = FetchLimits {
    deadline: Duration::from_secs(120),
    max_body_bytes: 32 * 1024 * 1024,
};
/// What the EPSS file may unpack to.
const MAX_EPSS_BYTES: u64 = 128 * 1024 * 1024;
/// The KEV catalogue only grows and has well over this many entries; fewer means a cut-off download, which
/// would clear flags.
const MIN_KEV_ENTRIES: usize = 1000;

/// Downloads one feed. `None` covers every way of failing.
pub trait FeedSource: Send + Sync {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Option<Vec<u8>>>;
}

/// The public feeds over the guarded client. EPSS answers with a redirect to today's file: one redirect is
/// followed, and only to the same host.
pub struct SystemFeeds;

impl FeedSource for SystemFeeds {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            let first = pinned_get(url, &DOWNLOAD_LIMITS, &[]).await.ok()?;
            let response = match first.location {
                Some(location) if (300..400).contains(&first.status) => {
                    let next = same_host_redirect(url, &location)?;
                    pinned_get(&next, &DOWNLOAD_LIMITS, &[]).await.ok()?
                }
                _ => first,
            };
            (response.status == 200).then_some(response.body)
        })
    }
}

/// The target of a redirect from `url` that stays on its host: a plain file name, a path, or a full URL.
fn same_host_redirect(url: &str, location: &str) -> Option<String> {
    let host_end = url.find("://")? + 3;
    let origin_end = host_end + url[host_end..].find('/')?;
    let origin = &url[..origin_end];
    if location.starts_with("https://") {
        return location
            .strip_prefix(origin)
            .filter(|rest| rest.starts_with('/'))
            .map(|_| location.to_owned());
    }
    if location.starts_with("//") || location.contains("://") {
        return None;
    }
    if location.starts_with('/') {
        return Some(format!("{origin}{location}"));
    }
    let directory = &url[..=url.rfind('/')?];
    Some(format!("{directory}{location}"))
}

#[derive(Deserialize)]
struct KevCatalogue {
    count: Option<usize>,
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve: String,
    #[serde(rename = "dateAdded", default)]
    date_added: String,
}

/// `text` when it is a real `YYYY-MM-DD` date: one impossible date would make the database refuse the batch.
fn calendar_date(text: &str) -> Option<String> {
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || (year.len(), month.len(), day.len()) != (4, 2, 2) {
        return None;
    }
    let number = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse::<u32>().ok())?
    };
    let (year, month, day) = (number(year)?, number(month)?, number(day)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (year > 0 && (1..=days).contains(&day)).then(|| text.to_owned())
}

/// The CVEs of the catalogue with their date, when it has a usable one. `None` for anything that is not a whole
/// catalogue, so a bad download never clears KEV flags.
fn parse_kev(body: &[u8]) -> Option<HashMap<String, Option<String>>> {
    let catalogue: KevCatalogue = serde_json::from_slice(body).ok()?;
    let listed = catalogue.vulnerabilities.len();
    if listed < MIN_KEV_ENTRIES || catalogue.count.is_some_and(|count| count != listed) {
        return None;
    }
    Some(
        catalogue
            .vulnerabilities
            .into_iter()
            .map(|entry| (entry.cve, calendar_date(&entry.date_added)))
            .collect(),
    )
}

/// Score and percentile of the wanted CVEs. `None` when the file is not the EPSS table or is too large.
fn parse_epss(body: &[u8], wanted: &HashSet<&str>) -> Option<HashMap<String, (f32, f32)>> {
    let mut unpacked = flate2::read::GzDecoder::new(body).take(MAX_EPSS_BYTES + 1);
    let mut found = HashMap::new();
    let mut rows = 0usize;
    for line in BufReader::new(&mut unpacked).lines() {
        let line = line.ok()?;
        let mut fields = line.split(',');
        let (Some(cve), Some(score), Some(percentile)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(score), Ok(percentile)) = (score.parse::<f32>(), percentile.parse::<f32>()) else {
            continue;
        };
        rows += 1;
        let unit = 0.0..=1.0;
        if wanted.contains(cve) && unit.contains(&score) && unit.contains(&percentile) {
            found.insert(cve.to_owned(), (score, percentile));
        }
    }
    (rows > 0 && unpacked.limit() > 0).then_some(found)
}

/// Reads both feeds when some CVE needs it and rescores the projects whose KEV flags changed. Returns how many
/// CVEs were updated; a feed that cannot be read changes nothing.
pub async fn sync_intel(pool: &PgPool, feeds: &dyn FeedSource) -> Result<usize, PipelineError> {
    if !intel::sync_is_due(pool).await? {
        return Ok(0);
    }
    let tracked = intel::tracked_cves(pool).await?;
    let wanted: HashSet<&str> = tracked.iter().map(String::as_str).collect();
    let Some(kev) = feeds.get(KEV_URL).await.and_then(|body| parse_kev(&body)) else {
        tracing::warn!("the KEV catalogue could not be read");
        return Ok(0);
    };
    // Without EPSS the KEV flags are still worth having; stored scores are kept.
    let epss = feeds
        .get(EPSS_URL)
        .await
        .and_then(|body| parse_epss(&body, &wanted))
        .unwrap_or_else(|| {
            tracing::warn!("the EPSS scores could not be read");
            HashMap::new()
        });
    let entries: Vec<FeedEntry> = tracked
        .iter()
        .map(|cve| FeedEntry {
            cve: cve.clone(),
            epss: epss.get(cve).map(|scores| scores.0),
            epss_percentile: epss.get(cve).map(|scores| scores.1),
            kev: kev.contains_key(cve),
            kev_added: kev.get(cve).cloned().flatten(),
        })
        .collect();
    for project_id in intel::store_feed(pool, &entries).await? {
        if let Err(error) = recompute_project_scores(pool, project_id).await {
            tracing::warn!(project_id, %error, "rescoring after new intelligence failed");
        }
    }
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_stay_on_the_host() {
        let from = "https://feeds.example.com/a/current.gz";
        let to = |location| same_host_redirect(from, location);
        assert_eq!(
            to("today.gz").as_deref(),
            Some("https://feeds.example.com/a/today.gz")
        );
        assert_eq!(
            to("/b.gz").as_deref(),
            Some("https://feeds.example.com/b.gz")
        );
        assert_eq!(
            to("https://feeds.example.com/c.gz").as_deref(),
            Some("https://feeds.example.com/c.gz")
        );
        for elsewhere in [
            "https://evil.test/c.gz",
            "https://feeds.example.com.evil.test/c.gz",
            "//evil.test/c.gz",
            "http://feeds.example.com/c.gz",
        ] {
            assert_eq!(to(elsewhere), None, "{elsewhere}");
        }
    }

    fn catalogue(entries: usize, count: usize, date: &str) -> Vec<u8> {
        let list: Vec<_> = (0..entries)
            .map(|n| serde_json::json!({ "cveID": format!("CVE-2000-{n:05}"), "dateAdded": date }))
            .collect();
        serde_json::json!({ "count": count, "vulnerabilities": list })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_broken_or_cut_off_catalogue_is_not_used() {
        assert!(parse_kev(b"<html>").is_none());
        assert!(parse_kev(&catalogue(1, 1, "2024-01-01")).is_none());
        assert!(parse_kev(&catalogue(1000, 1400, "2024-01-01")).is_none());
        assert!(parse_kev(&catalogue(1000, 1000, "2024-01-01")).is_some());
        assert!(parse_epss(b"not gzip", &HashSet::new()).is_none());
    }

    #[test]
    fn an_impossible_date_keeps_the_entry_without_a_date() {
        let listed = parse_kev(&catalogue(1000, 1000, "2023-02-29")).unwrap();
        assert_eq!(listed.get("CVE-2000-00000"), Some(&None));
        assert_eq!(calendar_date("2024-02-29").as_deref(), Some("2024-02-29"));
        for bad in [
            "2024-13-01",
            "0000-01-01",
            "2024-1-01",
            "2024-01-01-",
            "soon",
        ] {
            assert_eq!(calendar_date(bad), None, "{bad}");
        }
    }
}
