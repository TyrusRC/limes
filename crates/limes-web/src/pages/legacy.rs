//! Addresses that moved under Findings. Bookmarks and links in old messages keep working.

use axum::response::Redirect;

use super::support::base_url;
use crate::{error::AppError, extract::AppPath, policy::ProjectScope};

fn moved(scope: &ProjectScope, view: &str) -> Redirect {
    Redirect::permanent(&format!("{}/findings/{view}", base_url(scope)))
}

pub async fn issues(scope: ProjectScope) -> Redirect {
    moved(&scope, "issues")
}

pub async fn vulnerabilities(scope: ProjectScope) -> Redirect {
    moved(&scope, "cves")
}

pub async fn waivers(scope: ProjectScope) -> Redirect {
    moved(&scope, "waivers")
}

pub async fn waiver(
    scope: ProjectScope,
    AppPath((_, waiver_id)): AppPath<(String, i64)>,
) -> Result<Redirect, AppError> {
    Ok(moved(&scope, &format!("waivers/{waiver_id}")))
}
