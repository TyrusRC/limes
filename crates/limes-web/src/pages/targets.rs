//! Adding targets: one asset or a pasted list, with a category tag and the statement that the person may test hosts
//! outside the owned root domains.

use std::net::IpAddr;

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::{
    asset::{self, AssetKind},
    tag as tag_rules,
};
use limes_db::{
    DbError,
    assets::{self, AddedTarget},
    record_audit_event,
    tags::{self, Assigned, Tag},
    vendors,
};
use serde::Deserialize;

use super::{
    assets::{ASSET_TAGGED_ACTION, TAG_CREATED_ACTION, asset_error_message, tag_error_message},
    support::{base_url, shorten},
};
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// The answer to an address copied from the browser.
pub(super) const URL_MESSAGE: &str = "Enter the host name only, without https:// or a path.";
const ASSET_ADDED_ACTION: &str = "asset_added";
pub(super) const ASSET_AUTO_APPROVED_ACTION: &str = "asset_auto_approved";
const ACTIVE_TESTING_AUTHORISED_ACTION: &str = "active_testing_authorised";
/// Lines one bulk form may carry.
const MAX_BULK_LINES: usize = 500;
const MAX_SHOWN_VALUE_CHARS: usize = 120;
/// The kind choice that reads each line as an address, a network or a host name.
const KIND_AUTO: &str = "auto";

/// Who adds, and to which project.
pub(super) struct Adder<'a> {
    pub state: &'a AppState,
    pub user_id: i64,
    pub project_id: i64,
    /// Only a project admin may confirm that an address or network may be scanned.
    pub is_admin: bool,
}

impl Adder<'_> {
    pub async fn audit(&self, action: &str, target: &str) -> Result<(), AppError> {
        record_audit_event(
            &self.state.pool,
            Some(self.user_id),
            Some(self.project_id),
            action,
            target,
        )
        .await?;
        Ok(())
    }

    /// The tag of a category field: none when it is empty, `Err` with the message for the person when it is not valid.
    pub async fn category(&self, name: &str) -> Result<Result<Option<Tag>, String>, AppError> {
        if name.trim().is_empty() {
            return Ok(Ok(None));
        }
        let name = match tag_rules::normalise(name) {
            Ok(name) => name,
            Err(error) => return Ok(Err(tag_error_message(&error))),
        };
        let made = match tags::create(&self.state.pool, self.project_id, &name, Some(self.user_id))
            .await
        {
            Ok(made) => made,
            Err(DbError::Invalid) => {
                return Ok(Err(format!(
                    "A project can have at most {} tags.",
                    tag_rules::MAX_TAGS_PER_PROJECT
                )));
            }
            Err(error) => return Err(error.into()),
        };
        if made.is_new {
            self.audit(TAG_CREATED_ACTION, &made.tag.id.to_string())
                .await?;
        }
        Ok(Ok(Some(made.tag)))
    }

    /// Adds one asset, tags it and writes the audit events. `Err` in the inner result is the reason for the person.
    pub async fn add(
        &self,
        kind: AssetKind,
        value: &str,
        may_test: bool,
        category: Option<&Tag>,
    ) -> Result<Result<Outcome, String>, AppError> {
        if let Err(error) = asset::normalise(kind, value) {
            return Ok(Err(asset_error_message(&error)));
        }
        if may_test && !self.is_admin && matches!(kind, AssetKind::Ip | AssetKind::Cidr) {
            return Ok(Err(
                "Only a project admin can authorise scanning of an address or network. Nothing was added."
                    .to_owned(),
            ));
        }
        let added = match assets::add_target(
            &self.state.pool,
            self.project_id,
            kind,
            value,
            self.user_id,
            may_test,
        )
        .await
        {
            Ok(added) => added,
            // The value itself is valid, so this is the platform's own domain.
            Err(DbError::Invalid) => {
                return Ok(Err(
                    "That is the domain of a hosting platform. Enter the name of your own app on it."
                        .to_owned(),
                ));
            }
            Err(error) => return Err(error.into()),
        };
        let asset_id = added.asset.id.to_string();
        if added.created {
            self.audit(ASSET_ADDED_ACTION, &asset_id).await?;
        }
        if added.testing_authorised {
            self.audit(ACTIVE_TESTING_AUTHORISED_ACTION, &asset_id)
                .await?;
        }
        for approved in &added.auto_approved {
            self.audit(ASSET_AUTO_APPROVED_ACTION, &approved.to_string())
                .await?;
        }
        let mut is_tag_missing = false;
        if let Some(tag) = category {
            match tags::assign(
                &self.state.pool,
                self.project_id,
                added.asset.id,
                tag.id,
                Some(self.user_id),
            )
            .await?
            {
                Assigned::Added => {
                    self.audit(ASSET_TAGGED_ACTION, &format!("{asset_id}:{}", tag.id))
                        .await?;
                }
                Assigned::AlreadyThere => {}
                Assigned::TooMany | Assigned::Missing => is_tag_missing = true,
            }
        }
        let is_under_vendor =
            vendors::under_vendor_domain(&self.state.pool, self.project_id, &[added.asset.id])
                .await?;
        Ok(Ok(Outcome {
            is_under_vendor,
            added,
            is_tag_missing,
        }))
    }
}

pub(super) struct Outcome {
    pub added: AddedTarget,
    /// The asset already has the most tags it may have.
    pub is_tag_missing: bool,
    /// An owned name at or below a vendor domain: no scan tests it.
    pub is_under_vendor: bool,
}

impl Outcome {
    fn text(&self) -> String {
        let tier = self.added.asset.scope_tier.as_str();
        let what = match (self.added.created, self.added.testing_authorised, tier) {
            (true, true, _) => "Added. Web testing is authorised.",
            (false, true, _) => "Already in the inventory. Web testing is now authorised.",
            (true, _, "owned_root") => "Added as an owned root domain.",
            (true, _, "candidate") => "Added. It waits for review.",
            (true, ..) => "Added as owned.",
            (false, _, "candidate") => "Already in the inventory. It waits for review.",
            (false, _, "rejected") => "Already in the inventory, where it was rejected.",
            (false, ..) => "Already in the inventory.",
        };
        let mut text = what.to_owned();
        if self.is_under_vendor {
            text.push_str(" Warning: it is under a vendor domain, so no scan will test it.");
        }
        if self.is_tag_missing {
            text.push_str(" The category was not added: the asset has the most tags it may have.");
        }
        text
    }
}

#[derive(Deserialize)]
pub struct BulkForm {
    kind: String,
    values: String,
    #[serde(default)]
    category: String,
    /// The checkbox: present (any value) when the person states that they may test these assets.
    authorised: Option<String>,
}

struct LineResult {
    line: usize,
    value: String,
    is_problem: bool,
    result: String,
}

#[derive(Template)]
#[template(path = "bulk_result.html")]
struct BulkPage {
    page: Page,
    base: String,
    errors: Vec<String>,
    lines: Vec<LineResult>,
    added: usize,
    problems: usize,
}

/// The kind of a pasted line: a network has a slash, an address parses as one, and the rest are host names.
fn detect_kind(value: &str) -> AssetKind {
    if value.parse::<IpAddr>().is_ok() {
        AssetKind::Ip
    } else if value.contains('/') {
        AssetKind::Cidr
    } else {
        AssetKind::Hostname
    }
}

/// Adds the pasted assets one by one and answers with one result per line. A bad line never stops the others.
pub async fn add_bulk(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<BulkForm>,
) -> Result<Response, AppError> {
    let render = |status, errors: Vec<String>, lines: Vec<LineResult>, added: usize| {
        let problems = lines.iter().filter(|line| line.is_problem).count();
        views::render(
            status,
            &BulkPage {
                page: principal.page_in(&scope, Section::Assets),
                base: base_url(&scope),
                errors,
                lines,
                added,
                problems,
            },
        )
    };
    let refuse = |message: String| {
        render(
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![message],
            Vec::new(),
            0,
        )
    };
    let wants_roots = match form.kind.as_str() {
        KIND_AUTO => false,
        kind if kind == AssetKind::RootDomain.as_str() => true,
        _ => return Err(AppError::BadRequest(StatusCode::BAD_REQUEST)),
    };
    let values: Vec<(usize, &str)> = form
        .values
        .lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, value)| !value.is_empty())
        .map(|(index, value)| (index + 1, value))
        .collect();
    if values.is_empty() {
        return Ok(refuse("Enter at least one asset, one per line.".to_owned()));
    }
    if values.len() > MAX_BULK_LINES {
        return Ok(refuse(format!(
            "Enter at most {MAX_BULK_LINES} lines at a time. Nothing was added."
        )));
    }
    let adder = Adder {
        state: &state,
        user_id: principal.user_id(),
        project_id: scope.project().id,
        is_admin: scope.role().allows(limes_core::role::Role::Admin),
    };
    let category = match adder.category(&form.category).await? {
        Ok(category) => category,
        Err(message) => return Ok(refuse(message)),
    };
    let mut lines = Vec::with_capacity(values.len());
    let mut added = 0;
    for (line, value) in values {
        let outcome = if value.contains("://") {
            Err(URL_MESSAGE.to_owned())
        } else {
            let kind = if wants_roots {
                AssetKind::RootDomain
            } else {
                detect_kind(value)
            };
            adder
                .add(kind, value, form.authorised.is_some(), category.as_ref())
                .await?
        };
        added += usize::from(outcome.as_ref().is_ok_and(|outcome| outcome.added.created));
        lines.push(LineResult {
            line,
            value: shorten(value, MAX_SHOWN_VALUE_CHARS),
            is_problem: outcome.is_err(),
            result: outcome.map_or_else(|reason| reason, |outcome| outcome.text()),
        });
    }
    Ok(render(StatusCode::OK, Vec::new(), lines, added))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_lines_are_read_as_address_network_or_name() {
        assert_eq!(detect_kind("8.8.8.8"), AssetKind::Ip);
        assert_eq!(detect_kind("2606:4700:4700::1111"), AssetKind::Ip);
        assert_eq!(detect_kind("93.184.216.0/24"), AssetKind::Cidr);
        assert_eq!(detect_kind("demo.vercel.app"), AssetKind::Hostname);
    }
}
