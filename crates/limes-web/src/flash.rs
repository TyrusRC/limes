//! One-time notices ("Asset saved") shown on the page after a redirect.
//!
//! The cookie holds a short code from the fixed list below, never text, so a forged cookie can only pick one of
//! these messages. It is read and cleared by the first page that renders afterwards.

use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Redirect, Response},
};

const SECURE_COOKIE_NAME: &str = "__Host-limes_flash";
const PLAIN_COOKIE_NAME: &str = "limes_flash";
const COOKIE_LIFETIME_SECONDS: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlashKind {
    Success,
    Problem,
}

impl FlashKind {
    pub fn css_class(self) -> &'static str {
        match self {
            Self::Success => "flash-success",
            Self::Problem => "flash-problem",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flash {
    AssetSaved,
    AssetKnown,
    AssetAccepted,
    AssetRejected,
    AssetNotACandidate,
    AssetUnderVendor,
    RunStarted,
    RunStopping,
    RunAlreadyFinished,
    FindingWaived,
    FindingReopened,
    NothingToReopen,
    FixClaimed,
    PageAccepted,
    IssueWaived,
    ActiveTestingAuthorised,
    ActiveTestingRevoked,
    NotCoBrand,
    CadenceSaved,
    ReviewSaved,
    MonitoringSaved,
    RemediationCreated,
    RemediationUpdated,
    RemediationStatusChanged,
    MessagePosted,
    NoteSaved,
    IntegrationSaved,
    IntegrationDeleted,
    TestQueued,
    RuleSaved,
    RuleChanged,
    RuleDeleted,
    NotificationsRead,
    ReportQueued,
    ScheduleSaved,
    ScheduleDeleted,
    TestRateLimited,
    IdentitySaved,
    IdentityHeaderDeleted,
    TagSaved,
    TagApplied,
    TagRemoved,
    TagNotApplied,
    AutoApprovalSaved,
    UserDisabled,
    UserEnabled,
    UserRoleChanged,
    UserSignedOut,
    PasswordChanged,
    OtherSessionsEnded,
    TotpDisabled,
    TotpReset,
    SlaSaved,
    ExclusionAdded,
    ExclusionRemoved,
    RemediationPrioritySaved,
    FindingAddedToRequest,
    FindingRemovedFromRequest,
    RemediationRuleSaved,
    RemediationRuleChanged,
    RemediationRuleDeleted,
    ProjectRenamed,
    ProjectArchived,
    ProjectRestored,
    ScreenshotsSaved,
    OobSaved,
    ProjectDeleted,
    ReportDeleted,
    SiemSaved,
    SiemRemoved,
    SsoSaved,
    SsoRemoved,
    StepRetried,
    RetryNotPossible,
    RetryNotApproved,
    RetryInFlight,
    JobRequeued,
    JobNotRetried,
    ManualFindingAdded,
    ManualFindingResolved,
    SubsidiarySaved,
    SubsidiaryDeleted,
    VendorSaved,
    VendorDeleted,
    VendorCheckQueued,
    VendorCheckNotQueued,
    PortfolioSaved,
    PortfolioDeleted,
    WafAuditSaved,
    WafAuditQueued,
    WafAuditNotQueued,
    LookalikeWatchSaved,
    LookalikeStateSaved,
    LeakSettingsSaved,
    LeakDataDeleted,
    BrandCheckQueued,
    BrandCheckNotQueued,
    BrandNotSaved,
    ZoneSaved,
    ZoneNetworkApproved,
    ZoneNetworkRevoked,
    RemoteWorkerApproved,
    RemoteWorkerRevoked,
    EnrolmentRevoked,
    ZoneScanNeedsAdmin,
    RemoteWorkersOff,
}

const ALL: [Flash; 106] = [
    Flash::AssetSaved,
    Flash::AssetKnown,
    Flash::AssetAccepted,
    Flash::AssetRejected,
    Flash::AssetNotACandidate,
    Flash::AssetUnderVendor,
    Flash::RunStarted,
    Flash::RunStopping,
    Flash::RunAlreadyFinished,
    Flash::FindingWaived,
    Flash::FindingReopened,
    Flash::NothingToReopen,
    Flash::FixClaimed,
    Flash::PageAccepted,
    Flash::IssueWaived,
    Flash::ActiveTestingAuthorised,
    Flash::ActiveTestingRevoked,
    Flash::NotCoBrand,
    Flash::CadenceSaved,
    Flash::ReviewSaved,
    Flash::MonitoringSaved,
    Flash::RemediationCreated,
    Flash::RemediationUpdated,
    Flash::RemediationStatusChanged,
    Flash::MessagePosted,
    Flash::NoteSaved,
    Flash::IntegrationSaved,
    Flash::IntegrationDeleted,
    Flash::TestQueued,
    Flash::RuleSaved,
    Flash::RuleChanged,
    Flash::RuleDeleted,
    Flash::NotificationsRead,
    Flash::ReportQueued,
    Flash::ScheduleSaved,
    Flash::ScheduleDeleted,
    Flash::TestRateLimited,
    Flash::IdentitySaved,
    Flash::IdentityHeaderDeleted,
    Flash::TagSaved,
    Flash::TagApplied,
    Flash::TagRemoved,
    Flash::TagNotApplied,
    Flash::AutoApprovalSaved,
    Flash::UserDisabled,
    Flash::UserEnabled,
    Flash::UserRoleChanged,
    Flash::UserSignedOut,
    Flash::PasswordChanged,
    Flash::OtherSessionsEnded,
    Flash::TotpDisabled,
    Flash::TotpReset,
    Flash::SlaSaved,
    Flash::ExclusionAdded,
    Flash::ExclusionRemoved,
    Flash::RemediationPrioritySaved,
    Flash::FindingAddedToRequest,
    Flash::FindingRemovedFromRequest,
    Flash::RemediationRuleSaved,
    Flash::RemediationRuleChanged,
    Flash::RemediationRuleDeleted,
    Flash::ProjectRenamed,
    Flash::ProjectArchived,
    Flash::ProjectRestored,
    Flash::ScreenshotsSaved,
    Flash::OobSaved,
    Flash::ProjectDeleted,
    Flash::ReportDeleted,
    Flash::SiemSaved,
    Flash::SiemRemoved,
    Flash::SsoSaved,
    Flash::SsoRemoved,
    Flash::StepRetried,
    Flash::RetryNotPossible,
    Flash::RetryNotApproved,
    Flash::RetryInFlight,
    Flash::JobRequeued,
    Flash::JobNotRetried,
    Flash::ManualFindingAdded,
    Flash::ManualFindingResolved,
    Flash::SubsidiarySaved,
    Flash::SubsidiaryDeleted,
    Flash::VendorSaved,
    Flash::VendorDeleted,
    Flash::VendorCheckQueued,
    Flash::VendorCheckNotQueued,
    Flash::PortfolioSaved,
    Flash::PortfolioDeleted,
    Flash::WafAuditSaved,
    Flash::WafAuditQueued,
    Flash::WafAuditNotQueued,
    Flash::LookalikeWatchSaved,
    Flash::LookalikeStateSaved,
    Flash::LeakSettingsSaved,
    Flash::LeakDataDeleted,
    Flash::BrandCheckQueued,
    Flash::BrandCheckNotQueued,
    Flash::BrandNotSaved,
    Flash::ZoneSaved,
    Flash::ZoneNetworkApproved,
    Flash::ZoneNetworkRevoked,
    Flash::RemoteWorkerApproved,
    Flash::RemoteWorkerRevoked,
    Flash::EnrolmentRevoked,
    Flash::ZoneScanNeedsAdmin,
    Flash::RemoteWorkersOff,
];

impl Flash {
    fn code(self) -> &'static str {
        match self {
            Self::AssetSaved => "asset_saved",
            Self::AssetKnown => "asset_known",
            Self::AssetAccepted => "asset_accepted",
            Self::AssetRejected => "asset_rejected",
            Self::AssetNotACandidate => "asset_not_a_candidate",
            Self::AssetUnderVendor => "asset_under_vendor",
            Self::RunStarted => "run_started",
            Self::RunStopping => "run_stopping",
            Self::RunAlreadyFinished => "run_already_finished",
            Self::FindingWaived => "finding_waived",
            Self::FindingReopened => "finding_reopened",
            Self::NothingToReopen => "nothing_to_reopen",
            Self::FixClaimed => "fix_claimed",
            Self::PageAccepted => "page_accepted",
            Self::IssueWaived => "issue_waived",
            Self::ActiveTestingAuthorised => "active_testing_authorised",
            Self::ActiveTestingRevoked => "active_testing_revoked",
            Self::NotCoBrand => "not_co_brand",
            Self::CadenceSaved => "cadence_saved",
            Self::ReviewSaved => "review_saved",
            Self::MonitoringSaved => "monitoring_saved",
            Self::RemediationCreated => "remediation_created",
            Self::RemediationUpdated => "remediation_updated",
            Self::RemediationStatusChanged => "remediation_status_changed",
            Self::MessagePosted => "message_posted",
            Self::NoteSaved => "note_saved",
            Self::IntegrationSaved => "integration_saved",
            Self::IntegrationDeleted => "integration_deleted",
            Self::TestQueued => "test_queued",
            Self::RuleSaved => "rule_saved",
            Self::RuleChanged => "rule_changed",
            Self::RuleDeleted => "rule_deleted",
            Self::NotificationsRead => "notifications_read",
            Self::ReportQueued => "report_queued",
            Self::ScheduleSaved => "schedule_saved",
            Self::ScheduleDeleted => "schedule_deleted",
            Self::TestRateLimited => "test_rate_limited",
            Self::IdentitySaved => "identity_saved",
            Self::IdentityHeaderDeleted => "identity_header_deleted",
            Self::TagSaved => "tag_saved",
            Self::TagApplied => "tag_applied",
            Self::TagRemoved => "tag_removed",
            Self::TagNotApplied => "tag_not_applied",
            Self::AutoApprovalSaved => "auto_approval_saved",
            Self::UserDisabled => "user_disabled",
            Self::UserEnabled => "user_enabled",
            Self::UserRoleChanged => "user_role_changed",
            Self::UserSignedOut => "user_signed_out",
            Self::PasswordChanged => "password_changed",
            Self::OtherSessionsEnded => "other_sessions_ended",
            Self::TotpDisabled => "totp_disabled",
            Self::TotpReset => "totp_reset",
            Self::SlaSaved => "sla_saved",
            Self::ExclusionAdded => "exclusion_added",
            Self::ZoneSaved => "zone_saved",
            Self::ZoneNetworkApproved => "zone_network_approved",
            Self::ZoneNetworkRevoked => "zone_network_revoked",
            Self::RemoteWorkerApproved => "remote_worker_approved",
            Self::RemoteWorkerRevoked => "remote_worker_revoked",
            Self::ExclusionRemoved => "exclusion_removed",
            Self::RemediationPrioritySaved => "remediation_priority_saved",
            Self::FindingAddedToRequest => "finding_added_to_request",
            Self::FindingRemovedFromRequest => "finding_removed_from_request",
            Self::RemediationRuleSaved => "remediation_rule_saved",
            Self::RemediationRuleChanged => "remediation_rule_changed",
            Self::RemediationRuleDeleted => "remediation_rule_deleted",
            Self::ProjectRenamed => "project_renamed",
            Self::ProjectArchived => "project_archived",
            Self::ProjectRestored => "project_restored",
            Self::ScreenshotsSaved => "screenshots_saved",
            Self::OobSaved => "oob_saved",
            Self::ProjectDeleted => "project_deleted",
            Self::ReportDeleted => "report_deleted",
            Self::SiemSaved => "siem_saved",
            Self::SiemRemoved => "siem_removed",
            Self::SsoSaved => "sso_saved",
            Self::SsoRemoved => "sso_removed",
            Self::StepRetried => "step_retried",
            Self::RetryNotPossible => "retry_not_possible",
            Self::RetryNotApproved => "retry_not_approved",
            Self::RetryInFlight => "retry_in_flight",
            Self::EnrolmentRevoked => "enrolment_revoked",
            Self::ZoneScanNeedsAdmin => "zone_scan_needs_admin",
            Self::RemoteWorkersOff => "remote_workers_off",
            Self::JobRequeued => "job_requeued",
            Self::JobNotRetried => "job_not_retried",
            Self::ManualFindingAdded => "manual_finding_added",
            Self::ManualFindingResolved => "manual_finding_resolved",
            Self::SubsidiarySaved => "subsidiary_saved",
            Self::SubsidiaryDeleted => "subsidiary_deleted",
            Self::VendorSaved => "vendor_saved",
            Self::VendorDeleted => "vendor_deleted",
            Self::VendorCheckQueued => "vendor_check_queued",
            Self::VendorCheckNotQueued => "vendor_check_not_queued",
            Self::PortfolioSaved => "portfolio_saved",
            Self::PortfolioDeleted => "portfolio_deleted",
            Self::WafAuditSaved => "waf_audit_saved",
            Self::WafAuditQueued => "waf_audit_queued",
            Self::WafAuditNotQueued => "waf_audit_not_queued",
            Self::LookalikeWatchSaved => "lookalike_watch_saved",
            Self::LookalikeStateSaved => "lookalike_state_saved",
            Self::LeakSettingsSaved => "leak_settings_saved",
            Self::LeakDataDeleted => "leak_data_deleted",
            Self::BrandCheckQueued => "brand_check_queued",
            Self::BrandCheckNotQueued => "brand_check_not_queued",
            Self::BrandNotSaved => "brand_not_saved",
        }
    }

    pub fn kind(self) -> FlashKind {
        match self {
            Self::AssetNotACandidate
            | Self::RunAlreadyFinished
            | Self::NothingToReopen
            | Self::NotCoBrand
            | Self::TestRateLimited
            | Self::TagNotApplied
            | Self::RetryNotPossible
            | Self::RetryNotApproved
            | Self::RetryInFlight
            | Self::ZoneScanNeedsAdmin
            | Self::RemoteWorkersOff
            | Self::JobNotRetried
            | Self::WafAuditNotQueued
            | Self::BrandCheckNotQueued
            | Self::BrandNotSaved
            | Self::VendorCheckNotQueued => FlashKind::Problem,
            _ => FlashKind::Success,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::AssetSaved => "The asset was saved.",
            Self::AssetKnown => "That asset was already in the inventory.",
            Self::AssetAccepted => {
                "The asset was accepted. It is monitored but not actively tested until someone authorises that."
            }
            Self::AssetRejected => "The asset was rejected.",
            Self::AssetUnderVendor => {
                "Saved, but a name is under a vendor domain: no scan will test it while the vendor lists that domain."
            }
            Self::AssetNotACandidate => "That asset is not waiting for a decision.",
            Self::RunStarted => "The scan was queued.",
            Self::RunStopping => "Stop requested. The scan ends when its current step has stopped.",
            Self::RunAlreadyFinished => "That scan has already finished.",
            Self::FindingWaived => "The decision was recorded.",
            Self::ActiveTestingAuthorised => {
                "Active testing is authorised for this asset. Scans may now send traffic to it."
            }
            Self::ActiveTestingRevoked => "Active testing is no longer authorised for this asset.",
            Self::NotCoBrand => {
                "Only an accepted co-brand asset can be authorised for active testing."
            }
            Self::CadenceSaved => "The scan cadence was saved.",
            Self::ReviewSaved => "The decisions were recorded.",
            Self::MonitoringSaved => "The monitoring setting was saved.",
            Self::IssueWaived => {
                "The decision was recorded for every asset with this issue, and the score was updated."
            }
            Self::FindingReopened => "The finding is open again.",
            Self::PageAccepted => "The new page is now the accepted version.",
            Self::FixClaimed => {
                "The claim was recorded. The finding stays open until a re-check no longer finds it."
            }
            Self::RemediationCreated => "The remediation request was created.",
            Self::RemediationUpdated => "The owner and due date were saved.",
            Self::RemediationStatusChanged => "The status was changed.",
            Self::MessagePosted => "The message was posted.",
            Self::NoteSaved => "The note was saved.",
            Self::IntegrationSaved => "The integration was saved.",
            Self::IntegrationDeleted => "The integration and the rules that used it were deleted.",
            Self::TestQueued => {
                "A test message was queued. Its result shows next to the integration shortly."
            }
            Self::RuleSaved => "The alert rule was saved.",
            Self::RuleChanged => "The alert rule was updated.",
            Self::RuleDeleted => "The alert rule was deleted.",
            Self::WafAuditSaved => "The WAF audit setting was saved.",
            Self::WafAuditQueued => "The WAF audit was queued. Its results show here as it runs.",
            Self::LookalikeWatchSaved => "The lookalike watch setting was saved.",
            Self::LookalikeStateSaved => "The state was saved.",
            Self::LeakSettingsSaved => "The leaked credentials settings were saved.",
            Self::LeakDataDeleted => "The key and every record were deleted.",
            Self::BrandCheckQueued => "The check was queued. Results show here when it has run.",
            Self::BrandCheckNotQueued => {
                "Nothing was queued: it is off, ran in the last hour, or is running."
            }
            Self::BrandNotSaved => "That could not be saved.",
            Self::WafAuditNotQueued => {
                "No audit was queued: it is switched off, or one was run in the last hour."
            }
            Self::NotificationsRead => "Marked as read.",
            Self::ReportQueued => "The report is being generated. Reload this page in a moment.",
            Self::ScheduleSaved => "The report schedule was saved.",
            Self::ScheduleDeleted => "The report schedule was deleted.",
            Self::IdentitySaved => "The scan identity was saved.",
            Self::IdentityHeaderDeleted => "The header was removed from the scan identity.",
            Self::TestRateLimited => {
                "Too many test messages for this integration. Try again later."
            }
            Self::TagSaved => "The tag was saved.",
            Self::TagApplied => "The tag was added to the asset.",
            Self::TagRemoved => "The tag was removed from the asset.",
            Self::AutoApprovalSaved => "The automatic approval setting was saved.",
            Self::UserDisabled => {
                "The user is disabled: signed out everywhere, and their API tokens are revoked."
            }
            Self::UserEnabled => "The user can sign in again. They need to make new API tokens.",
            Self::UserRoleChanged => {
                "The global role was saved. The user has to sign in again, and an unused password link no longer works."
            }
            Self::UserSignedOut => "The user is signed out everywhere.",
            Self::PasswordChanged => "The password was changed and your other sessions were ended.",
            Self::OtherSessionsEnded => "Your other sessions were ended.",
            Self::TotpDisabled => "Two-step sign-in is off.",
            Self::TotpReset => {
                "Two-step sign-in is off for this user, who is signed out everywhere."
            }
            Self::TagNotApplied => {
                "The tag was not added: the asset already has it or has the most tags it may have."
            }

            Self::NothingToReopen => {
                "Nothing was reopened: no decision names this finding on its own. A waiver that covers a whole issue is not changed here."
            }
            Self::SlaSaved => "The SLA policy was saved.",
            Self::ManualFindingAdded => "The finding was added.",
            Self::ManualFindingResolved => "The finding was resolved.",
            Self::SubsidiarySaved => "The subsidiary was saved.",
            Self::VendorSaved => "Saved.",
            Self::VendorDeleted => "The vendor was deleted.",
            Self::VendorCheckQueued => "A passive check was queued.",
            Self::VendorCheckNotQueued => {
                "No check was queued: checks are off or one is waiting already."
            }
            Self::SubsidiaryDeleted => {
                "The subsidiary was deleted. Its targets are now unassigned."
            }
            Self::PortfolioSaved => "The portfolio was saved.",
            Self::PortfolioDeleted => "The portfolio was deleted. Its projects are unchanged.",
            Self::ExclusionAdded => {
                "The rule was added. Scan steps that start from now on leave it out."
            }
            Self::ExclusionRemoved => "The rule was removed.",
            Self::ZoneSaved => "The zone was saved.",
            Self::ZoneNetworkApproved => "The network was approved. Scan it from this page.",
            Self::ZoneNetworkRevoked => "The approval was revoked.",
            Self::RemoteWorkerApproved => {
                "The worker was approved and may now take scans of its zone."
            }
            Self::RemoteWorkerRevoked => "The worker was revoked. Its credential no longer works.",
            Self::RemediationPrioritySaved => "The priority was saved.",
            Self::FindingAddedToRequest => "The finding was added to the request.",
            Self::FindingRemovedFromRequest => "The finding was removed from the request.",
            Self::RemediationRuleSaved => "The remediation rule was saved.",
            Self::RemediationRuleChanged => "The remediation rule was updated.",
            Self::RemediationRuleDeleted => "The remediation rule was deleted.",
            Self::ProjectRenamed => "The project was renamed.",
            Self::ProjectArchived => "The project was archived.",
            Self::ProjectRestored => "The project was restored.",
            Self::ScreenshotsSaved => "Screenshot setting saved.",
            Self::OobSaved => "Out-of-band server saved.",
            Self::ProjectDeleted => "The project and its data were deleted.",
            Self::ReportDeleted => "The report was deleted.",
            Self::SiemSaved => "The SIEM export settings were saved.",
            Self::SiemRemoved => "The SIEM export was turned off.",
            Self::SsoSaved => "The single sign-on settings were saved.",
            Self::SsoRemoved => "The saved single sign-on settings were removed.",
            Self::StepRetried => "The failed step was queued again as a new scan.",
            Self::RetryNotPossible => {
                "Nothing was retried: there is no failed step from the last 7 days, or a newer scan of this target exists."
            }
            Self::EnrolmentRevoked => "The enrolment token was revoked.",
            Self::ZoneScanNeedsAdmin => {
                "Nothing was started: only a project admin starts scans of an internal zone."
            }
            Self::RemoteWorkersOff => {
                "Nothing was started: remote workers are switched off on this server."
            }
            Self::RetryNotApproved => "Nothing was retried: this target may no longer be scanned.",
            Self::RetryInFlight => {
                "Nothing was retried: a scan of this target is already queued or running."
            }
            Self::JobRequeued => "The job was queued again.",
            Self::JobNotRetried => {
                "The job was not retried: it is too old, already queued, no longer wanted, or cannot be repeated."
            }
        }
    }

    /// What people usually do next: a link text and a path inside the project.
    pub fn next_step(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::AssetSaved | Self::AssetKnown => Some(("Scan now", "/scans#start-scan")),
            Self::IntegrationSaved => Some(("Create a rule for this", "/alert-rules#add-rule")),
            _ => None,
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        ALL.into_iter().find(|flash| flash.code() == code)
    }
}

fn cookie_name(is_secure: bool) -> &'static str {
    if is_secure {
        SECURE_COOKIE_NAME
    } else {
        PLAIN_COOKIE_NAME
    }
}

fn cookie(is_secure: bool, value: &str, max_age_seconds: u32) -> String {
    let secure = if is_secure { "; Secure" } else { "" };
    format!(
        "{}={value}; Max-Age={max_age_seconds}; Path=/; HttpOnly; SameSite=Lax{secure}",
        cookie_name(is_secure)
    )
}

/// The notice the request's cookies carry, if any.
pub fn from_headers(headers: &HeaderMap, is_secure: bool) -> Option<Flash> {
    let wanted = cookie_name(is_secure);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == wanted)
        .and_then(|(_, value)| Flash::from_code(value))
}

/// Adds the header that makes the browser drop the notice, unless the response sets a new one.
pub fn clear(response: &mut Response, is_secure: bool) {
    let name = cookie_name(is_secure);
    let sets_new_notice = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|value| value.to_str().is_ok_and(|text| text.starts_with(name)));
    if sets_new_notice {
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&cookie(is_secure, "", 0)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

/// A 303 to `location` that shows `flash` on the next page.
pub fn redirect(location: &str, flash: Flash, is_secure: bool) -> Response {
    let mut response = Redirect::to(location).into_response();
    if let Ok(value) =
        HeaderValue::from_str(&cookie(is_secure, flash.code(), COOKIE_LIFETIME_SECONDS))
    {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips_and_unknown_codes_are_ignored() {
        for flash in ALL {
            assert_eq!(Flash::from_code(flash.code()), Some(flash));
        }
        assert_eq!(Flash::from_code("<script>"), None);
    }

    #[test]
    fn the_secure_cookie_uses_the_host_prefix() {
        assert!(cookie(true, "x", 5).starts_with("__Host-limes_flash=x;"));
        assert!(cookie(true, "x", 5).contains("; Secure"));
        assert!(!cookie(false, "x", 5).contains("Secure"));
        assert!(cookie(false, "x", 5).contains("HttpOnly"));
    }
}
