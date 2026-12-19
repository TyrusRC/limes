//! The stages of a run and how each mode plans them.

use limes_db::scans::RunMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    Discovery,
    Resolve,
    /// TXT, MX, CNAME and NS lookups through the guarded resolver; runs no tool.
    Dns,
    /// groma: port sweep, service fingerprinting and version-matched CVEs on the vetted addresses.
    Network,
    /// nmap `-sV` on the ports groma found open but could not identify. Optional: see [`next_stage_after`].
    NmapFallback,
    Probe,
    /// Evaluates the stored facts; runs no tool.
    Checks,
    Crawl,
    Dast,
}

const ASM_STAGES: &[Stage] = &[
    Stage::Discovery,
    Stage::Resolve,
    Stage::Dns,
    Stage::Network,
    Stage::Probe,
    Stage::Checks,
];
const FULL_STAGES: &[Stage] = &[
    Stage::Discovery,
    Stage::Resolve,
    Stage::Dns,
    Stage::Network,
    Stage::Probe,
    Stage::Checks,
    Stage::Crawl,
    Stage::Dast,
];
/// Every stage, including the optional one that no mode lists.
const ALL_STAGES: &[Stage] = &[
    Stage::Discovery,
    Stage::Resolve,
    Stage::Dns,
    Stage::Network,
    Stage::NmapFallback,
    Stage::Probe,
    Stage::Checks,
    Stage::Crawl,
    Stage::Dast,
];
const CHECK_STAGES: &[Stage] = &[Stage::Probe, Stage::Checks];

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Resolve => "resolve",
            Self::Dns => "dns",
            Self::Network => "network",
            Self::NmapFallback => "nmap_fallback",
            Self::Probe => "probe",
            Self::Checks => "checks",
            Self::Crawl => "crawl",
            Self::Dast => "dast",
        }
    }

    /// `ports` is the name the stage had while naabu ran it; a job queued under it still resolves.
    pub fn parse(text: &str) -> Option<Self> {
        if text == "ports" {
            return Some(Self::Network);
        }
        ALL_STAGES
            .iter()
            .copied()
            .find(|stage| stage.as_str() == text)
    }

    /// The queue `kind` of a stage job.
    pub fn job_kind(self) -> String {
        format!("stage.{}", self.as_str())
    }

    /// Stages that send traffic to the target (not just DNS or third-party data): they pass the full scope gate,
    /// including the live check that every resolved address is public.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Network | Self::NmapFallback | Self::Probe | Self::Crawl | Self::Dast
        )
    }

    /// Whether the output of a stopped or failed stage is still ingested. A half-run DAST must not be able to
    /// "fix" anything, so its findings are only submitted when the stage succeeds.
    pub fn keeps_partial_output(self) -> bool {
        self != Self::Dast
    }
}

/// asm = discovery, resolve, dns, network, probe, checks; full = asm + crawl, dast; check = probe, checks. The
/// optional `nmap_fallback` stage is not listed: [`next_stage_after`] inserts it after `network` when enabled.
pub fn stages_for(mode: RunMode) -> &'static [Stage] {
    match mode {
        RunMode::Asm => ASM_STAGES,
        RunMode::Full => FULL_STAGES,
        RunMode::Check => CHECK_STAGES,
    }
}

pub fn first_stage(mode: RunMode) -> Stage {
    stages_for(mode)[0]
}

pub fn next_stage(mode: RunMode, stage: Stage) -> Option<Stage> {
    next_stage_after(mode, stage, false)
}

/// The stage that follows `stage`. With `nmap_fallback` the optional stage runs right after `network` in the modes
/// that have it, and itself is followed by what followed `network`.
pub fn next_stage_after(mode: RunMode, stage: Stage, nmap_fallback: bool) -> Option<Stage> {
    let stages = stages_for(mode);
    if stage == Stage::NmapFallback {
        return next_stage_after(mode, Stage::Network, false);
    }
    let position = stages.iter().position(|candidate| *candidate == stage)?;
    if nmap_fallback && stage == Stage::Network {
        return Some(Stage::NmapFallback);
    }
    stages.get(position + 1).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_plan_the_documented_stages() {
        assert_eq!(
            stages_for(RunMode::Asm),
            [
                Stage::Discovery,
                Stage::Resolve,
                Stage::Dns,
                Stage::Network,
                Stage::Probe,
                Stage::Checks
            ]
        );
        assert_eq!(stages_for(RunMode::Check), [Stage::Probe, Stage::Checks]);
        assert_eq!(stages_for(RunMode::Full).len(), 8);
        assert_eq!(next_stage(RunMode::Asm, Stage::Probe), Some(Stage::Checks));
        assert_eq!(next_stage(RunMode::Asm, Stage::Checks), None);
        assert_eq!(next_stage(RunMode::Full, Stage::Checks), Some(Stage::Crawl));
        assert_eq!(next_stage(RunMode::Full, Stage::Crawl), Some(Stage::Dast));
        assert_eq!(next_stage(RunMode::Check, Stage::Discovery), None);
        assert!(!Stage::Checks.is_active());
    }

    #[test]
    fn the_optional_fallback_stage_follows_network_only_when_enabled() {
        assert_eq!(
            next_stage_after(RunMode::Asm, Stage::Network, false),
            Some(Stage::Probe)
        );
        assert_eq!(
            next_stage_after(RunMode::Asm, Stage::Network, true),
            Some(Stage::NmapFallback)
        );
        assert_eq!(
            next_stage_after(RunMode::Full, Stage::NmapFallback, true),
            Some(Stage::Probe)
        );
        // `check` mode has no network stage, so no fallback either.
        assert_eq!(next_stage_after(RunMode::Check, Stage::Discovery, true), None);
        assert_eq!(Stage::parse("ports"), Some(Stage::Network));
        assert_eq!(Stage::parse("nmap_fallback"), Some(Stage::NmapFallback));
        assert!(Stage::NmapFallback.is_active());
    }

    #[test]
    fn names_round_trip_and_only_contacting_stages_are_active() {
        for stage in ALL_STAGES {
            assert_eq!(Stage::parse(stage.as_str()), Some(*stage));
        }
        assert_eq!(Stage::parse("nmap"), None);
        assert_eq!(Stage::parse("naabu"), None);
        assert!(!Stage::Discovery.is_active() && !Stage::Resolve.is_active());
        assert!(Stage::Network.is_active() && Stage::Dast.is_active());
        assert!(!Stage::Dast.keeps_partial_output());
    }
}
