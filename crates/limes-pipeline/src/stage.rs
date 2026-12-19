//! The stages of a run and how each mode plans them.

use limes_db::scans::RunMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    Discovery,
    Resolve,
    /// TXT, MX, CNAME and NS lookups through the guarded resolver; runs no tool.
    Dns,
    Ports,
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
    Stage::Ports,
    Stage::Probe,
    Stage::Checks,
];
const FULL_STAGES: &[Stage] = &[
    Stage::Discovery,
    Stage::Resolve,
    Stage::Dns,
    Stage::Ports,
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
            Self::Ports => "ports",
            Self::Probe => "probe",
            Self::Checks => "checks",
            Self::Crawl => "crawl",
            Self::Dast => "dast",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        FULL_STAGES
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
        matches!(self, Self::Ports | Self::Probe | Self::Crawl | Self::Dast)
    }

    /// Whether the output of a stopped or failed stage is still ingested. A half-run DAST must not be able to
    /// "fix" anything, so its findings are only submitted when the stage succeeds.
    pub fn keeps_partial_output(self) -> bool {
        self != Self::Dast
    }
}

/// asm = discovery, resolve, dns, ports, probe, checks; full = asm + crawl, dast; check = probe, checks.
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
    let stages = stages_for(mode);
    let position = stages.iter().position(|candidate| *candidate == stage)?;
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
                Stage::Ports,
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
    fn names_round_trip_and_only_contacting_stages_are_active() {
        for stage in stages_for(RunMode::Full) {
            assert_eq!(Stage::parse(stage.as_str()), Some(*stage));
        }
        assert_eq!(Stage::parse("nmap"), None);
        assert!(!Stage::Discovery.is_active() && !Stage::Resolve.is_active());
        assert!(Stage::Ports.is_active() && Stage::Dast.is_active());
        assert!(!Stage::Dast.keeps_partial_output());
    }
}
