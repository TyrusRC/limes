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
    /// nuclei: signed CVE templates against the probed web services. Optional: see [`next_stage_after`].
    Nuclei,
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
/// Every stage, including the optional ones that no mode lists.
const ALL_STAGES: &[Stage] = &[
    Stage::Discovery,
    Stage::Resolve,
    Stage::Dns,
    Stage::Network,
    Stage::NmapFallback,
    Stage::Probe,
    Stage::Checks,
    Stage::Nuclei,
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
            Self::Nuclei => "nuclei",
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
            Self::Network
                | Self::NmapFallback
                | Self::Probe
                | Self::Nuclei
                | Self::Crawl
                | Self::Dast
        )
    }

    /// The scanner of this stage is given addresses, not names, so it connects nowhere else.
    pub fn connects_by_address(self) -> bool {
        matches!(self, Self::Network | Self::NmapFallback)
    }

    /// Whether the stage may run for a host outside the owned roots of the project. Such a host is tested as a web site
    /// only: its addresses are shared or belong to someone else, so there is no port scan, and no search for names
    /// below it.
    pub fn is_allowed_outside_roots(self) -> bool {
        match self {
            Self::Resolve
            | Self::Dns
            | Self::Probe
            | Self::Checks
            | Self::Nuclei
            | Self::Crawl
            | Self::Dast => true,
            Self::Discovery | Self::Network | Self::NmapFallback => false,
        }
    }

    /// Whether the stage may run for an address or network: port scan, then probe and checks on what is open. The
    /// other stages search or test by name.
    pub fn is_allowed_on_addresses(self) -> bool {
        matches!(
            self,
            Self::Network | Self::NmapFallback | Self::Probe | Self::Checks
        )
    }

    /// Whether the output of a stopped or failed stage is still ingested. A half-run vulnerability scan
    /// must not be able to "fix" anything, so its findings are only submitted when the stage succeeds.
    pub fn keeps_partial_output(self) -> bool {
        !matches!(self, Self::Dast | Self::Nuclei)
    }
}

/// What kind of target a run has, which limits its stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// An owned root domain and the hosts under it.
    Full,
    /// A host outside the owned roots: tested as a web site only.
    WebOnly,
    /// A public address or network the project owns.
    Addresses,
    /// A network of an internal zone: a port scan by a remote worker. The checks of the later stages describe what the
    /// internet can reach, which says nothing about a private address.
    Zone,
}

impl Reach {
    pub fn allows(self, stage: Stage) -> bool {
        match self {
            Self::Full => true,
            Self::WebOnly => stage.is_allowed_outside_roots(),
            Self::Addresses => stage.is_allowed_on_addresses(),
            Self::Zone => stage == Stage::Network,
        }
    }
}

/// asm = discovery, resolve, dns, network, probe, checks; full = asm + crawl, dast; check = probe, checks. The
/// optional stages are not listed: [`next_stage_after`] inserts `nmap_fallback` after `network` and `nuclei` at the end
/// (asm and full runs) when they are enabled.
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

/// The optional stages a worker runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptionalStages {
    pub nmap_fallback: bool,
    pub nuclei: bool,
}

pub fn next_stage(mode: RunMode, stage: Stage) -> Option<Stage> {
    next_stage_after(mode, stage, OptionalStages::default())
}

/// The stage that follows `stage`. `nmap_fallback` runs right after `network`. `nuclei` takes hours on many services, so
/// it is the last stage: it can neither delay another one nor stop it by failing. `check` runs only re-probe, so they
/// have no optional stage.
pub fn next_stage_after(mode: RunMode, stage: Stage, optional: OptionalStages) -> Option<Stage> {
    let stages = stages_for(mode);
    if stage == Stage::NmapFallback {
        return next_stage(mode, Stage::Network);
    }
    if stage == Stage::Nuclei {
        return None;
    }
    let position = stages.iter().position(|candidate| *candidate == stage)?;
    if optional.nmap_fallback && stage == Stage::Network {
        return Some(Stage::NmapFallback);
    }
    let last = (optional.nuclei && mode != RunMode::Check).then_some(Stage::Nuclei);
    stages.get(position + 1).copied().or(last)
}

/// The first stage of a run that its `reach` allows.
pub fn first_stage_for(mode: RunMode, reach: Reach) -> Stage {
    let first = first_stage(mode);
    if reach.allows(first) {
        return first;
    }
    next_stage_for(mode, first, OptionalStages::default(), reach).unwrap_or(first)
}

/// [`next_stage_after`], skipping the stages that `reach` does not allow.
pub fn next_stage_for(
    mode: RunMode,
    stage: Stage,
    optional: OptionalStages,
    reach: Reach,
) -> Option<Stage> {
    let mut next = next_stage_after(mode, stage, optional);
    while let Some(candidate) = next {
        if reach.allows(candidate) {
            break;
        }
        next = next_stage_after(mode, candidate, optional);
    }
    next
}

/// How many steps a run has in all: the `planned` ones so far and those that follow `last`. A step is planned only
/// when the one before it ends, and the optional ones depend on the worker, so the total can grow by them.
pub fn total_steps(mode: RunMode, reach: Reach, planned: usize, last: Stage) -> usize {
    let following = std::iter::successors(Some(last), |stage| {
        next_stage_for(mode, *stage, OptionalStages::default(), reach)
    });
    planned + following.skip(1).count()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_total_counts_planned_and_following_steps() {
        assert_eq!(
            total_steps(RunMode::Asm, Reach::Full, 1, Stage::Discovery),
            6
        );
        assert_eq!(
            total_steps(RunMode::Asm, Reach::WebOnly, 1, Stage::Resolve),
            4
        );
        // A retry that starts late, and the optional last step.
        assert_eq!(total_steps(RunMode::Full, Reach::Full, 1, Stage::Crawl), 2);
        assert_eq!(total_steps(RunMode::Asm, Reach::Full, 7, Stage::Nuclei), 7);
    }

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
    fn nuclei_is_the_last_stage_of_asm_and_full_runs_when_enabled() {
        let enabled = OptionalStages {
            nuclei: true,
            ..OptionalStages::default()
        };
        for (mode, before) in [(RunMode::Asm, Stage::Checks), (RunMode::Full, Stage::Dast)] {
            assert_eq!(next_stage_after(mode, before, enabled), Some(Stage::Nuclei));
            assert_eq!(next_stage(mode, before), None);
            assert_eq!(next_stage_after(mode, Stage::Nuclei, enabled), None);
        }
        assert_eq!(
            next_stage_after(RunMode::Full, Stage::Checks, enabled),
            Some(Stage::Crawl)
        );
        assert_eq!(
            next_stage_after(RunMode::Check, Stage::Checks, enabled),
            None
        );
        assert!(Stage::Nuclei.is_active() && !Stage::Nuclei.keeps_partial_output());
    }

    #[test]
    fn the_optional_fallback_stage_follows_network_only_when_enabled() {
        let with_nmap = OptionalStages {
            nmap_fallback: true,
            ..OptionalStages::default()
        };
        assert_eq!(
            next_stage_after(RunMode::Asm, Stage::Network, OptionalStages::default()),
            Some(Stage::Probe)
        );
        assert_eq!(
            next_stage_after(RunMode::Asm, Stage::Network, with_nmap),
            Some(Stage::NmapFallback)
        );
        assert_eq!(
            next_stage_after(RunMode::Full, Stage::NmapFallback, with_nmap),
            Some(Stage::Probe)
        );
        // `check` mode has no network stage, so no fallback either.
        assert_eq!(
            next_stage_after(RunMode::Check, Stage::Discovery, with_nmap),
            None
        );
        assert_eq!(Stage::parse("ports"), Some(Stage::Network));
        assert_eq!(Stage::parse("nmap_fallback"), Some(Stage::NmapFallback));
        assert!(Stage::NmapFallback.is_active());
    }

    #[test]
    fn web_only_runs_skip_discovery_and_every_port_scan() {
        let all = OptionalStages {
            nmap_fallback: true,
            nuclei: true,
        };
        for (mode, wanted) in [
            (
                RunMode::Asm,
                &[
                    Stage::Resolve,
                    Stage::Dns,
                    Stage::Probe,
                    Stage::Checks,
                    Stage::Nuclei,
                ][..],
            ),
            (
                RunMode::Full,
                &[
                    Stage::Resolve,
                    Stage::Dns,
                    Stage::Probe,
                    Stage::Checks,
                    Stage::Crawl,
                    Stage::Dast,
                    Stage::Nuclei,
                ][..],
            ),
            (RunMode::Check, &[Stage::Probe, Stage::Checks][..]),
        ] {
            let mut stages = vec![first_stage_for(mode, Reach::WebOnly)];
            while let Some(next) =
                next_stage_for(mode, stages[stages.len() - 1], all, Reach::WebOnly)
            {
                stages.push(next);
            }
            assert_eq!(stages, wanted, "{mode:?}");
        }
        assert_eq!(first_stage_for(RunMode::Asm, Reach::Full), Stage::Discovery);
        assert_eq!(
            next_stage_for(RunMode::Asm, Stage::Network, all, Reach::Full),
            Some(Stage::NmapFallback)
        );
    }

    #[test]
    fn address_runs_scan_ports_then_probe_and_check() {
        let all = OptionalStages {
            nmap_fallback: false,
            nuclei: true,
        };
        for mode in [RunMode::Asm, RunMode::Full] {
            let mut stages = vec![first_stage_for(mode, Reach::Addresses)];
            while let Some(next) =
                next_stage_for(mode, stages[stages.len() - 1], all, Reach::Addresses)
            {
                stages.push(next);
            }
            assert_eq!(stages, [Stage::Network, Stage::Probe, Stage::Checks]);
        }
        assert_eq!(
            first_stage_for(RunMode::Check, Reach::Addresses),
            Stage::Probe
        );
    }

    #[test]
    fn zone_runs_only_scan_ports() {
        let all = OptionalStages {
            nmap_fallback: true,
            nuclei: true,
        };
        for mode in [RunMode::Asm, RunMode::Full] {
            assert_eq!(first_stage_for(mode, Reach::Zone), Stage::Network);
            assert_eq!(next_stage_for(mode, Stage::Network, all, Reach::Zone), None);
        }
    }

    #[test]
    fn names_round_trip_and_only_contacting_stages_are_active() {
        for stage in ALL_STAGES {
            assert_eq!(Stage::parse(stage.as_str()), Some(*stage));
        }
        assert_eq!(Stage::parse("nmap"), None);
        assert!(!Stage::Discovery.is_active() && !Stage::Resolve.is_active());
        assert!(Stage::Network.is_active() && Stage::Dast.is_active());
        assert!(!Stage::Dast.keeps_partial_output());
    }
}
