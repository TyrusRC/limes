//! The scan tools and template bundle this build ships, for people to read. The pins are read from the Dockerfile the
//! program was built from, so there is no second list to keep in step. Nothing here installs or checks a binary.

use crate::config::Tool;
use crate::nuclei_stage::template_directories;
use crate::stage::{OptionalStages, Stage, first_stage, next_stage_after};
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::RunMode;

const DOCKERFILE: &str = include_str!("../../../Dockerfile");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub version: &'static str,
    /// SHA-256 of the downloaded release asset; `None` for a distribution package.
    pub sha256: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct ShippedTool {
    pub name: &'static str,
    pub pin: Option<Pin>,
    pub stage: Stage,
    /// The kinds of run that plan the stage, when it is enabled.
    pub modes: Vec<RunMode>,
}

/// The parts of the template bundle one scan level runs.
#[derive(Debug, Clone)]
pub struct LevelTemplates {
    pub level: ScanLevel,
    pub directories: Vec<&'static str>,
}

#[derive(Debug, Clone)]
pub struct TemplateBundle {
    pub name: &'static str,
    pub pin: Option<Pin>,
    pub stage: Stage,
    pub modes: Vec<RunMode>,
    pub levels: Vec<LevelTemplates>,
}

fn build_arg(name: &str) -> Option<&'static str> {
    DOCKERFILE
        .lines()
        .filter_map(|line| line.strip_prefix("ARG "))
        .filter_map(|line| line.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.trim())
}

fn pin(prefix: &str) -> Option<Pin> {
    Some(Pin {
        version: build_arg(&format!("{prefix}_VERSION"))?,
        sha256: build_arg(&format!("{prefix}_SHA256")),
    })
}

fn modes_of(stage: Stage) -> Vec<RunMode> {
    let optional = OptionalStages {
        nmap_fallback: true,
        nuclei: true,
    };
    [RunMode::Asm, RunMode::Full, RunMode::Check]
        .into_iter()
        .filter(|&mode| {
            std::iter::successors(Some(first_stage(mode)), |&current| {
                next_stage_after(mode, current, optional)
            })
            .any(|planned| planned == stage)
        })
        .collect()
}

/// Every scanner the pipeline can run. Scan levels do not change which tools run, only which templates.
pub fn shipped_tools() -> Vec<ShippedTool> {
    Tool::ALL
        .into_iter()
        .map(|tool| ShippedTool {
            name: tool.binary_name(),
            pin: pin(&tool.binary_name().to_ascii_uppercase()),
            stage: tool.stage(),
            modes: modes_of(tool.stage()),
        })
        .collect()
}

pub fn template_bundles() -> Vec<TemplateBundle> {
    let levels: Vec<LevelTemplates> = ScanLevel::ALL
        .into_iter()
        .map(|level| {
            let protocols: Vec<ScanProtocol> = ScanProfile::of_level(level).run_protocols();
            LevelTemplates {
                level,
                directories: protocols
                    .into_iter()
                    .flat_map(|protocol| template_directories(level, protocol))
                    .copied()
                    .collect(),
            }
        })
        .collect();
    // The custom templates are their own download, so they are listed apart.
    let custom: Vec<LevelTemplates> = levels
        .iter()
        .filter(|row| row.directories.contains(&"custom"))
        .map(|row| LevelTemplates {
            level: row.level,
            directories: vec!["custom"],
        })
        .collect();
    let levels: Vec<LevelTemplates> = levels
        .into_iter()
        .map(|mut row| {
            row.directories.retain(|part| *part != "custom");
            row
        })
        .collect();
    let official = TemplateBundle {
        name: "nuclei-templates",
        pin: pin("NUCLEI_TEMPLATES"),
        stage: Stage::Nuclei,
        modes: modes_of(Stage::Nuclei),
        levels,
    };
    let own = TemplateBundle {
        name: "custom-nuclei-templates",
        pin: pin("CUSTOM_TEMPLATES"),
        levels: custom,
        ..official.clone()
    };
    vec![official, own]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_sha256(text: &str) -> bool {
        text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    #[test]
    fn every_shipped_tool_has_its_pin() {
        for tool in shipped_tools() {
            let pin = tool.pin.expect(tool.name);
            assert!(!pin.version.is_empty(), "{}", tool.name);
            // nmap is the distribution package; everything else is a download with a checksum.
            assert_eq!(pin.sha256.is_none(), tool.name == "nmap", "{}", tool.name);
            assert!(pin.sha256.is_none_or(is_sha256), "{}", tool.name);
            assert!(!tool.modes.is_empty(), "{}", tool.name);
        }
        for bundle in template_bundles() {
            assert!(
                bundle.pin.and_then(|pin| pin.sha256).is_some_and(is_sha256),
                "{}",
                bundle.name
            );
        }
    }

    #[test]
    fn levels_and_modes_follow_the_pipeline() {
        let levels = template_bundles().remove(0).levels;
        assert_eq!(
            levels[0].directories,
            ["http/exposures", "http/technologies"]
        );
        assert!(!levels[1].directories.contains(&"dns"));
        assert!(levels[2].directories.contains(&"dns") && levels[2].directories.contains(&"ssl"));
        assert_eq!(modes_of(Stage::Dast), [RunMode::Full]);
        assert_eq!(
            modes_of(Stage::Probe),
            [RunMode::Asm, RunMode::Full, RunMode::Check]
        );
    }
}
