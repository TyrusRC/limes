//! How much a scan looks for. The level only chooses from the vetted template bundle: templates known to change or
//! run something on a target, log in, flood or fuzz are not in the bundle and no level or selection brings them back.

use std::collections::BTreeSet;

use thiserror::Error;

/// The severities a custom selection can name.
pub const SEVERITIES: [&str; 6] = ["critical", "high", "medium", "low", "info", "unknown"];
pub const MAX_TAGS: usize = 20;
const MAX_TAG_CHARS: usize = 40;
pub const MAX_TIMEOUT_HOURS: u8 = 24;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ScanLevel {
    /// Exposed files and technologies only.
    Light,
    /// Known CVEs, exposed files and technologies of web services.
    #[default]
    Standard,
    /// Everything vetted in the bundle.
    Maximum,
    /// A selection of the vetted bundle.
    Custom,
}

impl ScanLevel {
    pub const ALL: [Self; 4] = [Self::Light, Self::Standard, Self::Maximum, Self::Custom];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Standard => "standard",
            Self::Maximum => "maximum",
            Self::Custom => "custom",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.as_str() == text)
    }

    /// Whether a run of this level may have its own time limit.
    pub fn takes_timeout(self) -> bool {
        matches!(self, Self::Maximum | Self::Custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScanProtocol {
    Http,
    Dns,
    Ssl,
    /// Network services, by the port they listen on.
    Tcp,
}

impl ScanProtocol {
    pub const ALL: [Self; 4] = [Self::Http, Self::Dns, Self::Ssl, Self::Tcp];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Dns => "dns",
            Self::Ssl => "ssl",
            Self::Tcp => "tcp",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.as_str() == text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProfileError {
    #[error("unknown scan level")]
    Level,
    #[error("unknown protocol")]
    Protocol,
    #[error("unknown severity")]
    Severity,
    #[error("a tag is letters, digits, '.', '_' or '-', and there are at most 20")]
    Tag,
    #[error("a time limit is 1 to 24 hours, for maximum and custom scans")]
    Timeout,
}

/// The level of a run or schedule, with what a custom one selects. An empty set of a custom selection means all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanProfile {
    pub level: ScanLevel,
    pub protocols: BTreeSet<ScanProtocol>,
    pub tags: BTreeSet<String>,
    pub severities: BTreeSet<String>,
    /// For one batch of services.
    pub timeout_hours: Option<u8>,
}

impl ScanProfile {
    /// Validates what a person or a stored row says. The selection of any level but custom is ignored.
    pub fn parse<S: AsRef<str>>(
        level: &str,
        protocols: &[S],
        tags: &[S],
        severities: &[S],
        timeout_hours: Option<i64>,
    ) -> Result<Self, ProfileError> {
        let level = ScanLevel::parse(level).ok_or(ProfileError::Level)?;
        let mut profile = Self {
            level,
            ..Self::default()
        };
        if let Some(hours) = timeout_hours {
            profile.timeout_hours = u8::try_from(hours)
                .ok()
                .filter(|hours| level.takes_timeout() && (1..=MAX_TIMEOUT_HOURS).contains(hours))
                .map(Some)
                .ok_or(ProfileError::Timeout)?;
        }
        if level != ScanLevel::Custom {
            return Ok(profile);
        }
        for protocol in protocols {
            let protocol = ScanProtocol::parse(protocol.as_ref()).ok_or(ProfileError::Protocol)?;
            profile.protocols.insert(protocol);
        }
        for severity in severities {
            let severity = severity.as_ref().trim().to_ascii_lowercase();
            if !SEVERITIES.contains(&severity.as_str()) {
                return Err(ProfileError::Severity);
            }
            profile.severities.insert(severity);
        }
        for tag in tags {
            let tag = tag.as_ref().trim().to_ascii_lowercase();
            if tag.is_empty() {
                continue;
            }
            let is_plain = tag.len() <= MAX_TAG_CHARS
                && !tag.starts_with('-')
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
            if !is_plain {
                return Err(ProfileError::Tag);
            }
            profile.tags.insert(tag);
        }
        if profile.tags.len() > MAX_TAGS {
            return Err(ProfileError::Tag);
        }
        Ok(profile)
    }

    /// The protocols whose templates a run of this profile uses: light and standard are web only, maximum is all of
    /// them, custom is what was chosen (none chosen means all). Javascript templates are never run.
    pub fn run_protocols(&self) -> Vec<ScanProtocol> {
        match self.level {
            ScanLevel::Light | ScanLevel::Standard => vec![ScanProtocol::Http],
            ScanLevel::Custom if !self.protocols.is_empty() => {
                self.protocols.iter().copied().collect()
            }
            ScanLevel::Maximum | ScanLevel::Custom => ScanProtocol::ALL.to_vec(),
        }
    }

    pub fn of_level(level: ScanLevel) -> Self {
        Self {
            level,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(
        level: &str,
        tags: &[&str],
        timeout: Option<i64>,
    ) -> Result<ScanProfile, ProfileError> {
        ScanProfile::parse(level, &[], tags, &[], timeout)
    }

    #[test]
    fn only_a_custom_profile_keeps_a_selection() {
        assert!(
            parse("maximum", &["wordpress"], None)
                .unwrap()
                .tags
                .is_empty()
        );
        let custom = parse("custom", &[" WordPress ", ""], Some(5)).unwrap();
        assert_eq!(custom.tags, BTreeSet::from(["wordpress".to_owned()]));
        assert_eq!(custom.timeout_hours, Some(5));
    }

    #[test]
    fn only_maximum_and_custom_leave_the_web() {
        use ScanProtocol::{Dns, Http, Ssl, Tcp};
        for level in [ScanLevel::Light, ScanLevel::Standard] {
            assert_eq!(ScanProfile::of_level(level).run_protocols(), [Http]);
        }
        for level in [ScanLevel::Maximum, ScanLevel::Custom] {
            assert_eq!(
                ScanProfile::of_level(level).run_protocols(),
                [Http, Dns, Ssl, Tcp]
            );
        }
        let custom = ScanProfile::parse("custom", &["ssl"], &[], &[], None).unwrap();
        assert_eq!(custom.run_protocols(), [Ssl]);
        for refused in ["udp", "network", "javascript"] {
            assert_eq!(
                ScanProfile::parse("custom", &[refused], &[], &[], None),
                Err(ProfileError::Protocol)
            );
        }
    }

    #[test]
    fn what_could_change_the_command_is_refused() {
        for tag in ["-itags", "a,b", "a b", "../x"] {
            assert_eq!(
                parse("custom", &[tag], None),
                Err(ProfileError::Tag),
                "{tag}"
            );
        }
        assert_eq!(parse("everything", &[], None), Err(ProfileError::Level));
        for (level, hours) in [("standard", 5), ("maximum", 0), ("custom", 25)] {
            assert_eq!(parse(level, &[], Some(hours)), Err(ProfileError::Timeout));
        }
        assert_eq!(
            ScanProfile::parse("custom", &["code"], &[], &[], None),
            Err(ProfileError::Protocol)
        );
        assert_eq!(
            ScanProfile::parse("custom", &[], &[], &["severe"], None),
            Err(ProfileError::Severity)
        );
    }
}
