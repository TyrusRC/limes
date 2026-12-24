//! The scan level fields shared by the form that starts a scan and the form that sets a schedule.

use limes_core::scan_level::{ProfileError, SEVERITIES, ScanLevel, ScanProfile};
use serde::Deserialize;

/// What the fields post. All are optional: without them a scan is standard.
#[derive(Deserialize, Default)]
pub(super) struct LevelFields {
    #[serde(default)]
    level: String,
    /// Comma or space separated.
    #[serde(default)]
    tags: String,
    #[serde(default)]
    severity_critical: Option<String>,
    #[serde(default)]
    severity_high: Option<String>,
    #[serde(default)]
    severity_medium: Option<String>,
    #[serde(default)]
    severity_low: Option<String>,
    #[serde(default)]
    severity_info: Option<String>,
    #[serde(default)]
    severity_unknown: Option<String>,
    #[serde(default)]
    timeout_hours: String,
}

impl LevelFields {
    pub fn profile(&self) -> Result<ScanProfile, ProfileError> {
        let level = match self.level.as_str() {
            "" => ScanLevel::default().as_str(),
            level => level,
        };
        // In the order of [`SEVERITIES`].
        let ticked = [
            &self.severity_critical,
            &self.severity_high,
            &self.severity_medium,
            &self.severity_low,
            &self.severity_info,
            &self.severity_unknown,
        ];
        let severities: Vec<&str> = SEVERITIES
            .into_iter()
            .zip(ticked)
            .filter_map(|(name, field)| field.as_ref().map(|_| name))
            .collect();
        let tags: Vec<&str> = self
            .tags
            .split([',', ' '])
            .filter(|tag| !tag.is_empty())
            .collect();
        // A limit left over in the form from another level is not an error.
        let takes_timeout = ScanLevel::parse(level).is_some_and(ScanLevel::takes_timeout);
        let timeout = match self.timeout_hours.trim() {
            text if text.is_empty() || !takes_timeout => None,
            text => Some(text.parse().map_err(|_| ProfileError::Timeout)?),
        };
        ScanProfile::parse(level, &[], &tags, &severities, timeout)
    }

    /// The fields as posted, to show a refused form again.
    pub fn view(&self) -> LevelView {
        let ticked = [
            &self.severity_critical,
            &self.severity_high,
            &self.severity_medium,
            &self.severity_low,
            &self.severity_info,
            &self.severity_unknown,
        ];
        LevelView {
            selected: ScanLevel::parse(&self.level).unwrap_or_default().as_str(),
            tags: self.tags.clone(),
            severities: SEVERITIES
                .into_iter()
                .zip(ticked)
                .map(|(name, field)| (name, field.is_some()))
                .collect(),
            timeout_hours: self.timeout_hours.clone(),
            ..LevelView::of(&ScanProfile::default())
        }
    }
}

/// What the fields show.
pub(super) struct LevelView {
    pub levels: [&'static str; 4],
    pub selected: &'static str,
    pub tags: String,
    pub severities: Vec<(&'static str, bool)>,
    pub timeout_hours: String,
}

impl LevelView {
    pub fn of(profile: &ScanProfile) -> Self {
        Self {
            levels: ScanLevel::ALL.map(ScanLevel::as_str),
            selected: profile.level.as_str(),
            tags: profile
                .tags
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", "),
            severities: SEVERITIES
                .into_iter()
                .map(|name| (name, profile.severities.contains(name)))
                .collect(),
            timeout_hours: profile
                .timeout_hours
                .map(|hours| hours.to_string())
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_fields_are_a_standard_scan_and_custom_ones_narrow() {
        assert_eq!(
            LevelFields::default().profile().unwrap(),
            ScanProfile::default()
        );
        let fields = LevelFields {
            level: "custom".into(),
            tags: "wordpress, apache".into(),
            severity_high: Some("on".into()),
            timeout_hours: "8".into(),
            ..LevelFields::default()
        };
        let profile = fields.profile().unwrap();
        assert_eq!(profile.tags.len(), 2);
        assert_eq!(profile.severities.iter().collect::<Vec<_>>(), ["high"]);
        assert_eq!(profile.timeout_hours, Some(8));
        let standard = LevelFields {
            level: "standard".into(),
            ..fields
        };
        assert_eq!(standard.profile().unwrap(), ScanProfile::default());
        let refused = LevelFields {
            level: "custom".into(),
            timeout_hours: "99".into(),
            ..standard
        };
        assert!(refused.profile().is_err());
        let view = refused.view();
        assert_eq!(view.selected, "custom");
        assert_eq!(view.tags, "wordpress, apache");
        assert_eq!(view.timeout_hours, "99");
        assert!(view.severities.contains(&("high", true)));
    }
}
