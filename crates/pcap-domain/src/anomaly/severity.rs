//! How much an anomaly matters. Severity is judged on impact and is computed
//! independently of confidence, so a certain finding about a small effect stays
//! low rather than becoming alarming (PCAP-SD-005 §13, §14).
use std::{error::Error, fmt, str::FromStr};

/// Severity levels of PCAP-SD-005 §13.1, ordered from a bare observation to a
/// system-wide communication impact with sufficient evidence behind it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// An observed fact or hint, not itself a problem.
    #[default]
    Info,
    /// An anomaly with a small effect.
    Low,
    /// A likely effect on part of the communication or on performance.
    Medium,
    /// A clear business communication failure is plausible.
    High,
    /// A severe system-level communication impact with sufficient evidence.
    Critical,
}

impl Severity {
    /// Every level, weakest first; the order is the ordering of the enum.
    pub const ALL: &'static [Self] = &[
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// A single 500 response or a lone RST is not proof of a severe impact, so
    /// neither may raise a finding to `Critical` on its own
    /// (PCAP-SD-005 §13.2, §13.4).
    pub const fn is_advisory(self) -> bool {
        matches!(self, Self::Info | Self::Low)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A severity label that is not one of the five documented levels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidSeverity;

impl fmt::Display for InvalidSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("severity must be one of info, low, medium, high, critical")
    }
}

impl Error for InvalidSeverity {}

impl FromStr for Severity {
    type Err = InvalidSeverity;

    /// Accepts the documented labels in any ASCII case; thresholds and levels
    /// written in configuration files reach the domain through here.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(InvalidSeverity),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_order_from_observation_to_impact() {
        assert!(Severity::default() == Severity::Info);
        for pair in Severity::ALL.windows(2) {
            assert!(pair[0] < pair[1], "{} must rank below {}", pair[0], pair[1]);
        }
        assert!(Severity::Critical > Severity::High);
    }

    #[test]
    fn labels_round_trip_in_any_case() {
        for level in Severity::ALL {
            let upper = level.to_string().to_ascii_uppercase();
            assert_eq!(upper.parse::<Severity>().expect("parsed"), *level);
            assert_eq!(level.to_string(), *level.as_str());
        }
    }

    #[test]
    fn undocumented_labels_are_rejected() {
        for value in ["", "  ", "severe", "info2", "unknown", "medium-high"] {
            assert!(
                value.parse::<Severity>().is_err(),
                "{value:?} must not parse as a severity"
            );
        }
    }

    #[test]
    fn only_info_and_low_are_advisory() {
        assert!(Severity::Info.is_advisory());
        assert!(Severity::Low.is_advisory());
        for level in [Severity::Medium, Severity::High, Severity::Critical] {
            assert!(!level.is_advisory(), "{level} is not advisory");
        }
    }
}
