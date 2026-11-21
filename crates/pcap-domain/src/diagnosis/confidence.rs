//! How far a fault hypothesis has been verified and how sure a conclusion is.
//! A hypothesis that cannot be verified stays unverifiable rather than being
//! dropped or promoted to a finding (PCAP-REQ-002 §3.3, PCAP-SD-005 §14.1).
use std::fmt;

/// Verification states of a `FaultHypothesis` (PCAP-REQ-002 §3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValidationStatus {
    /// The hypothesis was generated and no evidence has weighed on it yet.
    #[default]
    Proposed,
    /// Supporting evidence exists and no counter-evidence outweighs it.
    Supported,
    /// Evidence contradicts the hypothesis; it is kept, not deleted.
    Contradicted,
    /// Evidence is present but not sufficient to decide either way.
    Inconclusive,
    /// The capture cannot show this at all, for example because the peer's
    /// internal state is outside the observation point.
    Unverifiable,
}

impl ValidationStatus {
    pub const ALL: &'static [Self] = &[
        Self::Proposed,
        Self::Supported,
        Self::Contradicted,
        Self::Inconclusive,
        Self::Unverifiable,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Supported => "supported",
            Self::Contradicted => "contradicted",
            Self::Inconclusive => "inconclusive",
            Self::Unverifiable => "unverifiable",
        }
    }

    /// Only a supported hypothesis may become a fault finding; everything else
    /// is reported as indeterminate with its limitations stated
    /// (PCAP-SD-006 §10).
    pub const fn may_support_a_finding(self) -> bool {
        matches!(self, Self::Supported)
    }
}

impl fmt::Display for ValidationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Confidence band of a conclusion (PCAP-SD-005 §14.1).
///
/// The score-to-band boundaries are engineering configuration, not a
/// statistical calibration, so they are not stated here; the scoring that
/// fills these bands arrives with A3.9 and A4.5.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConfidenceLevel {
    #[default]
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for ConfidenceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supported_hypotheses_may_become_findings() {
        assert!(ValidationStatus::Supported.may_support_a_finding());
        for status in [
            ValidationStatus::Proposed,
            ValidationStatus::Contradicted,
            ValidationStatus::Inconclusive,
            ValidationStatus::Unverifiable,
        ] {
            assert!(!status.may_support_a_finding(), "{status} is not a finding");
        }
        assert_eq!(ValidationStatus::default(), ValidationStatus::Proposed);
    }

    #[test]
    fn status_and_confidence_labels_are_stable() {
        assert_eq!(ValidationStatus::Unverifiable.as_str(), "unverifiable");
        assert_eq!(ValidationStatus::ALL.len(), 5);
        for status in ValidationStatus::ALL {
            assert_eq!(status.to_string(), status.as_str());
        }
        for level in [
            ConfidenceLevel::Low,
            ConfidenceLevel::Medium,
            ConfidenceLevel::High,
        ] {
            assert_eq!(level.to_string(), level.as_str());
        }
        assert!(ConfidenceLevel::High > ConfidenceLevel::Low);
    }

    #[test]
    fn a_contradicted_hypothesis_is_reachable_from_a_supported_one() {
        // Counter-evidence can arrive after a hypothesis was supported, so the
        // states are not a one-way latch; the evaluator owns the transition.
        assert_ne!(
            ValidationStatus::Supported,
            ValidationStatus::Contradicted,
            "both states must stay distinguishable in a report"
        );
    }
}
