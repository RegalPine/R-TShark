//! How much a finding can be trusted (PCAP-SD-005 §14), independent of how
//! much it matters (§13). A finding is confident when the evidence behind it
//! is direct and complete, no matter whether the effect is large or small;
//! the two judgements are computed separately and never substituted for one
//! another (§13.4, SD-052).
//!
//! The confidence *band* is the shared `ConfidenceLevel` the diagnosis layer
//! also uses (PCAP-SD-005 §14.1 is one vocabulary, not two); this module adds
//! the score-to-band boundaries the detection layer computes findings with.
use super::severity::Severity;
use crate::diagnosis::confidence::ConfidenceLevel;
use std::fmt;

impl ConfidenceLevel {
    /// The documented initial bands: `0.00..=0.39` Low, `0.40..=0.74` Medium,
    /// `0.75..=1.00` High (PCAP-SD-005 §14.1). Values outside the unit interval
    /// are clamped, so a score stays comparable. This is an engineering banding,
    /// not a calibrated probability.
    pub const fn from_score(score: f64) -> Self {
        let score = if score.is_nan() || score < 0.0 {
            0.0
        } else if score > 1.0 {
            1.0
        } else {
            score
        };
        if score < 0.40 {
            Self::Low
        } else if score < 0.75 {
            Self::Medium
        } else {
            Self::High
        }
    }
}

/// What raised or lowered confidence, recorded so a reader can see why a
/// finding is as trustworthy as it is (PCAP-SD-005 §14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfidenceFactor {
    // Strengthening.
    DirectProtocolEvidence,
    MultipleIndependentEvidence,
    CompleteCapture,
    CompleteHandshake,
    ReliableCorrelation,
    // Weakening.
    PartialCapture,
    MissingPackets,
    TimestampUncertainty,
    EncryptedVisibilityLimited,
    AmbiguousCorrelation,
    PossibleDuplicateCapture,
}

impl ConfidenceFactor {
    pub const ALL: &'static [Self] = &[
        Self::DirectProtocolEvidence,
        Self::MultipleIndependentEvidence,
        Self::CompleteCapture,
        Self::CompleteHandshake,
        Self::ReliableCorrelation,
        Self::PartialCapture,
        Self::MissingPackets,
        Self::TimestampUncertainty,
        Self::EncryptedVisibilityLimited,
        Self::AmbiguousCorrelation,
        Self::PossibleDuplicateCapture,
    ];

    /// The first five raise confidence; the last six lower it (§14.2).
    pub const fn strengthens(self) -> bool {
        matches!(
            self,
            Self::DirectProtocolEvidence
                | Self::MultipleIndependentEvidence
                | Self::CompleteCapture
                | Self::CompleteHandshake
                | Self::ReliableCorrelation
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectProtocolEvidence => "direct_protocol_evidence",
            Self::MultipleIndependentEvidence => "multiple_independent_evidence",
            Self::CompleteCapture => "complete_capture",
            Self::CompleteHandshake => "complete_handshake",
            Self::ReliableCorrelation => "reliable_correlation",
            Self::PartialCapture => "partial_capture",
            Self::MissingPackets => "missing_packets",
            Self::TimestampUncertainty => "timestamp_uncertainty",
            Self::EncryptedVisibilityLimited => "encrypted_visibility_limited",
            Self::AmbiguousCorrelation => "ambiguous_correlation",
            Self::PossibleDuplicateCapture => "possible_duplicate_capture",
        }
    }
}

impl fmt::Display for ConfidenceFactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A computed confidence: a clamped score, the band it falls in, and the
/// factors that produced it (PCAP-SD-005 §14.1).
#[derive(Clone, Debug, PartialEq)]
pub struct Confidence {
    score: f64,
    level: ConfidenceLevel,
    factors: Vec<ConfidenceFactor>,
}

impl Confidence {
    /// Builds a confidence from a score in the unit interval; scores outside it
    /// are clamped so the banding stays well-defined.
    pub fn new(score: f64, factors: Vec<ConfidenceFactor>) -> Self {
        let score = if score.is_nan() {
            0.0
        } else {
            score.clamp(0.0, 1.0)
        };
        Self {
            score,
            level: ConfidenceLevel::from_score(score),
            factors,
        }
    }

    pub const fn score(&self) -> f64 {
        self.score
    }

    pub const fn level(&self) -> ConfidenceLevel {
        self.level
    }

    pub fn factors(&self) -> &[ConfidenceFactor] {
        &self.factors
    }

    /// The lowest confidence: nothing was observed that supports the finding.
    pub const fn unknown() -> Self {
        Self {
            score: 0.0,
            level: ConfidenceLevel::Low,
            factors: Vec::new(),
        }
    }
}

impl Default for Confidence {
    fn default() -> Self {
        Self::unknown()
    }
}

/// A rule's standing policy for how much it matters on its own. Severity is
/// then refined at report time from the surrounding context, but a rule names
/// the baseline it produces (PCAP-SD-005 §13.1, §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeverityPolicy {
    base: Severity,
    /// Whether the finding may be raised above the base by context. A single
    /// HTTP 500 or a lone RST keeps this false so it never reaches Critical on
    /// its own (PCAP-SD-005 §13.4).
    contextual_escalation: bool,
}

impl SeverityPolicy {
    pub const fn new(base: Severity) -> Self {
        Self {
            base,
            contextual_escalation: true,
        }
    }

    /// A policy pinned to `base`: escalation needs more than one finding.
    pub const fn fixed(base: Severity) -> Self {
        Self {
            base,
            contextual_escalation: false,
        }
    }

    pub const fn base(self) -> Severity {
        self.base
    }

    /// The same escalation rule applied to a different baseline, so an
    /// operator's `[detection.rules.<ID>].severity` overrides the level without
    /// silently deciding whether the finding may escalate (PCAP-SD-001 §8.4).
    pub const fn with_base(self, base: Severity) -> Self {
        Self {
            base,
            contextual_escalation: self.contextual_escalation,
        }
    }

    pub const fn allows_contextual_escalation(self) -> bool {
        self.contextual_escalation
    }
}

/// A rule's standing policy for how confident its findings are before the
/// evidence factors of a particular observation adjust them (PCAP-SD-005 §14,
/// §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConfidencePolicy {
    base: ConfidenceLevel,
}

impl ConfidencePolicy {
    pub const fn new(base: ConfidenceLevel) -> Self {
        Self { base }
    }

    pub const fn base(self) -> ConfidenceLevel {
        self.base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_bands_match_the_documented_boundaries() {
        assert_eq!(ConfidenceLevel::from_score(0.0), ConfidenceLevel::Low);
        assert_eq!(ConfidenceLevel::from_score(0.39), ConfidenceLevel::Low);
        assert_eq!(ConfidenceLevel::from_score(0.40), ConfidenceLevel::Medium);
        assert_eq!(ConfidenceLevel::from_score(0.74), ConfidenceLevel::Medium);
        assert_eq!(ConfidenceLevel::from_score(0.75), ConfidenceLevel::High);
        assert_eq!(ConfidenceLevel::from_score(1.00), ConfidenceLevel::High);
    }

    #[test]
    fn out_of_range_and_nan_scores_are_clamped_into_a_band() {
        assert_eq!(Confidence::new(-2.0, Vec::new()).score(), 0.0);
        assert_eq!(Confidence::new(9.0, Vec::new()).score(), 1.0);
        let nan = Confidence::new(f64::NAN, Vec::new());
        assert_eq!(nan.score(), 0.0);
        assert_eq!(nan.level(), ConfidenceLevel::Low);
    }

    #[test]
    fn a_confidence_records_its_deriving_factors() {
        let confidence = Confidence::new(
            0.8,
            vec![
                ConfidenceFactor::DirectProtocolEvidence,
                ConfidenceFactor::CompleteCapture,
            ],
        );
        assert_eq!(confidence.level(), ConfidenceLevel::High);
        assert_eq!(confidence.factors().len(), 2);
    }

    #[test]
    fn factors_split_into_strengthen_and_weaken() {
        for factor in ConfidenceFactor::ALL {
            let documented = matches!(
                factor,
                ConfidenceFactor::DirectProtocolEvidence
                    | ConfidenceFactor::MultipleIndependentEvidence
                    | ConfidenceFactor::CompleteCapture
                    | ConfidenceFactor::CompleteHandshake
                    | ConfidenceFactor::ReliableCorrelation
            );
            assert_eq!(factor.strengthens(), documented, "{factor}");
        }
    }

    #[test]
    fn an_override_keeps_the_escalation_rule_of_the_policy_it_replaces() {
        let escalatable = SeverityPolicy::new(Severity::Medium);
        assert_eq!(
            escalatable.with_base(Severity::High),
            SeverityPolicy::new(Severity::High)
        );
        let pinned = SeverityPolicy::fixed(Severity::Medium);
        let overridden = pinned.with_base(Severity::High);
        assert_eq!(overridden.base(), Severity::High);
        assert!(
            !overridden.allows_contextual_escalation(),
            "overriding the level of a lone 5xx must not quietly allow it to escalate"
        );
    }

    #[test]
    fn severity_policy_gates_escalation() {
        assert_eq!(
            SeverityPolicy::new(Severity::Medium).base(),
            Severity::Medium
        );
        assert!(SeverityPolicy::new(Severity::Medium).allows_contextual_escalation());
        assert!(
            !SeverityPolicy::fixed(Severity::High).allows_contextual_escalation(),
            "a fixed policy is what a lone 500 or a lone RST carries"
        );
    }
}
