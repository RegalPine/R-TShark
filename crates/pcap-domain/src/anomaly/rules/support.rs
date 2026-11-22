//! What every rule predicate has in common: turning one judgement into a
//! [`RuleHit`] that cites the right capture, names the right entity and keeps
//! severity and confidence as the *hints* PCAP-SD-005 §13/§14 say they are.
//!
//! A rule never decides on its own whether a gap in the input means "normal".
//! [`Judge::insufficient`] produces an explicit insufficient-data hit, which
//! the orchestrator counts into coverage and never folds into an anomaly
//! (§5.5, §18.2 — the red line that an unknown is not a zero).
use crate::anomaly::category::AnomalyType;
use crate::anomaly::confidence::{Confidence, ConfidenceFactor};
use crate::anomaly::counter_evidence::{CounterEvidence, CounterEvidenceImpact};
use crate::anomaly::entity::AnomalyEntityReference;
use crate::anomaly::finding::{AnomalyAttributes, FindingQuality, RuleHit};
use crate::anomaly::rule::ObservationWindow;
use crate::anomaly::rule::{DetectionRule, RuleId, RuleInput, RuleVersion};
use crate::anomaly::rules::DetectionThresholds;
use crate::anomaly::severity::Severity;
use crate::diagnosis::confidence::ConfidenceLevel;
use crate::evidence::reference::EvidenceRef;
use crate::packet::observation::PacketTimestamp;

/// The representative score of a confidence band. §14.1 defines bands, not
/// scores, so a rule states its band and the orchestrator recomputes the score
/// from evidence quality; this mapping keeps the hint inside its own band.
pub(super) const fn representative_score(level: ConfidenceLevel) -> f64 {
    match level {
        ConfidenceLevel::Low => 0.2,
        ConfidenceLevel::Medium => 0.55,
        ConfidenceLevel::High => 0.85,
        // A band-less verdict contributes no confidence credit at all
        // (PCAP-SD-006 §9.1; PCAP-PLAN-001 DR-019).
        ConfidenceLevel::Unassessable => 0.0,
    }
}

/// Everything a predicate needs besides the facts themselves, resolved once:
/// the identity to report under, the entity to name, the capture to cite and
/// the policy numbers to report with.
pub(super) struct Judge<'a> {
    rule_id: RuleId,
    rule_version: RuleVersion,
    anomaly_type: AnomalyType,
    severity: Severity,
    confidence: Confidence,
    capture_id: &'a str,
    entity: AnomalyEntityReference,
    observed_at: Option<PacketTimestamp>,
    window: ObservationWindow,
    minimum: Option<u64>,
}

impl<'a> Judge<'a> {
    /// Binds one rule to one input. Severity honours the configuration
    /// override, and the confidence starts at the rule's declared band with the
    /// observation-reach factor that applies to the whole run.
    pub fn new(
        rule: &DetectionRule,
        input: &RuleInput<'a>,
        thresholds: &DetectionThresholds,
    ) -> Self {
        let severity = thresholds.severity_for(&rule.rule_id, rule.severity_policy.base());
        let level = rule.confidence_policy.base();
        let mut factors = Vec::new();
        if input.window().truncated {
            factors.push(ConfidenceFactor::PartialCapture);
        }
        Self {
            rule_id: rule.rule_id.clone(),
            rule_version: rule.version,
            anomaly_type: rule.anomaly_type,
            severity,
            confidence: Confidence::new(representative_score(level), factors),
            capture_id: input.capture_id(),
            entity: input.entity(),
            observed_at: input.observed_at(),
            window: input.window(),
            minimum: thresholds.min_occurrences_for(&rule.rule_id),
        }
    }

    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    pub const fn window(&self) -> ObservationWindow {
        self.window
    }

    /// Cites one frame of this capture. A zero or absent frame number is not
    /// citable, and the rule says so by carrying no evidence rather than by
    /// inventing a frame (§16.1).
    pub fn frame(&self, packet_number: u64) -> Vec<EvidenceRef> {
        match EvidenceRef::new(self.capture_id, packet_number) {
            Ok(reference) => vec![reference],
            Err(_) => Vec::new(),
        }
    }

    /// The same single citation as [`frame`](Self::frame), for the one place
    /// that needs an optional rather than a list: counter-evidence carries at
    /// most one locator, because it records one observation that weighs on one
    /// side of the question (§16.5).
    pub fn one_frame(&self, packet_number: u64) -> Option<EvidenceRef> {
        EvidenceRef::new(self.capture_id, packet_number).ok()
    }

    /// Cites the span from the first to the last frame of one phenomenon, which
    /// is how a run of retransmissions or zero windows is evidenced without
    /// listing every frame it contains.
    pub fn span(&self, first: u64, last: u64) -> Vec<EvidenceRef> {
        match EvidenceRef::new(self.capture_id, first) {
            Ok(reference) => vec![reference.with_frame_range(first as u32, last as u32)],
            Err(_) => Vec::new(),
        }
    }

    /// Cites the first and last of a list, collapsing to a single frame when
    /// the list has one entry.
    pub fn ends(&self, packets: &[u64]) -> Vec<EvidenceRef> {
        match (packets.first(), packets.last()) {
            (Some(first), Some(last)) if first == last => self.frame(*first),
            (Some(first), Some(last)) => self.span(*first, *last),
            _ => Vec::new(),
        }
    }

    /// A detection: the finding stands behind its conclusion.
    pub fn hit(&self, description: impl Into<String>) -> RuleHit {
        RuleHit::new(
            self.rule_id.clone(),
            self.rule_version,
            self.anomaly_type,
            self.severity,
            self.entity.clone(),
            description,
        )
        .confidence(self.confidence.clone())
        .observed_at(self.observed_at)
    }

    /// A judgement the input could not support. It is recorded so coverage can
    /// say "not judged", never so the run can claim the anomaly is absent.
    pub fn insufficient(&self, reason: impl Into<String>) -> RuleHit {
        self.hit(format!("{}: {}", self.anomaly_type.as_str(), reason.into()))
            .quality(FindingQuality::InsufficientData)
            .confidence(Confidence::unknown())
    }

    /// A judgement that holds but rests on thinner support than usual.
    pub fn partial(&self, description: impl Into<String>, reason: &str) -> RuleHit {
        let mut attributes = AnomalyAttributes::new();
        attributes.insert(
            "limitation",
            crate::anomaly::finding::AttributeValue::Text(reason.into()),
        );
        self.hit(description)
            .quality(FindingQuality::Partial)
            .attributes(attributes)
    }

    /// Whether the observation is too rare to report yet, the per-rule
    /// `min_occurrences` knob (§12, PCAP-PLAN-001 §5.2).
    pub fn below_minimum(&self, occurrences: u64) -> bool {
        self.minimum.is_some_and(|minimum| occurrences < minimum)
    }

    /// The record that the observation itself is missing what the conclusion
    /// waited for (§16.5's capture gap). It cites no frame, because a gap is
    /// the absence of one and inventing a number would cite a frame that proves
    /// nothing. Attaching it never cancels the finding it accompanies: the
    /// gathering reads both sides and lowers the confidence of the conclusion
    /// while keeping the finding reported (§23.11).
    pub fn capture_gap(&self) -> CounterEvidence {
        let reached = self.window.last_seen.map_or_else(
            || "an unstated point".to_owned(),
            |at| format!("{}s", at.seconds),
        );
        CounterEvidence::new(
            CounterEvidenceImpact::CaptureGapInWindow,
            format!(
                "the observation reached {reached} and stopped there, so {} may have been answered after the last record this run read",
                self.anomaly_type.as_str()
            ),
        )
    }
}

/// Formats a microsecond duration for a description in milliseconds, the unit
/// the configuration and the report both speak in.
pub(super) fn millis_text(micros: i64) -> String {
    format!("{}ms", micros / 1_000)
}
