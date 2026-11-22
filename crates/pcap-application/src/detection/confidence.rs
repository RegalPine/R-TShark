//! Confidence of an aggregated anomaly (PCAP-SD-005 §14).
//!
//! Confidence answers a different question from severity: how far can this
//! report be trusted on the evidence it actually has? It is computed from the
//! findings' evidence quality, the completeness of the observation and the
//! corroboration between independent rules, and never from the impact class —
//! §14.1 keeps the two axes independent, so a Critical finding can be reported
//! with low confidence and an Info finding with high confidence.
use pcap_domain::{
    AnomalyFinding, Confidence, ConfidenceFactor, FindingQuality, ObservationWindow, RuleId,
};

/// The score a strengthening factor adds, and a weakening one takes away. The
/// bands are §14.2's, so the arithmetic only ever moves a score inside them.
const STRENGTH_STEP: f64 = 0.05;
const WEAKENING_STEP: f64 = 0.10;

/// Computes the confidence one anomaly may claim from its findings.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConfidenceAssessor;

impl ConfidenceAssessor {
    pub fn new() -> Self {
        Self
    }

    /// The confidence of a group of findings under one observation window.
    ///
    /// The starting point is the *least* certain supporting finding: an
    /// anomaly never reads more certain than the weakest part of the evidence
    /// it rests on (§14.3). Factors then move that starting point, and every
    /// factor is stated so a reader can see why the number is what it is.
    pub fn assess(&self, findings: &[AnomalyFinding], window: ObservationWindow) -> Confidence {
        let supporting: Vec<&AnomalyFinding> = findings
            .iter()
            .filter(|finding| finding.quality.supports_conclusion())
            .collect();
        let Some(weakest) = supporting
            .iter()
            .map(|finding| finding.confidence.score())
            // The scores are validated floats, so the least one is taken by
            // comparison rather than by an `Ord` the type does not have.
            .reduce(f64::min)
        else {
            // Nothing in the group can support a conclusion: the anomaly is
            // not uncertain, it is unobserved, which is §14.4's lowest state.
            return Confidence::unknown();
        };
        let mut factors: Vec<ConfidenceFactor> = supporting
            .iter()
            .flat_map(|finding| finding.confidence.factors().iter().copied())
            .collect();
        factors.extend(self.derived_factors(&supporting, window));
        sort_factors(&mut factors);
        factors.dedup();
        let mut score = weakest;
        for factor in &factors {
            if factor.strengthens() {
                score += STRENGTH_STEP;
            } else {
                score -= WEAKENING_STEP;
            }
        }
        Confidence::new(score, factors)
    }

    /// The factors the aggregation itself can state, from the shape of the
    /// group rather than from any single finding.
    fn derived_factors(
        &self,
        findings: &[&AnomalyFinding],
        window: ObservationWindow,
    ) -> Vec<ConfidenceFactor> {
        let mut factors = Vec::new();
        let rules = distinct_rules(findings);
        if rules > 1 {
            factors.push(ConfidenceFactor::MultipleIndependentEvidence);
        }
        if findings.iter().any(|finding| {
            finding.quality == FindingQuality::Complete && !finding.evidence.is_empty()
        }) {
            factors.push(ConfidenceFactor::DirectProtocolEvidence);
        }
        if findings.iter().any(|finding| finding.evidence.is_empty()) {
            factors.push(ConfidenceFactor::MissingPackets);
        }
        if findings
            .iter()
            .any(|finding| finding.quality == FindingQuality::Ambiguous)
        {
            factors.push(ConfidenceFactor::AmbiguousCorrelation);
        }
        // §16.5 read with §14: a record weighing against the conclusion is not
        // a reason to hide the conclusion, it is a reason to state it with less
        // trust. Each impact names the factor that says so; recovery names none
        // because it questions how long the phenomenon stood, not whether the
        // observation showed it, and the lifecycle is what moves (§17.4).
        factors.extend(
            findings
                .iter()
                .flat_map(|finding| finding.counter_evidence.iter())
                .filter_map(|record| record.impact.weakens()),
        );
        if window.truncated {
            factors.push(ConfidenceFactor::PartialCapture);
        } else if window.last_seen.is_none() {
            // The observation never reached an end it could state: no time
            // bound was measured, so a claim about when the anomaly stood is
            // not backed by a completed window.
            factors.push(ConfidenceFactor::TimestampUncertainty);
        } else {
            factors.push(ConfidenceFactor::CompleteCapture);
        }
        factors
    }
}

/// How many independent rules contributed, the corroboration §14.2 counts.
fn distinct_rules(findings: &[&AnomalyFinding]) -> usize {
    let mut ids: Vec<RuleId> = findings
        .iter()
        .map(|finding| finding.rule_id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids.len()
}

/// Puts the factors in the domain's own declaration order, so the confidence
/// of a group does not depend on the order its findings arrived in (§14.5).
fn sort_factors(factors: &mut [ConfidenceFactor]) {
    factors.sort_by_key(|factor| {
        ConfidenceFactor::ALL
            .iter()
            .position(|known| known == factor)
            .unwrap_or(usize::MAX)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, AnomalyType, CounterEvidence, CounterEvidenceImpact, FindingId,
        RuleGroup, RuleHit, RuleVersion, Severity,
    };

    fn judged(rule: u32, score: f64, quality: FindingQuality, cited: usize) -> RuleHit {
        let mut hit = RuleHit::new(
            RuleId::new(RuleGroup::Tcp, rule).expect("valid id"),
            RuleVersion::INITIAL,
            AnomalyType::TcpRetransmission,
            Severity::High,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            "finding",
        )
        .quality(quality)
        .confidence(Confidence::new(score, Vec::new()));
        for _ in 0..cited {
            hit.add_evidence(pcap_domain::EvidenceRef::new("a.pcap", 7).expect("a citable frame"));
        }
        hit
    }

    fn finding(rule: u32, score: f64, quality: FindingQuality, cited: usize) -> AnomalyFinding {
        let hit = judged(rule, score, quality, cited);
        AnomalyFinding::from_hit(FindingId::from_count(u64::from(rule) + 1), hit)
    }

    /// The same supporting evidence with one §16.5 record weighing against it,
    /// so a test can compare a conclusion with and against one and the same read.
    fn weighed(rule: u32, score: f64, record: CounterEvidence) -> AnomalyFinding {
        let hit = judged(rule, score, FindingQuality::Complete, 1).with_counter_evidence(record);
        AnomalyFinding::from_hit(FindingId::from_count(u64::from(rule) + 1), hit)
    }

    fn gap() -> CounterEvidence {
        CounterEvidence::new(
            CounterEvidenceImpact::CaptureGapInWindow,
            "the read stopped before the answer could arrive",
        )
    }

    const WHOLE: ObservationWindow = ObservationWindow {
        last_seen: Some(pcap_domain::PacketTimestamp {
            seconds: 100,
            nanoseconds: 0,
        }),
        truncated: false,
    };

    const TRUNCATED: ObservationWindow = ObservationWindow {
        last_seen: Some(pcap_domain::PacketTimestamp {
            seconds: 100,
            nanoseconds: 0,
        }),
        truncated: true,
    };

    #[test]
    fn an_unsupported_group_is_unobserved_not_uncertain() {
        let findings = vec![finding(1, 0.9, FindingQuality::InsufficientData, 0)];
        assert_eq!(
            ConfidenceAssessor::new().assess(&findings, WHOLE),
            Confidence::unknown()
        );
    }

    #[test]
    fn the_weakest_supporting_finding_sets_the_starting_point() {
        let findings = vec![
            finding(1, 0.85, FindingQuality::Complete, 1),
            finding(2, 0.2, FindingQuality::Partial, 1),
        ];
        let confidence = ConfidenceAssessor::new().assess(&findings, WHOLE);
        assert!(
            confidence.score() < 0.5,
            "a thin part of the evidence keeps the whole claim down: {confidence:?}"
        );
    }

    #[test]
    fn a_truncated_observation_lowers_the_confidence_of_the_same_findings() {
        let findings = vec![finding(1, 0.55, FindingQuality::Complete, 1)];
        let whole = ConfidenceAssessor::new().assess(&findings, WHOLE);
        let cut = ConfidenceAssessor::new().assess(&findings, TRUNCATED);
        assert!(whole.score() > cut.score());
        assert!(cut.factors().contains(&ConfidenceFactor::PartialCapture));
    }

    #[test]
    fn two_independent_rules_raise_the_confidence_of_one_finding_each() {
        let alone = vec![finding(1, 0.55, FindingQuality::Complete, 1)];
        let corroborated = vec![
            finding(1, 0.55, FindingQuality::Complete, 1),
            finding(2, 0.55, FindingQuality::Complete, 1),
        ];
        let assessor = ConfidenceAssessor::new();
        assert!(
            assessor.assess(&corroborated, WHOLE).score() > assessor.assess(&alone, WHOLE).score()
        );
    }

    #[test]
    fn severity_never_moves_confidence() {
        // The mirror of the severity test: same evidence, different impact
        // classes, identical confidence (§13/§14 independence).
        let mut low = finding(1, 0.55, FindingQuality::Complete, 1);
        let high = low.clone();
        low.severity = Severity::Info;
        let assessor = ConfidenceAssessor::new();
        assert_eq!(
            assessor.assess(&[low], WHOLE),
            assessor.assess(&[high], WHOLE)
        );
    }

    #[test]
    fn the_result_is_independent_of_the_order_findings_arrived_in() {
        let first = finding(1, 0.55, FindingQuality::Partial, 0);
        let second = finding(2, 0.85, FindingQuality::Complete, 1);
        let assessor = ConfidenceAssessor::new();
        assert_eq!(
            assessor.assess(&[first.clone(), second.clone()], WHOLE),
            assessor.assess(&[second, first], WHOLE)
        );
    }

    #[test]
    fn a_window_that_stated_no_end_is_called_uncertain() {
        let findings = vec![finding(1, 0.55, FindingQuality::Complete, 1)];
        let confidence = ConfidenceAssessor::new().assess(&findings, ObservationWindow::unknown());
        assert!(confidence
            .factors()
            .contains(&ConfidenceFactor::TimestampUncertainty));
    }

    #[test]
    fn a_record_of_missing_records_lowers_the_trust_and_names_the_factor() {
        // §16.5 read with §14.2: a capture gap is a doubt about the reading, so
        // it is stated as `MissingPackets` and the score moves down for it.
        let assessor = ConfidenceAssessor::new();
        let plain = assessor.assess(&[finding(1, 0.55, FindingQuality::Complete, 1)], WHOLE);
        let doubted = assessor.assess(&[weighed(1, 0.55, gap())], WHOLE);
        assert!(doubted
            .factors()
            .contains(&ConfidenceFactor::MissingPackets));
        assert!(
            doubted.score() < plain.score(),
            "the same read weighed against itself cannot look as sure: {plain:?} vs {doubted:?}"
        );
    }

    #[test]
    fn a_record_never_turns_a_supported_conclusion_into_an_unobserved_one() {
        // §16.5's red line on this axis: weighing against a finding adjusts how
        // far it is trusted, never whether it may be stated at all.
        let confidence = ConfidenceAssessor::new().assess(&[weighed(1, 0.55, gap())], WHOLE);
        assert_ne!(confidence, Confidence::unknown());
        assert!(!confidence.factors().is_empty());
    }

    #[test]
    fn a_record_of_recovery_moves_the_standing_not_the_trust() {
        // Recovery says the phenomenon stood aside, not that the observation
        // was unreliable, so it names no weakening factor and the score is the
        // one the same evidence would get on its own (§17.4; the lifecycle is
        // what the aggregation takes from it).
        let assessor = ConfidenceAssessor::new();
        let plain = assessor.assess(&[finding(1, 0.55, FindingQuality::Complete, 1)], WHOLE);
        let recovered = assessor.assess(
            &[weighed(
                1,
                0.55,
                CounterEvidence::new(
                    CounterEvidenceImpact::RecoveryObservedLater,
                    "the handshake completed at frame 9",
                )
                .pointing_at(pcap_domain::EvidenceRef::new("a.pcap", 9).expect("citable")),
            )],
            WHOLE,
        );
        assert_eq!(recovered, plain);
    }

    #[test]
    fn two_findings_that_weigh_the_same_way_name_the_factor_once() {
        // The factor list is the run's statement, so it must not grow with the
        // number of findings that happened to repeat one doubt (§14.5).
        let confidence = ConfidenceAssessor::new().assess(
            &[
                weighed(1, 0.55, gap()),
                weighed(2, 0.55, gap()),
                weighed(3, 0.55, gap()),
            ],
            WHOLE,
        );
        let named = confidence
            .factors()
            .iter()
            .filter(|factor| **factor == ConfidenceFactor::MissingPackets)
            .count();
        assert_eq!(named, 1, "{confidence:?}");
    }
}
