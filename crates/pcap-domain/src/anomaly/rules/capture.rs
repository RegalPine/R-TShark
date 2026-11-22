//! Capture-quality rule (PCAP-SD-005 §5.2's reserved `PCAP-RULE-CAP-001`).
//!
//! The judgement is deliberately narrow: A1's `CaptureQualityAssessment`
//! already states, from the source's own report, which records arrived
//! truncated or failed and how much of the handshake the capture kept. This
//! rule turns those statements into the one anomaly §5.2 reserves for them,
//! because a diagnosis that does not know the evidence was cut short will
//! blame the wrong party (EVD-006, HYP-CAP-001).
//!
//! It cites no frame. A capture-wide defect is a property of the file and of
//! the observation, and inventing a representative packet number would state a
//! citation the analysis cannot support (§16.1).
use super::support::Judge;
use crate::anomaly::finding::{AnomalyAttributes, AttributeValue, RuleHit};
use crate::anomaly::rule::{DetectionRule, RuleInput};
use crate::anomaly::rules::DetectionThresholds;
use crate::capture::quality::ObservationDirectionality;

/// Judges the capture rule against one capture's quality assessment.
pub(super) fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let RuleInput::Capture { quality, .. } = input else {
        return;
    };
    if rule.rule_id.number().unwrap_or_default() != 1 {
        // Only one capture rule is frozen into the registry.
        return;
    }
    let judge = Judge::new(rule, input, thresholds);
    if quality.packet_count == 0 {
        out.push(judge.insufficient(
            "no record was read at all, so the capture's coverage of anything cannot be assessed",
        ));
        return;
    }
    let mut reasons: Vec<String> = Vec::new();
    let mut attributes = AnomalyAttributes::new();
    attributes.count("packet_count", quality.packet_count);
    // A counter the source reported is direct evidence; a reading inferred
    // from which handshake directions survived is not, and the finding says
    // which of the two it rests on.
    let mut direct = false;

    if quality.truncated_packets > 0 {
        attributes.count("truncated_packets", quality.truncated_packets);
        reasons.push(format!(
            "{} record(s) were delivered with their content cut short",
            quality.truncated_packets
        ));
        direct = true;
    }
    if quality.partial_packets > 0 {
        attributes.count("partial_packets", quality.partial_packets);
        reasons.push(format!(
            "{} record(s) reached the analysis only partially dissected",
            quality.partial_packets
        ));
        direct = true;
    }
    if quality.failed_packets > 0 {
        attributes.count("failed_packets", quality.failed_packets);
        reasons.push(format!(
            "{} record(s) could not be standardised and contribute nothing to the observation",
            quality.failed_packets
        ));
        direct = true;
    }
    if let Some(drops) = quality.interface_drops {
        attributes.count("interface_drops", drops);
        if drops > 0 {
            reasons.push(format!(
                "the capture source reported {drops} interface drop(s), so traffic was lost before it was recorded"
            ));
            direct = true;
        }
    } else {
        attributes.insert("interface_drops_reported", AttributeValue::Flag(false));
    }
    if quality.directionality == ObservationDirectionality::Unidirectional {
        attributes.insert(
            "directionality",
            AttributeValue::Text(quality.directionality.to_string()),
        );
        reasons.push(
            "only one side of the TCP handshake was ever recorded, so one direction of the conversation is outside this capture"
                .into(),
        );
    }
    if quality.mid_capture_start == Some(true) {
        attributes.insert("mid_capture_start", AttributeValue::Flag(true));
        reasons.push(
            "the capture begins inside already-running conversations, so their setup is missing by construction"
                .into(),
        );
    } else if quality.mid_capture_start.is_none() {
        attributes.insert(
            "mid_capture_start",
            AttributeValue::Text("not assessable".into()),
        );
    }

    if reasons.is_empty() {
        // Every available coverage statement said the capture was whole: that
        // is a judgement, and an unreported drop statistic stays where it
        // belongs, in the assessment's own limitations.
        return;
    }
    if judge.below_minimum(1) {
        return;
    }
    let description = format!(
        "the capture does not cover the communication it is being read as covering: {}",
        reasons.join("; ")
    );
    let hit = if direct {
        judge.hit(description)
    } else {
        judge.partial(
            description,
            "the reading comes from which handshake directions survived, not from a record the source reported as lost",
        )
    };
    out.push(hit.attributes(attributes));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::category::AnomalyType;
    use crate::anomaly::finding::FindingQuality;
    use crate::anomaly::rule::{ObservationType, RuleExecutionScope, RuleGroup};
    use crate::anomaly::rules::testing::capture;
    use crate::anomaly::severity::Severity;
    use crate::capture::quality::CaptureQualityAssessment;

    fn quality() -> CaptureQualityAssessment {
        CaptureQualityAssessment {
            packet_count: 500,
            truncated_packets: 0,
            partial_packets: 0,
            failed_packets: 0,
            tcp_packets: 200,
            syn_packets: 10,
            syn_ack_packets: 10,
            directionality: ObservationDirectionality::Bidirectional,
            mid_capture_start: Some(false),
            interface_drops: None,
            content_hash: None,
        }
    }

    fn judged(subject: &CaptureQualityAssessment, truncated_window: bool) -> Vec<RuleHit> {
        let rule = super::super::testing::rule(
            RuleGroup::Capture,
            1,
            AnomalyType::CaptureIncomplete,
            Severity::Medium,
            RuleExecutionScope::Capture,
            &[ObservationType::CaptureQuality],
        );
        let input = capture(subject, truncated_window);
        super::super::evaluate(&rule, &input, &DetectionThresholds::default())
    }

    #[test]
    fn a_whole_capture_is_judged_and_found_complete() {
        assert!(
            judged(&quality(), false).is_empty(),
            "no coverage statement failed"
        );
    }

    #[test]
    fn a_record_without_any_content_is_not_assessed_at_all() {
        let subject = CaptureQualityAssessment {
            packet_count: 0,
            ..quality()
        };
        let hits = judged(&subject, false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("no record was read"));
    }

    #[test]
    fn truncated_records_are_stated_with_their_count() {
        let subject = CaptureQualityAssessment {
            truncated_packets: 12,
            ..quality()
        };
        let hits = judged(&subject, false);
        assert_eq!(hits.len(), 1, "one aggregated capture finding");
        assert_eq!(hits[0].quality, FindingQuality::Complete);
        assert!(hits[0]
            .description
            .contains("12 record(s) were delivered with their content cut short"));
        assert!(
            hits[0].evidence.is_empty(),
            "a capture cites no single frame"
        );
    }

    #[test]
    fn several_shortfalls_are_listed_in_one_deterministic_finding() {
        let subject = CaptureQualityAssessment {
            truncated_packets: 3,
            failed_packets: 1,
            interface_drops: Some(40),
            ..quality()
        };
        let hits = judged(&subject, false);
        let description = &hits[0].description;
        assert!(description.contains("3 record(s)"));
        assert!(description.contains("1 record(s) could not be standardised"));
        assert!(description.contains("40 interface drop(s)"));
        assert!(
            description.find("3 record(s)").unwrap() < description.find("40 interface").unwrap(),
            "the order follows the assessment's own fields, not a map"
        );
    }

    #[test]
    fn reported_zero_drops_state_nothing_and_produce_no_finding() {
        let subject = CaptureQualityAssessment {
            interface_drops: Some(0),
            ..quality()
        };
        assert!(judged(&subject, false).is_empty());
        let hits = judged(&subject, false);
        assert!(hits.is_empty());
    }

    #[test]
    fn a_unidirectional_handshake_record_is_an_inferred_coverage_gap() {
        let subject = CaptureQualityAssessment {
            directionality: ObservationDirectionality::Unidirectional,
            ..quality()
        };
        let hits = judged(&subject, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("only one side of the TCP handshake"));
        let reason = hits[0]
            .attributes
            .get("limitation")
            .expect("an inferred reading states what it rests on");
        assert!(matches!(
            reason,
            AttributeValue::Text(text) if text.contains("which handshake directions survived")
        ));
    }

    #[test]
    fn a_capture_that_started_mid_conversation_says_so() {
        let subject = CaptureQualityAssessment {
            mid_capture_start: Some(true),
            ..quality()
        };
        let hits = judged(&subject, false);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("begins inside already-running conversations"));
    }

    #[test]
    fn an_unassessable_directionality_alone_raises_nothing() {
        let subject = CaptureQualityAssessment {
            directionality: ObservationDirectionality::NotAssessable,
            mid_capture_start: None,
            tcp_packets: 0,
            syn_packets: 0,
            syn_ack_packets: 0,
            ..quality()
        };
        assert!(
            judged(&subject, false).is_empty(),
            "no TCP handshake evidence is not itself a coverage gap (§5.2)"
        );
    }

    #[test]
    fn a_direct_shortfall_keeps_its_count_while_naming_the_capture() {
        let subject = CaptureQualityAssessment {
            partial_packets: 7,
            ..quality()
        };
        let hits = judged(&subject, true);
        assert_eq!(hits[0].quality, FindingQuality::Complete);
        assert!(matches!(
            hits[0].attributes.get("partial_packets"),
            Some(AttributeValue::Count(7))
        ));
        assert!(matches!(
            hits[0].attributes.get("interface_drops_reported"),
            Some(AttributeValue::Flag(false))
        ));
    }
}
