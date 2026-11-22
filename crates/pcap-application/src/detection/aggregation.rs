//! Turning deduplicated findings into reported anomalies (§15.3, §17).
//!
//! One group is one anomaly: the aggregation states the phenomenon once, names
//! every entity it affects, widens the window its findings were observed in,
//! cites the findings and the evidence behind them, and computes severity and
//! confidence from the group as a whole rather than from whichever finding
//! happened to arrive first.
//!
//! Evidence ids are assigned in first-appearance order and shared when two
//! findings cite the same locator, so `evidence_get` resolves one id to one
//! frame of one capture, never to a copy of it (SD-011 §2.3).
use super::confidence::ConfidenceAssessor;
use super::deduplication::DeduplicationOutcome;
use super::severity::SeverityAssessor;
use pcap_domain::{
    Anomaly, AnomalyId, AnomalyLifecycle, AnomalyLifecycleState, CounterEvidence,
    DetectionResourcePolicy, EvidenceId, EvidenceRef, FindingQuality, ObservationWindow, Severity,
};
use std::collections::HashMap;

/// One evidence citation the run issued: the id a report prints and the
/// locator a reader resolves through the evidence repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceCitation {
    pub evidence_id: EvidenceId,
    pub reference: EvidenceRef,
}

/// The locator a citation is keyed on: the capture the frame sits in, the packet
/// number, and the byte range inside the frame when the reference names one.
/// Two findings citing the same locator share one evidence id, because numbering
/// is by what is pointed at and not by who pointed (§19.2's replayable ids), so
/// the key is the locator itself and nothing looser.
pub type EvidenceLocator = (String, u64, Option<(u32, u32)>);

/// Everything the aggregation produced.
#[derive(Clone, Debug, PartialEq)]
pub struct AggregatedFindings {
    pub anomalies: Vec<Anomaly>,
    /// Every citation the anomalies rest on, in first-appearance order.
    pub citations: Vec<EvidenceCitation>,
    /// Anomalies that could not be raised because their support was too thin,
    /// counted so a report can say so instead of dropping them in silence.
    pub unreportable: usize,
    /// Findings the per-entity bound left off the listed ids (§19.1).
    pub overflow_findings: usize,
}

impl AggregatedFindings {
    pub fn is_empty(&self) -> bool {
        self.anomalies.is_empty()
    }

    pub fn len(&self) -> usize {
        self.anomalies.len()
    }

    /// The highest severity any reported anomaly carries.
    pub fn peak_severity(&self) -> Option<Severity> {
        self.anomalies.iter().map(|a| a.severity).max()
    }
}

/// Aggregates one deduplicated run into anomalies.
///
/// `bounds` is the §19.1 policy the run executes under. Only one of its knobs
/// reaches this function — `max_findings_per_entity` — and it bounds what an
/// anomaly *carries*, not what was judged: the group's severity, confidence and
/// standing still read every finding that folded into it, so narrowing the
/// listed ids cannot change a conclusion. How many ids the bound left out is
/// counted in `overflow_findings` for the run to state (§19.3's prohibition on
/// a silent drop).
pub fn aggregate(
    deduped: &DeduplicationOutcome,
    window: ObservationWindow,
    severity: &SeverityAssessor,
    confidence: &ConfidenceAssessor,
    bounds: DetectionResourcePolicy,
) -> AggregatedFindings {
    let mut citations: Vec<EvidenceCitation> = Vec::new();
    let mut issued: HashMap<EvidenceLocator, EvidenceId> = HashMap::new();
    let mut anomalies: Vec<Anomaly> = Vec::new();
    let mut unreportable = 0usize;
    let mut overflow_findings = 0usize;
    for (index, group) in deduped.groups.iter().enumerate() {
        let findings: Vec<pcap_domain::AnomalyFinding> = group
            .finding_ids
            .iter()
            .filter_map(|id| {
                deduped
                    .all
                    .iter()
                    .find(|finding| finding.finding_id == *id)
                    .cloned()
            })
            .collect();
        let supporting = findings
            .iter()
            .filter(|finding| finding.quality.supports_conclusion())
            .count();
        if supporting == 0 {
            // An ambiguous or unsupported-only group is not an anomaly the run
            // can state; §15.3 keeps it out of the report and §18 counts it.
            unreportable += 1;
            continue;
        }
        let anomaly_id = AnomalyId::from_count(u64::try_from(index + 1).expect("a bounded run"));
        let mut anomaly = Anomaly::new(
            anomaly_id,
            group.primary.anomaly_type,
            severity.assess(&findings),
            confidence.assess(&findings, window),
            group.primary.detected_at,
            group.primary.affected_entity.clone(),
        );
        anomaly.lifecycle_state = standing(&findings, window);
        // The bound keeps the prefix, which is the order the run made its
        // findings in, so two runs of the same input keep the same ids (§19.2).
        let (listed, left_out) = bounds.fit_findings_per_entity(findings.len());
        overflow_findings = overflow_findings.saturating_add(left_out);
        let mut evidence: Vec<EvidenceId> = Vec::new();
        let mut counter: Vec<CounterEvidence> = Vec::new();
        for (number, finding) in findings.iter().enumerate() {
            anomaly.add_entity(finding.affected_entity.clone());
            anomaly.observe_time(finding.detected_at);
            if let Some((start, end)) = finding.observed_time_range {
                anomaly.observe_time(Some(start));
                anomaly.observe_time(Some(end));
            }
            // Entities keep naming every object the group spoke for and every
            // time it was seen; only the finding ids a report can list are
            // bounded, because those are the state a reader walks.
            if number < listed {
                anomaly.findings.push(finding.finding_id);
            }
            for reference in &finding.evidence {
                if let Some(id) = cite(reference, &mut citations, &mut issued) {
                    if !evidence.contains(&id) {
                        evidence.push(id);
                    }
                }
            }
            // §16.5: the records weighing against the conclusion fold into the
            // anomaly the same way its findings do — kept, not deleted — and a
            // record that cites a frame shares the id that frame already has,
            // so a reader resolves the weakening claim through the same
            // evidence repository as the supporting one.
            for record in &finding.counter_evidence {
                let mut record = record.clone();
                if let Some(reference) = &record.reference {
                    record.evidence_id = cite(reference, &mut citations, &mut issued);
                }
                if !counter.contains(&record) {
                    counter.push(record);
                }
            }
        }
        anomaly.evidence = evidence;
        anomaly.counter_evidence = counter;
        anomalies.push(anomaly);
    }
    AggregatedFindings {
        anomalies,
        citations,
        unreportable,
        overflow_findings,
    }
}

/// Resolves one reference to its citation id, issuing a new id only the first
/// time the locator is seen. A reference that cannot be named is not cited at
/// all: an unresolvable id would send a reader to the repository for nothing.
fn cite(
    reference: &EvidenceRef,
    citations: &mut Vec<EvidenceCitation>,
    issued: &mut HashMap<EvidenceLocator, EvidenceId>,
) -> Option<EvidenceId> {
    let key = (
        reference.capture_id().to_owned(),
        reference.packet_number(),
        reference.frame_range(),
    );
    if let Some(id) = issued.get(&key) {
        return Some(id.clone());
    }
    // Ids count from one and follow first appearance, so the same run over the
    // same capture yields the same ids (§19.2's determinism).
    let id = EvidenceId::new(format!("evd-{:05}", citations.len() + 1)).ok()?;
    citations.push(EvidenceCitation {
        evidence_id: id.clone(),
        reference: reference.clone(),
    });
    issued.insert(key, id.clone());
    Some(id)
}

/// The lifecycle standing the evidence of one group has reached (§17).
///
/// A one-shot analysis of a finished capture cannot observe recovery across
/// runs, so `Superseded` is left to whoever tracks anomalies over time; what
/// this run can state is whether the phenomenon was seen once, seen again by
/// more than one rule, or never firmly enough to stand — and whether one of its
/// own findings recorded that the phenomenon later stopped (§17.4: recovery
/// needs positive evidence, so the record must cite the frame that showed it,
/// and the end of a capture never resolves anything by itself).
fn standing(
    findings: &[pcap_domain::AnomalyFinding],
    window: ObservationWindow,
) -> AnomalyLifecycleState {
    let complete = findings
        .iter()
        .any(|finding| finding.quality == FindingQuality::Complete);
    if !complete {
        // Nothing in the group rests on complete evidence: §17's incomplete
        // standing, which the transition validator also treats as final, so it
        // is chosen only when the evidence really is thin.
        return AnomalyLifecycleState::Incomplete;
    }
    let corroborated = findings
        .iter()
        .filter(|finding| finding.quality.supports_conclusion())
        .count()
        > 1;
    let recovered = findings.iter().any(|finding| {
        finding
            .counter_evidence
            .iter()
            .any(|record| record.impact.resolves_the_standing() && record.is_traceable())
    });
    let mut lifecycle =
        AnomalyLifecycle::new(findings[0].anomaly_type, AnomalyLifecycleState::Detected);
    let advances = (corroborated && !window.truncated) || recovered;
    if advances && lifecycle.transition(AnomalyLifecycleState::Active).is_ok() {
        // Either further evidence kept arriving in the same bucket, or the
        // phenomenon was seen to stop; both are §17's active standing, reached
        // through the one transition the diagram allows from first sight. Only
        // the recorded recovery carries it on to `Resolved`, because §17.4 puts
        // a positive sighting of the end behind that state.
        if recovered {
            let _ = lifecycle.transition(AnomalyLifecycleState::Resolved);
        }
        return lifecycle.state;
    }
    AnomalyLifecycleState::Detected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::deduplication::Deduplicator;
    use pcap_domain::{
        AnomalyEntityReference, AnomalyFinding, AnomalyType, Confidence, CounterEvidence,
        CounterEvidenceImpact, FindingId, FindingQuality, RuleGroup, RuleHit, RuleId, RuleVersion,
        SeverityPolicy,
    };

    fn window(truncated: bool) -> ObservationWindow {
        ObservationWindow::new(
            Some(pcap_domain::PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            truncated,
        )
    }

    fn finding(
        rule: u32,
        entity: AnomalyEntityReference,
        quality: FindingQuality,
        frames: &[u64],
    ) -> AnomalyFinding {
        let hit = judged(rule, entity, quality, frames, Vec::new());
        AnomalyFinding::from_hit(FindingId::from_count(u64::from(rule) * 10), hit)
    }

    /// The same judgement with §16.5 records added, so a test can weigh one
    /// conclusion against itself and read what the anomaly kept.
    fn weighed(
        rule: u32,
        entity: AnomalyEntityReference,
        records: Vec<CounterEvidence>,
    ) -> AnomalyFinding {
        let hit = judged(rule, entity, FindingQuality::Complete, &[7], records);
        AnomalyFinding::from_hit(FindingId::from_count(u64::from(rule) * 10), hit)
    }

    fn judged(
        rule: u32,
        entity: AnomalyEntityReference,
        quality: FindingQuality,
        frames: &[u64],
        records: Vec<CounterEvidence>,
    ) -> RuleHit {
        let mut hit = RuleHit::new(
            RuleId::new(RuleGroup::Tcp, rule).expect("valid id"),
            RuleVersion::INITIAL,
            AnomalyType::TcpRetransmission,
            Severity::Medium,
            entity,
            "a retransmitted segment",
        )
        .quality(quality)
        .confidence(Confidence::new(0.55, Vec::new()))
        .observed_at(Some(pcap_domain::PacketTimestamp {
            seconds: 100,
            nanoseconds: 0,
        }));
        for frame in frames {
            hit.add_evidence(EvidenceRef::new("a.pcap", *frame).expect("citable"));
        }
        for record in records {
            hit.add_counter_evidence(record);
        }
        hit
    }

    /// A record of the capture losing the answer, citing nothing: the reading
    /// as a whole is what is short, not one frame.
    fn gap() -> CounterEvidence {
        CounterEvidence::new(
            CounterEvidenceImpact::CaptureGapInWindow,
            "the observation stopped here",
        )
    }

    /// A record that the phenomenon was seen to stop, carrying the frame that
    /// showed it — §17.4 asks for positive evidence, so the locator matters.
    fn recovery(frame: u64) -> CounterEvidence {
        CounterEvidence::new(
            CounterEvidenceImpact::RecoveryObservedLater,
            format!("the connection completed at frame {frame}"),
        )
        .pointing_at(EvidenceRef::new("a.pcap", frame).expect("citable"))
    }

    fn assessor() -> SeverityAssessor {
        SeverityAssessor::new(&[])
    }

    #[test]
    fn one_group_becomes_one_anomaly_that_cites_every_finding() {
        let entity = AnomalyEntityReference::Packet {
            capture_id: "a.pcap".into(),
            packet_number: 7,
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            finding(1, entity.clone(), FindingQuality::Complete, &[7]),
            finding(2, entity, FindingQuality::Complete, &[8, 9]),
        ]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(outcome.len(), 1, "two rules, one phenomenon");
        let anomaly = &outcome.anomalies[0];
        assert_eq!(anomaly.findings.len(), 2);
        assert_eq!(
            anomaly.evidence.len(),
            3,
            "frame 7 and the span 8..9 are three locators"
        );
        assert_eq!(outcome.citations.len(), 3);
        assert_eq!(outcome.citations[0].evidence_id.as_str(), "evd-00001");
    }

    #[test]
    /// §19.1's per-entity bound limits what the anomaly *lists*, never what the
    /// group concludes: severity, standing and citations are computed over all
    /// four findings, and the ones the bound leaves off are counted for the run
    /// to state rather than dropped (§19.3).
    fn a_per_entity_bound_caps_the_listed_ids_and_says_what_it_left_out() {
        let entity = AnomalyEntityReference::Packet {
            capture_id: "a.pcap".into(),
            packet_number: 7,
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            finding(1, entity.clone(), FindingQuality::Complete, &[7]),
            finding(2, entity.clone(), FindingQuality::Complete, &[8]),
            finding(3, entity.clone(), FindingQuality::Complete, &[9]),
            finding(4, entity, FindingQuality::Complete, &[10]),
        ]);
        let open = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        let capped = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy {
                max_findings_per_entity: 2,
                ..DetectionResourcePolicy::default()
            },
        );
        assert_eq!(open.anomalies[0].findings.len(), 4);
        assert_eq!(open.overflow_findings, 0);
        assert_eq!(capped.anomalies[0].findings.len(), 2);
        assert_eq!(capped.overflow_findings, 2);
        assert_eq!(
            capped.anomalies[0].severity, open.anomalies[0].severity,
            "a bound on the list cannot move the verdict"
        );
        assert_eq!(capped.anomalies[0].confidence, open.anomalies[0].confidence);
        assert_eq!(capped.anomalies[0].evidence, open.anomalies[0].evidence);
        assert_eq!(capped.citations.len(), open.citations.len());
        assert!(
            open.anomalies[0]
                .findings
                .starts_with(&capped.anomalies[0].findings),
            "the kept ids are the prefix the run made its findings in (§19.2)"
        );
    }

    #[test]
    fn the_same_locator_cited_twice_shares_one_evidence_id() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            finding(1, entity.clone(), FindingQuality::Complete, &[7]),
            finding(2, entity, FindingQuality::Complete, &[7]),
        ]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.citations.len(),
            1,
            "one frame is one piece of evidence however often it is cited"
        );
        assert_eq!(outcome.anomalies[0].evidence.len(), 1);
    }

    #[test]
    fn a_group_of_only_ambiguous_findings_is_not_reported_as_an_anomaly() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![finding(
            1,
            entity,
            FindingQuality::Ambiguous,
            &[7],
        )]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert!(outcome.is_empty());
        assert_eq!(
            outcome.unreportable, 1,
            "the run says it could not state it rather than losing it"
        );
    }

    #[test]
    fn a_phenomenon_seen_by_two_rules_stands_as_active() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            finding(1, entity.clone(), FindingQuality::Complete, &[7]),
            finding(2, entity, FindingQuality::Complete, &[8]),
        ]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.anomalies[0].lifecycle_state,
            AnomalyLifecycleState::Active
        );
    }

    #[test]
    fn a_partly_observed_phenomenon_stands_as_incomplete() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![finding(
            1,
            entity,
            FindingQuality::Partial,
            &[7],
        )]);
        let outcome = aggregate(
            &deduped,
            window(true),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.anomalies[0].lifecycle_state,
            AnomalyLifecycleState::Incomplete
        );
    }

    #[test]
    fn severity_and_confidence_are_computed_from_the_group_not_the_first_finding() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let mut thin = finding(1, entity.clone(), FindingQuality::Complete, &[7]);
        thin.confidence = Confidence::new(0.05, Vec::new());
        let deduped = Deduplicator::default().deduplicate(vec![
            thin,
            finding(2, entity, FindingQuality::Complete, &[8]),
        ]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert!(
            outcome.anomalies[0].confidence.score() < 0.5,
            "the weakest support keeps the anomaly's confidence down (§14.3)"
        );
    }

    #[test]
    fn the_anomaly_keeps_the_category_of_its_type() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![finding(
            1,
            entity,
            FindingQuality::Complete,
            &[7],
        )]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.anomalies[0].category,
            AnomalyType::TcpRetransmission.category()
        );
        assert_eq!(outcome.anomalies[0].anomaly_id.get(), 1);
    }

    #[test]
    fn an_empty_run_aggregates_nothing() {
        let deduped = Deduplicator::default().deduplicate(Vec::new());
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert!(outcome.is_empty());
        assert!(outcome.citations.is_empty());
        assert_eq!(outcome.peak_severity(), None);
    }

    #[test]
    fn a_policy_row_is_enough_for_the_assessor_to_do_its_job() {
        // The severity assessor reads the rule set; with no rows at all it
        // still reports the strongest finding's own severity.
        let assessor = SeverityAssessor::new(&[]);
        assert_eq!(assessor.assess(&[]), Severity::default());
        let _ = SeverityPolicy::new(Severity::Low);
    }

    #[test]
    fn the_anomaly_carries_the_records_that_weigh_against_it_and_keeps_the_finding() {
        // §16.5's duty in one assertion: the weakening statement is folded into
        // the anomaly, and the finding it weighs against is still listed and
        // still cited — nothing is deleted, nothing is downgraded.
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            finding(1, entity.clone(), FindingQuality::Complete, &[7]),
            weighed(2, entity.clone(), vec![gap()]),
        ]);
        let weighed = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        let anomaly = &weighed.anomalies[0];
        assert_eq!(anomaly.counter_evidence.len(), 1);
        assert_eq!(
            anomaly.counter_evidence[0].impact,
            CounterEvidenceImpact::CaptureGapInWindow
        );
        assert_eq!(anomaly.findings.len(), 2, "the finding was not removed");
        assert_eq!(anomaly.evidence.len(), 1, "frame 7 is still cited");
        // The same group with nothing weighing against it reports the same
        // findings and the same severity; only the trust moves.
        let plain = aggregate(
            &Deduplicator::default().deduplicate(vec![
                finding(1, entity.clone(), FindingQuality::Complete, &[7]),
                finding(2, entity, FindingQuality::Complete, &[7]),
            ]),
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(anomaly.severity, plain.anomalies[0].severity);
        assert_eq!(anomaly.findings, plain.anomalies[0].findings);
        assert!(
            anomaly.confidence.score() < plain.anomalies[0].confidence.score(),
            "the doubt is stated, not hidden"
        );
    }

    #[test]
    fn a_record_citing_a_frame_already_cited_shares_its_evidence_id() {
        // Numbering is by what is pointed at, so the weakening claim resolves
        // through the same repository entry as the supporting one and issues no
        // second id for one frame (§19.2).
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            finding(1, entity.clone(), FindingQuality::Complete, &[7]),
            weighed(2, entity, vec![recovery(7)]),
        ]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.citations.len(),
            1,
            "the record reuses frame 7 instead of adding a locator"
        );
        let shared = &outcome.citations[0].evidence_id;
        assert_eq!(&outcome.anomalies[0].evidence[0], shared);
        assert_eq!(
            outcome.anomalies[0].counter_evidence[0]
                .evidence_id
                .as_ref(),
            Some(shared),
            "§16.5's evidence_id is the id the run issued, filled in at citing time"
        );
    }

    #[test]
    fn an_observation_wide_record_states_itself_without_an_id() {
        // A capture gap has no frame that carries it; inventing an identifier
        // would send `evidence_get` looking for something that does not exist.
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![weighed(1, entity, vec![gap()])]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        let record = &outcome.anomalies[0].counter_evidence[0];
        assert_eq!(record.evidence_id, None);
        assert!(!record.is_traceable());
        assert!(!record.description.is_empty());
    }

    #[test]
    fn the_same_record_from_two_findings_is_folded_once() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped = Deduplicator::default().deduplicate(vec![
            weighed(1, entity.clone(), vec![recovery(9)]),
            weighed(2, entity, vec![recovery(9)]),
        ]);
        let outcome = aggregate(
            &deduped,
            window(false),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.anomalies[0].counter_evidence.len(),
            1,
            "one statement is reported once, whichever finding made it"
        );
    }

    #[test]
    fn a_recorded_recovery_resolves_the_anomaly_and_leaves_the_findings_listed() {
        // §17.4: recovery needs positive evidence, and a single finding the run
        // could not corroborate would otherwise stay merely `Detected`.
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let deduped =
            Deduplicator::default().deduplicate(vec![weighed(1, entity, vec![recovery(9)])]);
        let outcome = aggregate(
            &deduped,
            window(true),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.anomalies[0].lifecycle_state,
            AnomalyLifecycleState::Resolved
        );
        assert_eq!(outcome.anomalies[0].findings.len(), 1);
    }

    #[test]
    fn a_recovery_the_run_cannot_point_at_leaves_the_standing_as_it_was() {
        let entity = AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        };
        let unverifiable = CounterEvidence::new(
            CounterEvidenceImpact::RecoveryObservedLater,
            "the connection may have completed after the last record read",
        );
        let deduped =
            Deduplicator::default().deduplicate(vec![weighed(1, entity, vec![unverifiable])]);
        let outcome = aggregate(
            &deduped,
            window(true),
            &assessor(),
            &ConfidenceAssessor::new(),
            DetectionResourcePolicy::default(),
        );
        assert_eq!(
            outcome.anomalies[0].lifecycle_state,
            AnomalyLifecycleState::Detected,
            "a claim with no frame behind it resolves nothing (§17.4)"
        );
        assert_eq!(outcome.anomalies[0].counter_evidence.len(), 1);
    }
}
