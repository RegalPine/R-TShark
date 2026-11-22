//! Evidence evaluation for one hypothesis (PCAP-SD-006 §7, PCAP-REQ-006 §6,
//! PCAP-PLAN-001 A4.4).
//!
//! The evaluator walks the anomaly facts once per candidate and classifies
//! everything it sees into the six outcomes the plan names: supporting
//! evidence, counter-evidence, neutral evidence, missing evidence, capture
//! limitations, and the independence bookkeeping that keeps the same
//! underlying observation from being weighed twice. Nothing here scores: the
//! weights belong to the scoring policy (§14.4, PCAP-PLAN-001 DR-020); the
//! evaluator only decides *what each observation says*, tags the independence
//! group each contribution shares, and states the aggregate verdict the
//! lifecycle maps onto (DR-019's Evidence Verdict).
//!
//! Two duties are absolute:
//!
//! - Missing evidence is never counter-evidence (§7.5 constraint 4). What the
//!   run could not observe is recorded as missing, and the verdict says
//!   UNVERIFIABLE rather than inventing a weakening.
//! - Every contribution keeps the evidence id it came from (§7.5 constraint
//!   6), so the score a policy computes later can be traced back to the
//!   frames the run cited.
use pcap_domain::{
    Anomaly, AnomalyEntityReference, AnomalyFinding, ConfidenceLevel, CounterEvidenceImpact,
    EvidenceCompleteness, EvidenceId, EvidenceRef, EvidenceType, FindingQuality, HypothesisId,
    Severity, ValidationStatus,
};
use pcap_ports::{
    DiagnosticLimits, EvidenceContribution, EvidenceDirection, EvidenceRelevance, EvidenceStrength,
    HypothesisCandidate, HypothesisFacts,
};
use std::collections::{BTreeMap, BTreeSet};

/// The aggregate verdict one hypothesis earned (PCAP-SD-006 §4.5, §8.2).
///
/// The status is the Evidence Verdict DR-019 positioned: it judges *the
/// evidence about one hypothesis*, and `verdict_to_status` maps it onto the
/// hypothesis lifecycle. The confidence follows DR-019's fourth level:
/// evidence that cannot be evaluated at all is UNASSESSABLE, which sits
/// outside the score bands and never joins an `Ord` comparison.
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceVerdict {
    pub hypothesis_id: HypothesisId,
    pub status: ValidationStatus,
    pub confidence: ConfidenceLevel,
    /// Every contribution the evaluator saw, neutral ones included
    /// (§7.5 constraint 6: the detail is retained beside the score).
    pub contributions: Vec<EvidenceContribution>,
    /// What a meaningful evaluation needed and did not see (§7.5 constraint
    /// 4: missing is missing, not counter).
    pub missing_evidence: Vec<String>,
    /// How many independent observations spoke directly (§7.4 Directness).
    pub direct_evidence_count: usize,
    /// How many independent counter-observations spoke (§7.3).
    pub counter_evidence_count: usize,
    pub completeness: EvidenceCompleteness,
    /// Questions the evaluation could not close (§8.2).
    pub unresolved_questions: usize,
}

/// One anomaly's evidence, as the evaluator walks it.
struct CandidateFacts<'a> {
    anomaly: &'a Anomaly,
    findings: Vec<&'a AnomalyFinding>,
}

/// Evaluates one candidate against the run's facts (PCAP-SD-006 §7).
///
/// `citations` is the evidence index the run issued (`evd-{:05}` ids, first
/// appearance order); contributions are keyed through it so a contribution
/// always names an id a reader can resolve (§16.1's chain). `limits` bounds
/// how many contributions one hypothesis weighs — the rest are counted so the
/// truncation is stated, never silent (§19.3's red line, applied here by
/// analogy: the evaluator records what it had to leave out).
pub fn evaluate(
    hypothesis_id: &HypothesisId,
    candidate: &HypothesisCandidate,
    facts: &HypothesisFacts,
    citations: &BTreeMap<EvidenceId, EvidenceRef>,
    limits: DiagnosticLimits,
) -> EvidenceVerdict {
    let mut contributions: Vec<EvidenceContribution> = Vec::new();
    let mut unresolved_questions = 0usize;
    let mut seen_ids: BTreeSet<EvidenceId> = BTreeSet::new();

    let candidates: Vec<CandidateFacts<'_>> = candidate
        .anomalies
        .iter()
        .filter_map(|id| {
            facts
                .anomalies
                .iter()
                .find(|anomaly| anomaly.anomaly_id == *id)
        })
        .map(|anomaly| CandidateFacts {
            anomaly,
            findings: anomaly
                .findings
                .iter()
                .filter_map(|finding_id| {
                    facts
                        .findings
                        .iter()
                        .find(|finding| &finding.finding_id == finding_id)
                })
                .collect(),
        })
        .collect();

    // 1. Supporting evidence: the triggering anomalies and the findings
    //    behind them (§7.2). The anomaly itself is the ANOMALY_FINDING kind
    //    of evidence; its cited frames are the raw kind.
    for candidate_facts in &candidates {
        for reference in finding_references(candidate_facts.findings.iter().copied()) {
            push_support(
                &mut contributions,
                &mut seen_ids,
                reference,
                &candidate_facts.findings,
                citations,
                EvidenceRelevance::High,
            );
        }
        for evidence_id in &candidate_facts.anomaly.evidence {
            push_support_by_id(
                &mut contributions,
                &mut seen_ids,
                evidence_id,
                citations,
                EvidenceRelevance::High,
                strength_of_anomaly(candidate_facts.anomaly),
            );
        }
    }

    // 2. Counter-evidence: the records that weigh against the candidate's own
    //    conclusions (§7.3). A record with a locator becomes a contribution;
    //    a record without one is a capture-level statement that cannot be
    //    traced, so it stays out of the score and becomes an open question —
    //    an unresolvable id would send a reader looking for nothing.
    for candidate_facts in &candidates {
        for record in counter_records(candidate_facts.findings.iter().copied()) {
            let reference = record
                .evidence_id
                .as_ref()
                .and_then(|id| citations.get(id))
                .or(record.reference.as_ref());
            match reference {
                Some(reference) => {
                    let Some(id) = id_of(citations, reference) else {
                        // 引用无法回溯到已登记的证据 id：记录为未决问题，
                        // 不静默丢弃（§16.1 的可回溯链）。
                        unresolved_questions += 1;
                        continue;
                    };
                    push_contribution(
                        &mut contributions,
                        &mut seen_ids,
                        EvidenceContribution {
                            evidence_id: id,
                            direction: EvidenceDirection::Counter,
                            strength: strength_of_counter(record),
                            relevance: EvidenceRelevance::High,
                            independence_group: Some(independence_group(reference)),
                        },
                    );
                }
                None => {
                    unresolved_questions += 1;
                }
            }
        }
        for record in &candidate_facts.anomaly.counter_evidence {
            let reference = record
                .evidence_id
                .as_ref()
                .and_then(|id| citations.get(id))
                .or(record.reference.as_ref());
            match reference {
                Some(reference) => {
                    let Some(id) = id_of(citations, reference) else {
                        // 引用无法回溯到已登记的证据 id：记录为未决问题，
                        // 不静默丢弃（§16.1 的可回溯链）。
                        unresolved_questions += 1;
                        continue;
                    };
                    push_contribution(
                        &mut contributions,
                        &mut seen_ids,
                        EvidenceContribution {
                            evidence_id: id,
                            direction: EvidenceDirection::Counter,
                            strength: strength_of_counter(record),
                            relevance: EvidenceRelevance::High,
                            independence_group: Some(independence_group(reference)),
                        },
                    );
                }
                None => {
                    unresolved_questions += 1;
                }
            }
        }
    }

    // 3. Neutral evidence: what the run observed elsewhere. Kept, labelled,
    //    and weightless — the policy reads the direction, not the size.
    for anomaly in facts
        .anomalies
        .iter()
        .filter(|anomaly| !candidate.anomalies.contains(&anomaly.anomaly_id))
    {
        for evidence_id in &anomaly.evidence {
            push_support_by_id(
                &mut contributions,
                &mut seen_ids,
                evidence_id,
                citations,
                EvidenceRelevance::Low,
                EvidenceStrength::Moderate,
            );
            // Overwrite the direction: context evidence weighs nothing, but
            // it is still named so the reader sees what was looked at.
            for contribution in contributions.iter_mut() {
                if &contribution.evidence_id == evidence_id {
                    contribution.direction = EvidenceDirection::Neutral;
                    contribution.relevance = EvidenceRelevance::Low;
                }
            }
        }
    }

    // 4. The independence cap: one hypothesis weighs at most
    //    `max_evidence_per_hypothesis` contributions (§16.2). The cap keeps
    //    the first contributions, which is the order the run made them in,
    //    and the overflow is counted rather than hidden.
    let mut dropped = 0usize;
    if contributions.len() > limits.max_evidence_per_hypothesis {
        dropped = contributions.len() - limits.max_evidence_per_hypothesis;
        contributions.truncate(limits.max_evidence_per_hypothesis);
    }
    if dropped > 0 {
        unresolved_questions += dropped;
    }

    // 5. Missing evidence: the kinds the template needs, judged against what
    //    the candidate actually holds (§7.1's kind table).
    let missing_evidence = missing_kinds(candidate, &candidates, &contributions);

    let support_contributions = contributions
        .iter()
        .filter(|contribution| contribution.direction == EvidenceDirection::Support)
        .collect::<Vec<_>>();
    let counter_contributions = contributions
        .iter()
        .filter(|contribution| contribution.direction == EvidenceDirection::Counter)
        .collect::<Vec<_>>();
    let direct_evidence_count = direct_groups(&support_contributions);
    let counter_evidence_count = counter_contributions.len();

    // 6. The verdict: which way the evidence speaks (§7.2~§7.3), and how
    //    much of what a meaningful evaluation needs was present (§9.2).
    let (status, confidence) = decide(&support_contributions, &counter_contributions);
    let completeness = completeness_of(
        &support_contributions,
        &counter_contributions,
        &missing_evidence,
    );

    EvidenceVerdict {
        hypothesis_id: hypothesis_id.clone(),
        status,
        confidence,
        contributions,
        missing_evidence,
        direct_evidence_count,
        counter_evidence_count,
        completeness,
        unresolved_questions,
    }
}

/// Every evidence reference the given findings cite, finding order first.
fn finding_references<'a>(
    findings: impl Iterator<Item = &'a AnomalyFinding>,
) -> impl Iterator<Item = &'a EvidenceRef> {
    findings.flat_map(|finding| finding.evidence.iter())
}

/// Every counter record the given findings carry.
fn counter_records<'a>(
    findings: impl Iterator<Item = &'a AnomalyFinding>,
) -> impl Iterator<Item = &'a pcap_domain::CounterEvidence> {
    findings.flat_map(|finding| finding.counter_evidence.iter())
}

fn id_of(
    citations: &BTreeMap<EvidenceId, EvidenceRef>,
    reference: &EvidenceRef,
) -> Option<EvidenceId> {
    citations
        .iter()
        .find(|(_, cited)| *cited == reference)
        .map(|(id, _)| id.clone())
}

/// The independence group of one locator: one frame of one capture is one
/// underlying observation, however many findings cite it (§19.2's numbering
/// by what is pointed at).
fn independence_group(reference: &EvidenceRef) -> String {
    format!("{}#{}", reference.capture_id(), reference.packet_number())
}

fn push_support(
    contributions: &mut Vec<EvidenceContribution>,
    seen: &mut BTreeSet<EvidenceId>,
    reference: &EvidenceRef,
    findings: &[&AnomalyFinding],
    citations: &BTreeMap<EvidenceId, EvidenceRef>,
    relevance: EvidenceRelevance,
) {
    let Some(id) = id_of(citations, reference) else {
        // A reference the run never cited cannot be traced; the contribution
        // is left out rather than issued under a made-up id.
        return;
    };
    if !seen.insert(id.clone()) {
        return;
    }
    let strength = findings
        .iter()
        .filter(|finding| finding.evidence.contains(reference))
        .map(|finding| strength_of_finding(finding))
        .max()
        .unwrap_or(EvidenceStrength::Moderate);
    contributions.push(EvidenceContribution {
        evidence_id: id,
        direction: EvidenceDirection::Support,
        strength,
        relevance,
        independence_group: Some(independence_group(reference)),
    });
}

fn push_support_by_id(
    contributions: &mut Vec<EvidenceContribution>,
    seen: &mut BTreeSet<EvidenceId>,
    evidence_id: &EvidenceId,
    citations: &BTreeMap<EvidenceId, EvidenceRef>,
    relevance: EvidenceRelevance,
    strength: EvidenceStrength,
) {
    if !seen.insert(evidence_id.clone()) {
        return;
    }
    let group = citations.get(evidence_id).map(independence_group);
    contributions.push(EvidenceContribution {
        evidence_id: evidence_id.clone(),
        direction: EvidenceDirection::Support,
        strength,
        relevance,
        independence_group: group,
    });
}

fn push_contribution(
    contributions: &mut Vec<EvidenceContribution>,
    seen: &mut BTreeSet<EvidenceId>,
    contribution: EvidenceContribution,
) {
    if !seen.insert(contribution.evidence_id.clone()) {
        // One id is one underlying observation: whichever direction was seen
        // first stands, and the record is not double-registered.
        return;
    }
    contributions.push(contribution);
}

/// How hard one finding's observation pushes (§7.5's strength bands, fed by
/// the finding's own quality and severity).
fn strength_of_finding(finding: &AnomalyFinding) -> EvidenceStrength {
    match finding.quality {
        FindingQuality::Complete => match finding.severity {
            Severity::High | Severity::Critical => EvidenceStrength::Strong,
            Severity::Medium => EvidenceStrength::Moderate,
            Severity::Low | Severity::Info => EvidenceStrength::Weak,
        },
        // A partial, thin or ambiguous judgement is worth recording and worth
        // little: weight one, always (§7.5's WEAK band).
        FindingQuality::Partial | FindingQuality::InsufficientData | FindingQuality::Ambiguous => {
            EvidenceStrength::Weak
        }
    }
}

fn strength_of_anomaly(anomaly: &Anomaly) -> EvidenceStrength {
    match anomaly.severity {
        Severity::High | Severity::Critical => EvidenceStrength::Strong,
        Severity::Medium => EvidenceStrength::Moderate,
        Severity::Low | Severity::Info => EvidenceStrength::Weak,
    }
}

/// How hard one counter record pushes (§7.3). A record that cites the frame
/// it was read from is firm; a capture-wide statement is weaker but kept.
fn strength_of_counter(record: &pcap_domain::CounterEvidence) -> EvidenceStrength {
    match (record.reference.is_some(), record.impact) {
        (true, CounterEvidenceImpact::RecoveryObservedLater) => EvidenceStrength::Strong,
        (true, _) => EvidenceStrength::Moderate,
        (false, _) => EvidenceStrength::Weak,
    }
}

/// The number of independent groups among the direct contributions: two
/// findings citing one frame are one observation (§7.5 constraint 2).
fn direct_groups(contributions: &[&EvidenceContribution]) -> usize {
    let groups: BTreeSet<&String> = contributions
        .iter()
        .filter_map(|contribution| contribution.independence_group.as_ref())
        .collect();
    groups.len()
}

/// The template's evidence kinds the candidate does not hold (§7.1's table).
///
/// Packet-level evidence counts as held when any contribution resolves to a
/// frame locator; flow, session and exchange kinds are read off the
/// candidate's own entities; the detection-output kind is held by
/// construction, because the candidate exists because a rule fired.
fn missing_kinds(
    candidate: &HypothesisCandidate,
    candidates: &[CandidateFacts<'_>],
    contributions: &[EvidenceContribution],
) -> Vec<String> {
    let mut missing = Vec::new();
    let has_frame_evidence = contributions.iter().any(|contribution| {
        contribution.direction == EvidenceDirection::Support
            && contribution.independence_group.is_some()
    });
    let entities: Vec<&AnomalyEntityReference> = candidates
        .iter()
        .flat_map(|candidate| candidate.anomaly.affected_entities.iter())
        .collect();
    for kind in candidate.template.required_evidence {
        let held = match kind {
            EvidenceType::PacketReference => has_frame_evidence,
            EvidenceType::FlowObservation => entities
                .iter()
                .any(|entity| matches!(entity, AnomalyEntityReference::Flow(_))),
            EvidenceType::SessionObservation => entities
                .iter()
                .any(|entity| matches!(entity, AnomalyEntityReference::TransportSession(_))),
            EvidenceType::ProtocolExchange => entities
                .iter()
                .any(|entity| matches!(entity, AnomalyEntityReference::ProtocolExchange(_))),
            EvidenceType::AnomalyFinding => !candidates.is_empty(),
            // The remaining kinds travel with the facts the detection judged
            // from, or are diagnostic-side additions; the MVP treats them as
            // present when any finding was judged at all.
            EvidenceType::ProtocolObservation
            | EvidenceType::DerivedMetric
            | EvidenceType::TimelineEvent
            | EvidenceType::DiagnosticObservation => !candidates.is_empty(),
        };
        if !held {
            missing.push(format!(
                "缺少 {} 级证据；缺失不能自动作为反证，只会降低结论的把握",
                kind.as_str()
            ));
        }
    }
    missing
}

/// The direction the evidence speaks in, and how firmly (§7.2, §7.3).
///
/// The comparison runs on the strongest independent group per direction: two
/// weak records that share one frame do not outweigh one strong record that
/// names another. A tie between the directions is a conflict the evaluation
/// could not close — recorded honestly as INCONCLUSIVE, not averaged away.
fn decide(
    support: &[&EvidenceContribution],
    counter: &[&EvidenceContribution],
) -> (ValidationStatus, ConfidenceLevel) {
    if support.is_empty() && counter.is_empty() {
        // Nothing the run observed speaks about this hypothesis: not a
        // failure, an UNVERIFIABLE verdict with an UNASSESSABLE confidence
        // (DR-019: Unassessable is given, never computed into a band).
        return (
            ValidationStatus::Unverifiable,
            ConfidenceLevel::Unassessable,
        );
    }
    let support_peak = peak_strength(support);
    let counter_peak = peak_strength(counter);
    match (support.is_empty(), counter.is_empty()) {
        (false, true) => (ValidationStatus::Supported, confidence_of(support_peak)),
        (true, false) => (ValidationStatus::Contradicted, confidence_of(counter_peak)),
        (false, false) => match support_peak.cmp(&counter_peak) {
            std::cmp::Ordering::Greater => {
                (ValidationStatus::Supported, confidence_of(support_peak))
            }
            std::cmp::Ordering::Less => {
                (ValidationStatus::Contradicted, confidence_of(counter_peak))
            }
            std::cmp::Ordering::Equal => (ValidationStatus::Inconclusive, ConfidenceLevel::Low),
        },
        // Both empty is handled above; the arm keeps the match exhaustive.
        (true, true) => (
            ValidationStatus::Unverifiable,
            ConfidenceLevel::Unassessable,
        ),
    }
}

fn peak_strength(contributions: &[&EvidenceContribution]) -> EvidenceStrength {
    contributions
        .iter()
        .map(|contribution| contribution.strength)
        .max()
        .unwrap_or(EvidenceStrength::Weak)
}

/// The confidence of a verdict rests on how decisive its evidence was. The
/// level lands inside the score bands; only UNVERIFIABLE reaches for
/// UNASSESSABLE (PCAP-PLAN-001 DR-019).
fn confidence_of(strength: EvidenceStrength) -> ConfidenceLevel {
    match strength {
        EvidenceStrength::Strong => ConfidenceLevel::High,
        EvidenceStrength::Moderate => ConfidenceLevel::Medium,
        EvidenceStrength::Weak => ConfidenceLevel::Low,
    }
}

/// How much of what a meaningful evaluation needs was present (§9.2).
fn completeness_of(
    support: &[&EvidenceContribution],
    counter: &[&EvidenceContribution],
    missing: &[String],
) -> EvidenceCompleteness {
    if support.is_empty() && counter.is_empty() {
        // Nothing was observed at all: completeness cannot even be assessed.
        return EvidenceCompleteness::Unknown;
    }
    if support.is_empty() {
        // Counter-evidence only: the supporting side is missing entirely.
        return EvidenceCompleteness::Insufficient;
    }
    match missing.len() {
        0 => EvidenceCompleteness::Complete,
        1 => EvidenceCompleteness::Partial,
        _ => EvidenceCompleteness::Insufficient,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyId, CounterEvidence, FindingId, PacketTimestamp, RuleGroup, RuleHit, RuleId,
        RuleVersion,
    };

    const CAPTURE: &str = "a.pcap";

    fn citation(id: &str, frame: u64) -> (EvidenceId, EvidenceRef) {
        (
            EvidenceId::new(id).expect("valid id"),
            EvidenceRef::new(CAPTURE, frame).expect("citable"),
        )
    }

    /// One complete finding citing the given frames.
    fn finding(number: u64, severity: Severity, frames: &[u64]) -> AnomalyFinding {
        let mut hit = RuleHit::new(
            RuleId::new(RuleGroup::Tcp, 1).expect("valid id"),
            RuleVersion::INITIAL,
            pcap_domain::AnomalyType::TcpRetransmission,
            severity,
            AnomalyEntityReference::Capture {
                capture_id: CAPTURE.into(),
            },
            "a retransmitted segment",
        )
        .quality(FindingQuality::Complete)
        .confidence(pcap_domain::Confidence::new(0.6, Vec::new()));
        for frame in frames {
            hit.add_evidence(EvidenceRef::new(CAPTURE, *frame).expect("citable"));
        }
        AnomalyFinding::from_hit(FindingId::from_count(number), hit)
    }

    /// One anomaly holding the given findings and evidence ids.
    fn anomaly(number: u64, findings: &[&AnomalyFinding], evidence: &[&str]) -> Anomaly {
        let mut anomaly = Anomaly::new(
            AnomalyId::new(number).expect("valid id"),
            pcap_domain::AnomalyType::TcpRetransmission,
            Severity::High,
            pcap_domain::Confidence::new(0.6, Vec::new()),
            Some(PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Capture {
                capture_id: CAPTURE.into(),
            },
        );
        for finding in findings {
            anomaly.findings.push(finding.finding_id);
            anomaly.observe_time(finding.detected_at);
        }
        for id in evidence {
            anomaly
                .evidence
                .push(EvidenceId::new(*id).expect("valid id"));
        }
        anomaly
    }

    fn candidate(rule: &str, anomalies: &[u64]) -> HypothesisCandidate {
        HypothesisCandidate {
            template: pcap_domain::HypothesisTemplate::by_rule_id(rule).expect("template"),
            anomalies: anomalies
                .iter()
                .map(|number| AnomalyId::new(*number).expect("valid id"))
                .collect(),
        }
    }

    fn limits(max_evidence: usize) -> DiagnosticLimits {
        DiagnosticLimits {
            max_hypotheses: 100,
            max_evidence_per_hypothesis: max_evidence,
            ..DiagnosticLimits::spec()
        }
    }

    fn facts(anomalies: Vec<Anomaly>, findings: Vec<AnomalyFinding>) -> HypothesisFacts {
        HypothesisFacts {
            anomalies,
            findings,
            relations: Vec::new(),
            coverage: pcap_domain::DiagnosticCoverage::default(),
            capture_quality: None,
        }
    }

    fn hypothesis() -> HypothesisId {
        HypothesisId::new("hyp-001").expect("valid id")
    }

    #[test]
    fn a_supported_candidate_maps_its_frames_to_issued_ids() {
        let finding = finding(1, Severity::High, &[7]);
        let mut run = anomaly(1, &[&finding], &["evd-00001"]);
        // The template also asks for a flow observation; the entity names the
        // flow so the kind table reads it as held (§7.1).
        run.affected_entities = vec![pcap_domain::AnomalyEntityReference::Flow(
            pcap_domain::FlowKey {
                source: pcap_domain::Endpoint::network("10.0.0.1", Some(1234)),
                destination: pcap_domain::Endpoint::network("10.0.0.2", Some(443)),
                protocol: "tcp".into(),
                direction: pcap_domain::FlowDirection::Forward,
            },
        )];
        let citations = BTreeMap::from([citation("evd-00001", 7)]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-TCP-002", &[1]),
            &facts(vec![run], vec![finding]),
            &citations,
            limits(100),
        );
        assert_eq!(verdict.status, ValidationStatus::Supported);
        assert_eq!(verdict.confidence, ConfidenceLevel::High);
        assert_eq!(verdict.completeness, EvidenceCompleteness::Complete);
        assert_eq!(
            verdict.direct_evidence_count, 1,
            "one frame, one independent group"
        );
    }

    #[test]
    fn two_findings_on_one_frame_stay_one_independent_observation() {
        let first = finding(1, Severity::High, &[7]);
        let second = finding(2, Severity::High, &[7]);
        let run = anomaly(1, &[&first, &second], &["evd-00001"]);
        let citations = BTreeMap::from([citation("evd-00001", 7)]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-TCP-002", &[1]),
            &facts(vec![run], vec![first, second]),
            &citations,
            limits(100),
        );
        // Two findings citing one frame weigh once: one contribution, one
        // independent group (§7.5 constraint 2).
        assert_eq!(verdict.contributions.len(), 1);
        assert_eq!(verdict.direct_evidence_count, 1);
    }

    #[test]
    fn a_counter_record_without_a_traceable_id_stays_an_open_question() {
        let finding = finding(1, Severity::High, &[7]);
        let mut run = anomaly(1, &[&finding], &["evd-00001"]);
        run.counter_evidence.push(
            CounterEvidence::new(
                CounterEvidenceImpact::RecoveryObservedLater,
                "后续窗口观察到传输完成",
            )
            .pointing_at(EvidenceRef::new(CAPTURE, 9).expect("citable")),
        );
        // The index only issued the supporting frame; the counter record's
        // reference resolves to no issued id.
        let citations = BTreeMap::from([citation("evd-00001", 7)]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-TCP-002", &[1]),
            &facts(vec![run], vec![finding]),
            &citations,
            limits(100),
        );
        assert_eq!(verdict.unresolved_questions, 1, "回溯不到的反证必须计数");
        assert_eq!(verdict.status, ValidationStatus::Supported);
    }

    #[test]
    fn a_cited_counter_record_stronger_than_support_contradicts() {
        let finding = finding(1, Severity::Low, &[7]);
        let mut run = anomaly(1, &[&finding], &["evd-00001"]);
        run.counter_evidence.push(
            CounterEvidence::new(
                CounterEvidenceImpact::RecoveryObservedLater,
                "后续窗口观察到传输完成",
            )
            .pointing_at(EvidenceRef::new(CAPTURE, 9).expect("citable")),
        );
        run.counter_evidence.last_mut().expect("record").evidence_id =
            Some(EvidenceId::new("evd-00002").expect("valid id"));
        let citations = BTreeMap::from([citation("evd-00001", 7), citation("evd-00002", 9)]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-TCP-002", &[1]),
            &facts(vec![run], vec![finding]),
            &citations,
            limits(100),
        );
        assert_eq!(verdict.status, ValidationStatus::Contradicted);
        assert_eq!(verdict.counter_evidence_count, 1);
        assert_eq!(verdict.completeness, EvidenceCompleteness::Partial);
    }

    #[test]
    fn an_unverifiable_candidate_is_unassessable() {
        let run = anomaly(1, &[], &[]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-TCP-001", &[1]),
            &facts(vec![run], Vec::new()),
            &BTreeMap::new(),
            limits(100),
        );
        assert_eq!(verdict.status, ValidationStatus::Unverifiable);
        assert_eq!(verdict.confidence, ConfidenceLevel::Unassessable);
        assert_eq!(verdict.completeness, EvidenceCompleteness::Unknown);
        assert!(
            !verdict.missing_evidence.is_empty(),
            "缺什么要说什么，即使什么都评不了"
        );
    }

    #[test]
    fn missing_kinds_are_recorded_never_countered() {
        // HYP-DNS-001 needs protocol-exchange evidence; the candidate's
        // anomaly only carries a frame reference.
        let finding = finding(1, Severity::High, &[7]);
        let run = anomaly(1, &[&finding], &["evd-00001"]);
        let citations = BTreeMap::from([citation("evd-00001", 7)]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-DNS-001", &[1]),
            &facts(vec![run], vec![finding]),
            &citations,
            limits(100),
        );
        assert!(
            verdict
                .missing_evidence
                .iter()
                .any(|line| line.contains("缺失")),
            "缺失要说成缺失"
        );
        // Missing is missing, not counter: the support still decides.
        assert_eq!(verdict.status, ValidationStatus::Supported);
    }

    #[test]
    fn the_evidence_cap_truncates_and_counts() {
        let finding = finding(1, Severity::High, &[7, 8]);
        let run = anomaly(1, &[&finding], &["evd-00001", "evd-00002"]);
        let citations = BTreeMap::from([citation("evd-00001", 7), citation("evd-00002", 8)]);
        let verdict = evaluate(
            &hypothesis(),
            &candidate("HYP-TCP-002", &[1]),
            &facts(vec![run], vec![finding]),
            &citations,
            limits(1),
        );
        assert_eq!(verdict.contributions.len(), 1);
        assert!(
            verdict.unresolved_questions >= 1,
            "溢出必须计数，不得静默（§16.2）"
        );
    }
}
