//! TCP transport-behaviour rules (PCAP-SD-005 §7, `PCAP-RULE-TCP-001~009`).
//!
//! Every predicate here is a pure function of the A1 facts: the reduced
//! `TransportFlowSummary` and the ordered `TcpBehaviourFact` stream of one
//! conversation. Nothing re-reads a packet and nothing re-derives a sequence
//! number, because §6.2 makes the flow reduction the single place those
//! judgements are made; a rule only states what the reduction already proved.
//!
//! The wording honours §7's own limits: a retransmission is an observed
//! behaviour and never by itself proof that a segment was lost or that a peer
//! is unreachable (§7.1, §7.3), a reset is ordinary TCP (§7.7, §13.4), and a
//! sequence position is only known to be a SYN when the initial sequence number
//! was actually recorded.
use super::support::millis_text;
use super::support::Judge;
use crate::anomaly::counter_evidence::{CounterEvidence, CounterEvidenceImpact};
use crate::anomaly::finding::{AnomalyAttributes, AttributeValue, RuleHit};
use crate::anomaly::rule::{DetectionRule, RuleInput};
use crate::anomaly::rules::DetectionThresholds;
use crate::anomaly::timeout::{TimeoutDetector, TimeoutKind};
use crate::transport::facts::{TcpBehaviourFact, TransportFlowSummary};
use crate::transport::state::{ConnectOutcome, ConnectionPhase};

/// The smallest number of observed segments §7.9's "enough window and ACK
/// observation" can be read as: one that filled the advertised window and one
/// that answered it. Below that the flow is too short to tell an exhausted
/// window from an ordinary small transfer, and the rule says so.
const WINDOW_FULL_MIN_SEGMENTS: u64 = 2;

/// Judges one TCP rule against one conversation's facts.
pub(super) fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let RuleInput::Transport { summary, facts, .. } = input else {
        return;
    };
    let judge = Judge::new(rule, input, thresholds);
    match rule.rule_id.number().unwrap_or_default() {
        1 => syn_retransmission(&judge, summary, facts, thresholds, out),
        2 => handshake_incomplete(&judge, summary, thresholds, out),
        3 => data_retransmission(&judge, summary, facts, thresholds, out),
        4 => fast_retransmission(&judge, facts, thresholds, out),
        5 => duplicate_acknowledgements(&judge, summary, facts, out),
        6 => out_of_order(&judge, summary, facts, out),
        7 => reset(&judge, facts, out),
        8 => zero_window(&judge, summary, facts, thresholds, out),
        9 => window_full(&judge, summary, facts, out),
        // The registry freezes nine TCP rules; any other number judges nothing.
        _ => {}
    }
}

/// A repeat of the segment occupying position zero without carrying payload is
/// the handshake repeating itself; §9.1 gives a SYN one sequence position and
/// no bytes, so the footprint distinguishes it from a data repeat.
fn is_control_repeat(sequence: u64, bytes: u64) -> bool {
    sequence == 0 && bytes <= 1
}

/// The frame numbers of the retransmission facts this predicate owns.
fn retransmission_frames(facts: &[TcpBehaviourFact], control: bool) -> Vec<u64> {
    facts
        .iter()
        .filter_map(|fact| match *fact {
            TcpBehaviourFact::Retransmitted {
                packet_number,
                sequence,
                bytes,
                ..
            } if is_control_repeat(sequence, bytes) == control => Some(packet_number),
            _ => None,
        })
        .collect()
}

/// Whether configuration's sample floor accepts this many occurrences (§12.2).
fn below_sample_floor(thresholds: &DetectionThresholds, occurrences: u64) -> bool {
    thresholds
        .tcp
        .minimum_retransmission_samples
        .is_some_and(|samples| occurrences < u64::from(samples))
}

/// §7.1: a SYN observed again in the same connection attempt.
fn syn_retransmission(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let repeats = retransmission_frames(facts, true);
    let occurrences = repeats.len() as u64;
    if occurrences == 0
        || judge.below_minimum(occurrences)
        || below_sample_floor(thresholds, occurrences)
    {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.count("retransmissions_total", summary.retransmissions);
    let description = format!(
        "the segment at the connection's sequence anchor was observed again {occurrences} time(s); \
         a repeated connection attempt is an observed behaviour, not by itself proof the peer was unreachable"
    );
    // Without a recorded initial sequence number the anchored position could
    // belong to a first data segment, so the claim is stated as inferred.
    let hit = if summary.initial_sequence_unknown {
        judge.partial(
            description,
            "the initial sequence number was not recorded, so the repeated segment is only inferred to be the handshake",
        )
    } else {
        judge.hit(description)
    };
    // §16.5 with §17.4: a connection that completed after repeating its SYN
    // did not stay unreachable. The repeats were observed and the finding
    // stands; what the recovery weighs against is the reading that the
    // attempt never got through, and the frame carrying the completing
    // acknowledgement is the positive evidence §17.4 asks for.
    let established = facts.iter().find_map(|fact| match fact {
        TcpBehaviourFact::ConnectionEstablished { packet_number, .. } => Some(*packet_number),
        _ => None,
    });
    let hit = match established {
        Some(packet) => hit.with_counter_evidence(
            CounterEvidence::new(
                CounterEvidenceImpact::RecoveryObservedLater,
                format!(
                    "the handshake completed at frame {packet} after the repeats, so the connection did get through",
                ),
            )
            .pointing_at_one(judge.one_frame(packet)),
        ),
        None => hit,
    };
    out.push(hit.evidence(judge.ends(&repeats)).attributes(attributes));
}

/// §7.2: a three-way handshake that never completed, including a connect
/// attempt that outlived its budget (§4 item 10).
fn handshake_incomplete(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let budget = thresholds.timeout_ms_for(TimeoutKind::TcpConnect, judge.rule_id());
    match &summary.outcome {
        ConnectOutcome::Established { duration_micros } => {
            // The attempt completed. A later reset is §7.7's subject, and a
            // half-open close is reported by the session layer, not here.
            let _ = duration_micros;
        }
        ConnectOutcome::Refused {
            reset_packet,
            elapsed_micros,
        } => {
            let mut attributes = AnomalyAttributes::new();
            attributes.count("reset_packet", *reset_packet);
            if let Some(elapsed) = elapsed_micros {
                attributes.micros("elapsed_micros", *elapsed);
            }
            let waited =
                elapsed_micros.map(|elapsed| format!(" after {}", millis_text(elapsed as i64)));
            out.push(
                judge
                    .hit(format!(
                        "the connection attempt was answered by a reset{waited}; the handshake never completed",
                        waited = waited.unwrap_or_default()
                    ))
                    .evidence(judge.frame(*reset_packet))
                    .attributes(attributes),
            );
        }
        ConnectOutcome::SynUnanswered {
            elapsed_micros,
            last_packet,
        } => {
            let frames = last_packet.map_or_else(Vec::new, |packet| judge.frame(packet));
            out.push(unfinished(
                judge,
                *elapsed_micros,
                budget,
                frames,
                "a SYN was recorded and never answered",
            ));
        }
        ConnectOutcome::InProgress { phase } => out.push(unfinished(
            judge,
            None,
            budget,
            Vec::new(),
            &format!("the handshake stopped in the {} state", phase.as_str()),
        )),
        ConnectOutcome::NotObserved => {
            // No SYN at all: either there was no TCP conversation, or the one
            // this flow shows began before the capture did (§7.2, §18.2).
            let reason = if summary.phase == ConnectionPhase::NotObserved {
                "no segment was attributable to a connection, so the handshake was never judged"
            } else {
                "the connection attempt began before the first recorded segment, so its handshake is outside this capture"
            };
            out.push(judge.insufficient(reason));
        }
    }
}

/// Builds the unfinished-handshake finding, stating whether the observation
/// actually outlived the configured budget or merely stopped early (§7.2).
fn unfinished(
    judge: &Judge<'_>,
    elapsed_micros: Option<u64>,
    budget_ms: Option<u64>,
    frames: Vec<crate::evidence::reference::EvidenceRef>,
    basis: &str,
) -> RuleHit {
    let mut attributes = AnomalyAttributes::new();
    if let Some(elapsed) = elapsed_micros {
        attributes.micros("elapsed_micros", elapsed);
    }
    let detector = budget_ms.map(TimeoutDetector::from_millis);
    let verdict = detector.as_ref().map(|detector| {
        detector.evaluate(
            elapsed_micros.map(|elapsed| elapsed as i64),
            TimeoutKind::TcpConnect,
        )
    });
    if let Some(millis) = budget_ms {
        attributes.micros("budget_micros", millis * 1_000);
    }
    let timed_out = verdict.is_some_and(|verdict| verdict.timed_out);
    let description = if timed_out {
        format!(
            "{basis}; the attempt outlived its {} budget",
            millis_text(budget_ms.unwrap_or_default() as i64 * 1_000)
        )
    } else if judge.window().truncated {
        // §7.2: an observation that stopped early may simply have missed the
        // answer, so the finding says unfinished, not timed out.
        format!("{basis}; the observation ended before the handshake could complete")
    } else {
        match elapsed_micros {
            Some(elapsed) => format!(
                "{basis}; no answer was recorded in the {} the capture watched",
                millis_text(elapsed as i64)
            ),
            None => format!("{basis}; no answer was recorded and the wait is unmeasurable"),
        }
    };
    let hit = if !timed_out && judge.window().truncated {
        // §16.5: the early stop is not only a limit of this finding, it is a
        // record weighing against the conclusion. The finding stays reported
        // and the record stays beside it for the gathering to weigh.
        judge
            .partial(
                description,
                "the capture or the read stopped early, so a later answer cannot be excluded",
            )
            .with_counter_evidence(judge.capture_gap())
    } else if verdict.is_some_and(|verdict| verdict.undeterminable) {
        judge.partial(
            description,
            "no timestamp pair bounded the attempt, so the budget comparison is unmeasurable",
        )
    } else {
        judge.hit(description)
    };
    hit.evidence(frames).attributes(attributes)
}

/// §7.3: a data segment observed again in the same sequence space.
fn data_retransmission(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let repeats = retransmission_frames(facts, false);
    let occurrences = repeats.len() as u64;
    if occurrences == 0
        || judge.below_minimum(occurrences)
        || below_sample_floor(thresholds, occurrences)
    {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.count("data_segments", summary.data_segments);
    attributes.count("payload_retransmissions", summary.payload_retransmissions);
    out.push(
        judge
            .hit(format!(
                "{occurrences} segment(s) were observed again in the same sequence space; \
                 this is an observed behaviour, not proof that a segment was lost on the way"
            ))
            .evidence(judge.ends(&repeats))
            .attributes(attributes),
    );
}

/// §7.4: a retransmission that follows a duplicate-ACK run long enough to be a
/// fast-retransmit trigger. §7.4 asks for the combination of duplicate count,
/// acknowledgement position, the retransmitted segment and their time relation
/// and explicitly does not require exactly three duplicates, so the count
/// comes from configuration and an unconfigured knob makes the judgement
/// impossible rather than permissive.
fn fast_retransmission(
    judge: &Judge<'_>,
    facts: &[TcpBehaviourFact],
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(threshold) = thresholds.tcp.duplicate_ack_threshold else {
        out.push(judge.insufficient(
            "tcp.duplicate_ack_threshold is not configured, so no run length qualifies as a fast-retransmit signal",
        ));
        return;
    };
    // The first fact index at which a run reached the trigger length.
    let trigger = facts.iter().position(|fact| {
        matches!(fact, TcpBehaviourFact::DuplicateAckRun { duplicates, .. } if *duplicates >= u64::from(threshold))
    });
    let Some(trigger) = trigger else {
        return;
    };
    let packets: Vec<u64> = facts
        .iter()
        .skip(trigger + 1)
        .filter_map(|fact| match *fact {
            TcpBehaviourFact::Retransmitted {
                packet_number,
                sequence,
                bytes,
                ..
            } if !is_control_repeat(sequence, bytes) => Some(packet_number),
            _ => None,
        })
        .collect();
    let occurrences = packets.len() as u64;
    if occurrences == 0 || judge.below_minimum(occurrences) {
        return;
    }
    let longest = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::DuplicateAckRun { duplicates, .. } => Some(*duplicates),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.count("duplicate_ack_threshold", u64::from(threshold));
    attributes.count("longest_run", longest);
    out.push(
        judge
            .hit(format!(
                "{occurrences} retransmission(s) followed a run of {longest} duplicate acknowledgements, the fast-retransmit signal"
            ))
            .evidence(judge.ends(&packets))
            .attributes(attributes),
    );
}

/// §7.5: acknowledgements that did not advance the sequence space. A duplicate
/// acknowledgement is a protocol fact and is reported as an observation; only
/// §7.4 reads a run of them as a loss signal.
fn duplicate_acknowledgements(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    out: &mut Vec<RuleHit>,
) {
    let occurrences = summary.duplicate_ack_runs;
    if occurrences == 0 || judge.below_minimum(occurrences) {
        return;
    }
    let frames: Vec<u64> = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::DuplicateAckRun { packet_number, .. } => Some(*packet_number),
            _ => None,
        })
        .collect();
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.count(
        "duplicate_acknowledgements",
        summary.duplicate_acknowledgements,
    );
    attributes.count("runs_at_threshold", summary.duplicate_runs_at_threshold);
    out.push(
        judge
            .hit(format!(
                "{occurrences} run(s) of {duplicates} acknowledgement(s) repeated without advancing the sequence space",
                duplicates = summary.duplicate_acknowledgements
            ))
            .evidence(judge.ends(&frames))
            .attributes(attributes),
    );
}

/// §7.6: segments that reached sequence space while an earlier hole was open.
/// The description states the rule's own caution: order inside the capture file
/// cannot be separated from order on the wire.
fn out_of_order(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    out: &mut Vec<RuleHit>,
) {
    let occurrences = summary.out_of_order_packets;
    if occurrences == 0 || judge.below_minimum(occurrences) {
        return;
    }
    let frames: Vec<u64> = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::OutOfOrder { packet_number, .. } => Some(*packet_number),
            _ => None,
        })
        .collect();
    let missing: u64 = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::OutOfOrder { missing_bytes, .. } => Some(*missing_bytes),
            _ => None,
        })
        .sum();
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.count("missing_bytes", missing);
    out.push(
        judge
            .hit(format!(
                "{occurrences} segment(s) arrived while {missing} earlier byte(s) were still missing; \
                 ordering inside the capture cannot be separated from ordering on the wire"
            ))
            .evidence(judge.ends(&frames))
            .attributes(attributes),
    );
}

/// §7.7: a reset ended the connection. The severity stays where the policy put
/// it — one reset is ordinary TCP and may not escalate by itself (§13.4).
fn reset(judge: &Judge<'_>, facts: &[TcpBehaviourFact], out: &mut Vec<RuleHit>) {
    let resets: Vec<(u64, ConnectionPhase)> = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::ResetObserved {
                packet_number,
                during,
                ..
            } => Some((*packet_number, *during)),
            _ => None,
        })
        .collect();
    if resets.is_empty() || judge.below_minimum(resets.len() as u64) {
        return;
    }
    let frames: Vec<u64> = resets.iter().map(|(packet, _)| *packet).collect();
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", resets.len() as u64);
    attributes.insert(
        "during",
        AttributeValue::Text(resets[0].1.as_str().to_string()),
    );
    out.push(
        judge
            .hit(format!(
                "a reset ended the connection during the {} phase; a single reset is ordinary TCP and is not by itself an incident",
                resets[0].1.as_str()
            ))
            .evidence(judge.ends(&frames))
            .attributes(attributes),
    );
}

/// §7.8: the receiver advertised no space. A single zero window and a
/// persistent one are different observations, so both the run count and the
/// time it lasted are reported; §11.5 draws the persistence line elsewhere.
fn zero_window(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let occurrences = summary.zero_window_runs;
    if occurrences == 0 || judge.below_minimum(occurrences) {
        return;
    }
    let frames: Vec<u64> = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(packet),
                ..
            } => Some(*packet),
            _ => None,
        })
        .collect();
    let longest = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::ZeroWindow {
                duration_micros: Some(duration),
                ..
            } => Some(*duration as i64),
            _ => None,
        })
        .max();
    let persistence = thresholds
        .tcp
        .zero_window_persistence_ms
        .map(|millis| millis as i64 * 1_000);
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.micros("zero_window_micros", summary.zero_window_micros);
    if let Some(longest) = longest {
        attributes.micros("longest_run_micros", longest as u64);
    }
    let description = match (longest, persistence) {
        (Some(longest), Some(persistence)) => format!(
            "the receiver advertised {occurrences} zero window run(s) totalling {total}, the longest {longest} against a persistence threshold of {threshold}",
            total = millis_text(summary.zero_window_micros as i64),
            longest = millis_text(longest),
            threshold = millis_text(persistence)
        ),
        (Some(longest), None) => format!(
            "the receiver advertised {occurrences} zero window run(s) totalling {total}, the longest {longest}",
            total = millis_text(summary.zero_window_micros as i64),
            longest = millis_text(longest)
        ),
        (None, _) => format!(
            "the receiver advertised {occurrences} zero window run(s) whose duration stayed unmeasurable"
        ),
    };
    // A run still open at the end of the observation has no duration, which is
    // a limit of the capture and not of the receiver (§7.8).
    let mut hit = if longest.is_none() {
        judge.partial(
            description,
            "the zero window had not closed by the end of the observation, so its duration is unknown",
        )
    } else {
        judge.hit(description)
    };
    // §16.5 read with §17.4: a zero window that closed inside the observation
    // is counter-evidence against reading the stall as still standing, and the
    // segment that reopened the advertised space is the positive evidence
    // recovery needs. The finding is kept — the stall was real while it lasted
    // — and what changes is how long the conclusion says it stood.
    let closed = facts.iter().find_map(|fact| match fact {
        TcpBehaviourFact::ZeroWindow {
            packet_number: Some(packet),
            duration_micros: Some(duration),
            ..
        } => Some((*packet, *duration)),
        _ => None,
    });
    if let Some((packet, duration)) = closed {
        hit.add_counter_evidence(
            CounterEvidence::new(
                CounterEvidenceImpact::RecoveryObservedLater,
                format!(
                    "the advertised space reopened after {} in the segment at frame {packet}, so the stall did not outlast the observation",
                    millis_text(duration as i64)
                ),
            )
            .pointing_at_one(judge.one_frame(packet)),
        );
    }
    out.push(hit.evidence(judge.ends(&frames)).attributes(attributes));
}

/// §7.9: the sender had as much data outstanding as the receiver had room for,
/// so progress needed a window update.
fn window_full(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    out: &mut Vec<RuleHit>,
) {
    let occurrences = summary.window_full_packets;
    if occurrences == 0 || judge.below_minimum(occurrences) {
        return;
    }
    if summary.tcp_observations < WINDOW_FULL_MIN_SEGMENTS {
        out.push(judge.insufficient(
            "too few segments were observed to tell an exhausted advertised window from a short transfer",
        ));
        return;
    }
    let frames: Vec<u64> = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::WindowFull { packet_number, .. } => Some(*packet_number),
            _ => None,
        })
        .collect();
    let mut attributes = AnomalyAttributes::new();
    attributes.count("occurrences", occurrences);
    attributes.count("tcp_segments", summary.tcp_observations);
    out.push(
        judge
            .hit(format!(
                "{occurrences} segment(s) left as much data outstanding as the receiver had advertised room for, so progress needed a window update"
            ))
            .evidence(judge.ends(&frames))
            .attributes(attributes),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::category::AnomalyType;
    use crate::anomaly::finding::FindingQuality;
    use crate::anomaly::rule::{ObservationType, RuleExecutionScope, RuleGroup};
    use crate::anomaly::rules::testing::{empty_summary, flow, rule as make_rule, transport};
    use crate::anomaly::rules::DetectionThresholds;
    use crate::anomaly::severity::Severity;
    use crate::transport::facts::TcpBehaviourFact;

    fn tcp(number: u32, anomaly: AnomalyType) -> DetectionRule {
        make_rule(
            RuleGroup::Tcp,
            number,
            anomaly,
            Severity::Medium,
            RuleExecutionScope::TransportSession,
            &[
                ObservationType::TransportSummary,
                ObservationType::TcpBehaviour,
            ],
        )
    }

    fn judged(
        number: u32,
        anomaly: AnomalyType,
        summary: &TransportFlowSummary,
        facts: &[TcpBehaviourFact],
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        judged_by(&tcp(number, anomaly), summary, facts, thresholds)
    }

    /// Runs one already-built rule over one conversation, the shape every
    /// predicate test shares.
    fn judged_by(
        rule: &DetectionRule,
        summary: &TransportFlowSummary,
        facts: &[TcpBehaviourFact],
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        let key = flow();
        let input = transport(summary, facts, &key);
        let mut out = Vec::new();
        evaluate(rule, &input, thresholds, &mut out);
        out
    }

    fn tuned() -> DetectionThresholds {
        let mut thresholds = DetectionThresholds::new();
        thresholds.tcp.duplicate_ack_threshold = Some(3);
        thresholds
    }

    #[test]
    fn a_repeated_syn_is_reported_once_with_its_frames() {
        let summary = empty_summary();
        let facts = vec![
            TcpBehaviourFact::Retransmitted {
                packet_number: 1,
                sequence: 0,
                bytes: 1,
                index: 1,
            },
            TcpBehaviourFact::Retransmitted {
                packet_number: 7,
                sequence: 0,
                bytes: 1,
                index: 2,
            },
        ];
        let hits = judged(
            1,
            AnomalyType::TcpRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].anomaly_type, AnomalyType::TcpRetransmission);
        assert_eq!(hits[0].evidence.len(), 1, "one span covering both repeats");
        assert_eq!(
            hits[0].evidence[0].frame_range(),
            Some((1, 7)),
            "the citation reaches the first and the last repeat"
        );
        assert!(hits[0].description.contains("not by itself proof"));
    }

    #[test]
    fn a_single_syn_occupying_position_zero_is_not_a_repeat() {
        let summary = empty_summary();
        // A first SYN is not a retransmission: the reduction emits no fact for
        // it, so the predicate has nothing to report.
        let hits = judged(1, AnomalyType::TcpRetransmission, &summary, &[], &tuned());
        assert!(hits.is_empty());
    }

    #[test]
    fn a_syn_repeat_without_a_recorded_isn_is_only_inferred() {
        let mut summary = empty_summary();
        summary.initial_sequence_unknown = true;
        let facts = vec![TcpBehaviourFact::Retransmitted {
            packet_number: 4,
            sequence: 0,
            bytes: 1,
            index: 1,
        }];
        let hits = judged(
            1,
            AnomalyType::TcpRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
    }

    #[test]
    fn an_unanswered_syn_is_an_incomplete_handshake() {
        let mut summary = empty_summary();
        summary.outcome = ConnectOutcome::SynUnanswered {
            elapsed_micros: Some(9_000_000),
            last_packet: Some(3),
        };
        summary.phase = ConnectionPhase::SynObserved;
        summary.handshake_status = crate::session::model::HandshakeStatus::Incomplete;
        let hits = judged(
            2,
            AnomalyType::TcpHandshakeIncomplete,
            &summary,
            &[],
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].description.contains("outlived"), "no budget was configured for a TCP connect attempt, so the finding is stated as unfinished rather than timed out");
        assert_eq!(hits[0].evidence[0].packet_number(), 3);
    }

    #[test]
    fn a_connect_attempt_past_its_budget_is_called_a_timeout() {
        let mut summary = empty_summary();
        summary.outcome = ConnectOutcome::SynUnanswered {
            elapsed_micros: Some(9_000_000),
            last_packet: Some(3),
        };
        let rule = tcp(2, AnomalyType::TcpHandshakeIncomplete);
        let mut thresholds = tuned();
        thresholds.per_rule.insert(
            rule.rule_id.clone(),
            crate::anomaly::rules::RuleTuningSnapshot {
                timeout_ms: Some(5_000),
                ..Default::default()
            },
        );
        let hits = judged_by(&rule, &summary, &[], &thresholds);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("outlived its 5000ms budget"));
        assert_eq!(hits[0].quality, FindingQuality::Complete);
    }

    #[test]
    fn a_reset_answer_is_an_incomplete_handshake_with_the_reset_frame() {
        let mut summary = empty_summary();
        summary.outcome = ConnectOutcome::Refused {
            reset_packet: 2,
            elapsed_micros: Some(40_000_000),
        };
        let hits = judged(
            2,
            AnomalyType::TcpHandshakeIncomplete,
            &summary,
            &[],
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("answered by a reset"));
        assert_eq!(hits[0].evidence[0].packet_number(), 2);
    }

    #[test]
    fn a_completed_handshake_is_not_reported_incomplete() {
        let mut summary = empty_summary();
        summary.outcome = ConnectOutcome::Established {
            duration_micros: Some(1_000),
        };
        summary.phase = ConnectionPhase::Established;
        let hits = judged(
            2,
            AnomalyType::TcpHandshakeIncomplete,
            &summary,
            &[],
            &tuned(),
        );
        assert!(hits.is_empty());
    }

    #[test]
    fn a_handshake_outside_the_capture_is_admitted_as_unknown() {
        let mut summary = empty_summary();
        summary.phase = ConnectionPhase::Established;
        summary.outcome = ConnectOutcome::NotObserved;
        let hits = judged(
            2,
            AnomalyType::TcpHandshakeIncomplete,
            &summary,
            &[],
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("before the first recorded segment"));
    }

    #[test]
    fn a_data_repeat_is_reported_as_behaviour_not_loss() {
        let mut summary = empty_summary();
        summary.data_segments = 10;
        summary.payload_retransmissions = 2;
        let facts = vec![
            TcpBehaviourFact::Retransmitted {
                packet_number: 5,
                sequence: 1_000,
                bytes: 800,
                index: 1,
            },
            TcpBehaviourFact::Retransmitted {
                packet_number: 9,
                sequence: 1_800,
                bytes: 400,
                index: 2,
            },
        ];
        let hits = judged(
            3,
            AnomalyType::TcpRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .description
            .contains("not proof that a segment was lost"));
        assert!(matches!(
            hits[0].attributes.get("data_segments"),
            Some(AttributeValue::Count(10))
        ));
    }

    #[test]
    fn the_control_repeat_does_not_become_a_data_retransmission() {
        let summary = empty_summary();
        let facts = vec![TcpBehaviourFact::Retransmitted {
            packet_number: 2,
            sequence: 0,
            bytes: 1,
            index: 1,
        }];
        let hits = judged(
            3,
            AnomalyType::TcpRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert!(hits.is_empty(), "the SYN repeat belongs to TCP-001");
    }

    #[test]
    fn a_retransmission_after_three_duplicate_acks_is_fast_retransmission() {
        let summary = empty_summary();
        let facts = vec![
            TcpBehaviourFact::DuplicateAckRun {
                packet_number: 4,
                acknowledgement: 2_000,
                duplicates: 1,
            },
            TcpBehaviourFact::DuplicateAckRun {
                packet_number: 5,
                acknowledgement: 2_000,
                duplicates: 2,
            },
            TcpBehaviourFact::DuplicateAckRun {
                packet_number: 6,
                acknowledgement: 2_000,
                duplicates: 3,
            },
            TcpBehaviourFact::Retransmitted {
                packet_number: 7,
                sequence: 1_000,
                bytes: 500,
                index: 1,
            },
        ];
        let hits = judged(
            4,
            AnomalyType::TcpFastRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence[0].packet_number(), 7);
    }

    #[test]
    fn a_retransmission_before_the_trigger_run_is_not_fast_retransmission() {
        let summary = empty_summary();
        let facts = vec![
            TcpBehaviourFact::Retransmitted {
                packet_number: 2,
                sequence: 1_000,
                bytes: 500,
                index: 1,
            },
            TcpBehaviourFact::DuplicateAckRun {
                packet_number: 3,
                acknowledgement: 2_000,
                duplicates: 3,
            },
        ];
        let hits = judged(
            4,
            AnomalyType::TcpFastRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert!(
            hits.is_empty(),
            "the trigger must precede the retransmission"
        );
    }

    #[test]
    fn an_unconfigured_duplicate_ack_threshold_is_refused_as_unknown() {
        let summary = empty_summary();
        let facts = vec![TcpBehaviourFact::Retransmitted {
            packet_number: 2,
            sequence: 1_000,
            bytes: 500,
            index: 1,
        }];
        let hits = judged(
            4,
            AnomalyType::TcpFastRetransmission,
            &summary,
            &facts,
            &DetectionThresholds::new(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("duplicate_ack_threshold"));
    }

    #[test]
    fn duplicate_ack_runs_are_reported_as_an_observation() {
        let mut summary = empty_summary();
        summary.duplicate_ack_runs = 2;
        summary.duplicate_acknowledgements = 5;
        let facts = vec![TcpBehaviourFact::DuplicateAckRun {
            packet_number: 8,
            acknowledgement: 3_000,
            duplicates: 2,
        }];
        let hits = judged(5, AnomalyType::TcpDuplicateAck, &summary, &facts, &tuned());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence[0].packet_number(), 8);
    }

    #[test]
    fn no_duplicate_acknowledgement_at_all_is_a_clean_result() {
        let summary = empty_summary();
        let hits = judged(5, AnomalyType::TcpDuplicateAck, &summary, &[], &tuned());
        assert!(hits.is_empty());
    }

    #[test]
    fn out_of_order_segments_are_reported_with_the_hole_they_jumped() {
        let mut summary = empty_summary();
        summary.out_of_order_packets = 1;
        let facts = vec![TcpBehaviourFact::OutOfOrder {
            packet_number: 6,
            sequence: 4_000,
            missing_bytes: 900,
        }];
        let hits = judged(6, AnomalyType::TcpOutOfOrder, &summary, &facts, &tuned());
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("900 earlier byte"));
        assert!(hits[0].description.contains("cannot be separated"));
    }

    #[test]
    fn a_min_occurrences_knob_suppresses_a_rarer_signal() {
        let rule = tcp(6, AnomalyType::TcpOutOfOrder);
        let mut thresholds = tuned();
        thresholds.per_rule.insert(
            rule.rule_id.clone(),
            crate::anomaly::rules::RuleTuningSnapshot {
                min_occurrences: Some(5),
                ..Default::default()
            },
        );
        let mut summary = empty_summary();
        summary.out_of_order_packets = 2;
        let facts = vec![
            TcpBehaviourFact::OutOfOrder {
                packet_number: 6,
                sequence: 4_000,
                missing_bytes: 10,
            },
            TcpBehaviourFact::OutOfOrder {
                packet_number: 7,
                sequence: 4_010,
                missing_bytes: 10,
            },
        ];
        assert!(
            judged_by(&rule, &summary, &facts, &thresholds).is_empty(),
            "two occurrences do not reach a floor of five"
        );
    }

    #[test]
    fn a_reset_is_reported_without_being_called_an_incident() {
        let summary = empty_summary();
        let facts = vec![TcpBehaviourFact::ResetObserved {
            packet_number: 12,
            from: crate::flow::model::FlowDirection::Forward,
            during: ConnectionPhase::Established,
        }];
        let hits = judged(7, AnomalyType::TcpReset, &summary, &facts, &tuned());
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("ordinary TCP"));
        assert_eq!(hits[0].evidence[0].packet_number(), 12);
    }

    #[test]
    fn a_persisting_zero_window_states_its_longest_run() {
        let mut summary = empty_summary();
        summary.zero_window_runs = 2;
        summary.zero_window_micros = 7_000_000;
        let facts = vec![
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(9),
                consecutive: 1,
                duration_micros: Some(5_000_000),
            },
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(14),
                consecutive: 2,
                duration_micros: Some(2_000_000),
            },
        ];
        let hits = judged(8, AnomalyType::TcpZeroWindow, &summary, &facts, &tuned());
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("the longest 5000ms"));
    }

    #[test]
    fn an_open_zero_window_run_reports_its_unknown_duration() {
        let mut summary = empty_summary();
        summary.zero_window_runs = 1;
        let facts = vec![TcpBehaviourFact::ZeroWindow {
            packet_number: None,
            consecutive: 3,
            duration_micros: None,
        }];
        let hits = judged(8, AnomalyType::TcpZeroWindow, &summary, &facts, &tuned());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0].description.contains("unmeasurable"));
    }

    #[test]
    fn a_window_full_claim_needs_enough_observed_segments() {
        let mut summary = empty_summary();
        summary.window_full_packets = 3;
        summary.tcp_observations = 1;
        let hits = judged(9, AnomalyType::TcpWindowFull, &summary, &[], &tuned());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }

    #[test]
    fn an_exhausted_advertised_window_is_reported() {
        let mut summary = empty_summary();
        summary.window_full_packets = 3;
        summary.tcp_observations = 40;
        let facts = vec![TcpBehaviourFact::WindowFull {
            packet_number: 20,
            granted: 0,
            outstanding_bytes: 4_000,
        }];
        let hits = judged(9, AnomalyType::TcpWindowFull, &summary, &facts, &tuned());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence[0].packet_number(), 20);
    }

    /// The same conversation judged over an observation that stopped half-way,
    /// the shape §16.5's capture gap is stated against.
    fn judged_cut_off(
        number: u32,
        anomaly: AnomalyType,
        summary: &TransportFlowSummary,
        facts: &[TcpBehaviourFact],
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        let key = flow();
        let input = RuleInput::Transport {
            capture_id: "a.pcap",
            flow: &key,
            summary,
            facts,
            window: crate::anomaly::rules::testing::window(100, true),
        };
        let rule = tcp(number, anomaly);
        let mut out = Vec::new();
        evaluate(&rule, &input, thresholds, &mut out);
        out
    }

    /// §16.5 with §17.4: a connection that completed after repeating its SYN
    /// did not stay unreachable. The finding stands, and the frame that showed
    /// the completion is recorded beside it as the positive evidence recovery
    /// needs.
    #[test]
    fn a_repeated_syn_the_handshake_survived_records_the_recovery_it_cannot_erase() {
        let summary = empty_summary();
        let facts = vec![
            TcpBehaviourFact::Retransmitted {
                packet_number: 1,
                sequence: 0,
                bytes: 1,
                index: 1,
            },
            TcpBehaviourFact::Retransmitted {
                packet_number: 7,
                sequence: 0,
                bytes: 1,
                index: 2,
            },
            TcpBehaviourFact::ConnectionEstablished {
                packet_number: 9,
                duration_micros: Some(3_000_000),
                syn_packet: Some(1),
            },
        ];
        let hits = judged(
            1,
            AnomalyType::TcpRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].quality,
            FindingQuality::Complete,
            "a later recovery weighs on how the repeats read, not on what was observed"
        );
        assert_eq!(hits[0].counter_evidence.len(), 1);
        let record = &hits[0].counter_evidence[0];
        assert_eq!(record.impact, CounterEvidenceImpact::RecoveryObservedLater);
        assert!(record.description.contains("frame 9"));
        assert_eq!(
            record.reference.as_ref().map(|one| one.packet_number()),
            Some(9),
            "§17.4 asks recovery to rest on a record, not on an assertion"
        );
        assert_eq!(
            record.evidence_id, None,
            "the run issues the id while citing, a predicate cannot know it"
        );
        assert_eq!(
            record.impact.weakens(),
            None,
            "recovery moves the standing, never the trust in the observation"
        );
    }

    #[test]
    fn a_repeated_syn_that_never_completed_records_no_recovery() {
        let summary = empty_summary();
        let facts = vec![
            TcpBehaviourFact::Retransmitted {
                packet_number: 1,
                sequence: 0,
                bytes: 1,
                index: 1,
            },
            TcpBehaviourFact::Retransmitted {
                packet_number: 7,
                sequence: 0,
                bytes: 1,
                index: 2,
            },
        ];
        let hits = judged(
            1,
            AnomalyType::TcpRetransmission,
            &summary,
            &facts,
            &tuned(),
        );
        assert!(
            hits[0].counter_evidence.is_empty(),
            "nothing was observed that weighs against the finding"
        );
    }

    #[test]
    fn a_zero_window_that_closed_records_the_segment_that_reopened_it() {
        let mut summary = empty_summary();
        summary.zero_window_runs = 2;
        summary.zero_window_micros = 7_000_000;
        let facts = vec![
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(9),
                consecutive: 1,
                duration_micros: Some(5_000_000),
            },
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(14),
                consecutive: 2,
                duration_micros: Some(2_000_000),
            },
        ];
        let hits = judged(8, AnomalyType::TcpZeroWindow, &summary, &facts, &tuned());
        assert_eq!(hits[0].counter_evidence.len(), 1);
        let record = &hits[0].counter_evidence[0];
        assert_eq!(record.impact, CounterEvidenceImpact::RecoveryObservedLater);
        assert!(record.description.contains("5000ms"));
        assert!(record.is_traceable());
    }

    #[test]
    fn an_open_zero_window_run_records_no_recovery_it_never_saw() {
        let mut summary = empty_summary();
        summary.zero_window_runs = 1;
        let facts = vec![TcpBehaviourFact::ZeroWindow {
            packet_number: None,
            consecutive: 3,
            duration_micros: None,
        }];
        let hits = judged(8, AnomalyType::TcpZeroWindow, &summary, &facts, &tuned());
        assert!(
            hits[0].counter_evidence.is_empty(),
            "a stall still open at the end of the records showed no recovery"
        );
    }

    /// §16.5: an observation cut off before the handshake could complete is
    /// counter-evidence against reading the silence as a failed connection —
    /// and it cites no frame, because a gap is the absence of one.
    #[test]
    fn a_handshake_the_observation_was_cut_off_from_records_the_gap() {
        let mut summary = empty_summary();
        summary.outcome = ConnectOutcome::SynUnanswered {
            elapsed_micros: Some(9_000_000),
            last_packet: Some(3),
        };
        summary.phase = ConnectionPhase::SynObserved;
        let hits = judged_cut_off(
            2,
            AnomalyType::TcpHandshakeIncomplete,
            &summary,
            &[],
            &tuned(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert_eq!(hits[0].counter_evidence.len(), 1);
        let record = &hits[0].counter_evidence[0];
        assert_eq!(record.impact, CounterEvidenceImpact::CaptureGapInWindow);
        assert!(record.description.contains("100s"));
        assert!(
            !record.is_traceable(),
            "the missing answer has no frame that shows it missing"
        );
        assert_eq!(
            record.impact.weakens(),
            Some(crate::anomaly::confidence::ConfidenceFactor::MissingPackets),
            "the gap is what the gathering lowers the conclusion with"
        );
    }
}
