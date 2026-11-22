//! Performance rules (PCAP-SD-005 §11, `PCAP-RULE-PERF-001~005`).
//!
//! §11 judges quantities that A1 already reduced: the retransmission share of
//! the eligible segments, the round-trip statistics, the payload delivered over
//! the time observed, the longest silence inside a live conversation and how
//! long a zero window stayed open. Nothing here re-reads a packet; the point of
//! the split is that a performance claim and a transport-behaviour claim come
//! from the same reduced facts and can therefore never disagree.
//!
//! §11 also states three measurement disciplines that these predicates obey:
//! the retransmission rate's denominator excludes what could not be placed
//! (§11.1), unique payload throughput is never mixed with wire throughput
//! (§11.3), and a long idle is an observation rather than an incident (§11.4).
use super::support::millis_text;
use super::support::Judge;
use crate::anomaly::finding::{AnomalyAttributes, AttributeValue, RuleHit};
use crate::anomaly::rule::{DetectionRule, RuleInput};
use crate::anomaly::rules::DetectionThresholds;
use crate::evidence::reference::EvidenceRef;
use crate::transport::facts::{TcpBehaviourFact, TransportFlowSummary};
use crate::transport::rtt::RttStatistics;

/// Judges one performance rule against one flow's reduced measurements.
pub(super) fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let number = rule.rule_id.number().unwrap_or_default();
    // §11.5 is ranked by the length of a zero window, so it reads the same
    // behaviour facts §7.8 does and is scoped to the session, unlike the ratio
    // and duration rules that are scoped to one direction's statistics (§5.4).
    if number == 5 {
        if let RuleInput::Transport { summary, facts, .. } = input {
            let judge = Judge::new(rule, input, thresholds);
            zero_window_persistence(&judge, summary, facts, thresholds, out);
        }
        return;
    }
    let RuleInput::Rtt {
        summary,
        statistics,
        ..
    } = input
    else {
        return;
    };
    let judge = Judge::new(rule, input, thresholds);
    match number {
        1 => retransmission_rate(&judge, summary, thresholds, out),
        2 => high_rtt(&judge, summary, statistics, thresholds, out),
        3 => low_throughput(&judge, summary, thresholds, out),
        4 => long_idle(&judge, summary, thresholds, out),
        // The registry freezes five performance rules; any other number judges
        // nothing.
        _ => {}
    }
}

/// The payload this direction's accounting delivered, in bytes. Both halves are
/// payload, so the figure is unique-payload and never a wire count (§11.3).
fn payload_bytes(summary: &TransportFlowSummary) -> u64 {
    summary
        .forward_payload_bytes
        .saturating_add(summary.reverse_payload_bytes)
}

/// The span the direction's own stamps cover, `None` when fewer than two
/// usable stamps were seen.
fn observed_span_micros(summary: &TransportFlowSummary) -> Option<u64> {
    let (Some(start), Some(end)) = (summary.started_at_micros, summary.ended_at_micros) else {
        return None;
    };
    (end > start).then_some((end - start) as u64)
}

/// The frames a direction's measurement spans (§16.4's chain for a derived
/// metric). A ratio, a mean or a throughput is computed over a packet range,
/// and naming that range is what keeps an §11 finding locatable in the capture
/// instead of citing nothing at all. A flow whose observations carried no stamp
/// has no range to name, and its finding then carries no frame evidence.
fn span_evidence(judge: &Judge<'_>, summary: &TransportFlowSummary) -> Vec<EvidenceRef> {
    match (summary.first_packet, summary.last_packet) {
        (Some(first), Some(last)) => judge.span(first, last),
        _ => Vec::new(),
    }
}

/// §11.1: the retransmitted share of the eligible data segments.
fn retransmission_rate(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(threshold) = thresholds.tcp.retransmission_rate_threshold else {
        out.push(judge.insufficient(
            "tcp.retransmission_rate_threshold is not configured, so no share of segments qualifies as high",
        ));
        return;
    };
    if let Some(minimum) = thresholds.performance.minimum_payload_bytes {
        if payload_bytes(summary) < minimum {
            out.push(judge.insufficient(format!(
                "the direction delivered {} payload byte(s), below the {minimum} byte floor at which a rate is meaningful",
                payload_bytes(summary)
            )));
            return;
        }
    }
    if summary.data_segments == 0 {
        out.push(judge.insufficient(
            "no data segment was eligible for the denominator, so a retransmission rate cannot be computed",
        ));
        return;
    }
    let rate = summary.payload_retransmissions as f64 / summary.data_segments as f64;
    if rate < threshold || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.ratio("retransmission_rate", rate);
    attributes.count("retransmitted_segments", summary.payload_retransmissions);
    attributes.count("eligible_data_segments", summary.data_segments);
    attributes.count("retransmissions_total", summary.retransmissions);
    out.push(
        judge
            .hit(format!(
                "{retransmitted} of {eligible} eligible data segment(s) were observed again, {rate:.1}% of the direction's payload traffic; the rate counts retransmitted payload segments only, so a repeated handshake is not folded into it",
                retransmitted = summary.payload_retransmissions,
                eligible = summary.data_segments,
                rate = rate * 100.0
            ))
            .evidence(span_evidence(judge, summary))
            .attributes(attributes),
    );
}

/// §11.2: the round-trip statistics of a direction past their threshold.
fn high_rtt(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    statistics: &RttStatistics,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(threshold) = thresholds.high_rtt_threshold_ms() else {
        out.push(judge.insufficient(
            "no high rtt threshold is configured, so a measured round trip has nothing to be compared against",
        ));
        return;
    };
    if statistics.samples == 0 {
        out.push(judge.insufficient(
            "no usable round-trip sample was measured, so the statistics report nothing",
        ));
        return;
    }
    if let Some(minimum) = thresholds.performance.minimum_rtt_samples {
        if statistics.samples < u64::from(minimum) {
            out.push(judge.insufficient(format!(
                "{} round-trip sample(s) were kept, below the {minimum} required to judge",
                statistics.samples
            )));
            return;
        }
    }
    let Some(mean) = statistics.mean_micros else {
        out.push(
            judge.insufficient(
                "the kept samples produced no mean, so the round trip is unmeasurable",
            ),
        );
        return;
    };
    if mean < threshold * 1_000 || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.micros("mean_micros", mean);
    if let Some(min) = statistics.min_micros {
        attributes.micros("min_micros", min);
    }
    if let Some(max) = statistics.max_micros {
        attributes.micros("max_micros", max);
    }
    attributes.count("samples", statistics.samples);
    attributes.count("threshold_micros", threshold * 1_000);
    // §11.2 asks for the ambiguous samples to be excluded, so the exclusion is
    // stated as part of what the mean means.
    attributes.count("excluded_ambiguous", statistics.excluded_ambiguous);
    attributes.count("excluded_zero_window", statistics.excluded_zero_window);
    out.push(
        judge
            .hit(format!(
                "the mean round trip over {samples} sample(s) was {mean} against a {budget} threshold, with {ambiguous} ambiguous sample(s) excluded",
                samples = statistics.samples,
                mean = millis_text(mean as i64),
                budget = millis_text(threshold as i64 * 1_000),
                ambiguous = statistics.excluded_ambiguous
            ))
            .evidence(span_evidence(judge, summary))
            .attributes(attributes),
    );
}

/// §11.3: unique-payload throughput under the configured floor.
fn low_throughput(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(budget) = thresholds.performance.low_throughput_threshold_bps else {
        out.push(judge.insufficient(
            "performance.low_throughput_threshold_bps is not configured, so no throughput is low",
        ));
        return;
    };
    let bytes = payload_bytes(summary);
    if bytes == 0 {
        out.push(judge.insufficient(
            "the direction carried no payload, so throughput has no numerator to divide",
        ));
        return;
    }
    let Some(span) = observed_span_micros(summary) else {
        out.push(judge.insufficient(
            "fewer than two usable stamps bounded this direction, so the time it was observed for is unknown",
        ));
        return;
    };
    let bps = bytes.saturating_mul(8_000_000) / span;
    if bps >= budget || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.insert("metric", AttributeValue::Text("unique_payload".into()));
    attributes.count("payload_bytes", bytes);
    attributes.micros("span_micros", span);
    attributes.count("throughput_bps", bps);
    attributes.count("threshold_bps", budget);
    out.push(
        judge
            .hit(format!(
                "{bytes} payload byte(s) crossed the direction in {span}, {bps} bit/s of unique payload throughput against a floor of {budget}; wire throughput is a different measure and is not mixed into this one",
                span = millis_text(span as i64),
                budget = budget
            ))
            .evidence(span_evidence(judge, summary))
            .attributes(attributes),
    );
}

/// §11.4: a silence inside an otherwise live conversation.
fn long_idle(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(budget) = thresholds
        .tuning(judge.rule_id())
        .and_then(|tuning| tuning.threshold_ms)
    else {
        out.push(judge.insufficient(
            "rules.PCAP-RULE-PERF-004 threshold_ms is not configured, so no silence has a length to be unusual against",
        ));
        return;
    };
    let Some(idle) = summary.max_idle_micros else {
        out.push(judge.insufficient(
            "fewer than two consecutively stamped observations were made, so no gap between them is measurable",
        ));
        return;
    };
    if idle < budget as i64 * 1_000 || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.micros("max_idle_micros", idle as u64);
    attributes.micros("threshold_micros", budget * 1_000);
    if let Some(span) = observed_span_micros(summary) {
        attributes.micros("observed_span_micros", span);
    }
    attributes.count("payload_bytes", payload_bytes(summary));
    // The two frames the silence falls between are the evidence when the
    // reducer named them; a summary that only kept the length cites the range
    // the direction was observed over instead.
    let evidence = summary.max_idle_bounds.map_or_else(
        || span_evidence(judge, summary),
        |(first, last)| judge.span(first, last),
    );
    out.push(
        judge
            .hit(format!(
                "the longest silence between two consecutive observations was {idle}, past the {budget} configured for this conversation; a long idle can be a keep-alive or ordinary business waiting, so it is recorded as an observation",
                idle = millis_text(idle),
                budget = millis_text(budget as i64 * 1_000)
            ))
            .evidence(evidence)
            .attributes(attributes),
    );
}

/// §11.5: a zero window that stayed open longer than the configured persistence
/// threshold. TCP-008 reports the advertisement; this reports its duration.
fn zero_window_persistence(
    judge: &Judge<'_>,
    summary: &TransportFlowSummary,
    facts: &[TcpBehaviourFact],
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(persistence) = thresholds.tcp.zero_window_persistence_ms else {
        out.push(judge.insufficient(
            "tcp.zero_window_persistence_ms is not configured, so no zero window can last too long",
        ));
        return;
    };
    if summary.zero_window_runs == 0 {
        // No zero window was advertised: judged, nothing found.
        return;
    }
    let longest = facts
        .iter()
        .filter_map(|fact| match fact {
            TcpBehaviourFact::ZeroWindow {
                duration_micros: Some(duration),
                ..
            } => Some(*duration),
            _ => None,
        })
        .max();
    let Some(longest) = longest else {
        out.push(judge.insufficient(
            "no zero window run closed inside the observation, so its duration was never measured",
        ));
        return;
    };
    if longest < persistence * 1_000 || judge.below_minimum(1) {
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
    let mut attributes = AnomalyAttributes::new();
    attributes.micros("longest_run_micros", longest);
    attributes.micros("threshold_micros", persistence * 1_000);
    attributes.count("occurrences", summary.zero_window_runs);
    attributes.micros("zero_window_micros", summary.zero_window_micros);
    out.push(
        judge
            .hit(format!(
                "the receiver advertised no space for {longest}, past the {threshold} persistence threshold, across {runs} run(s); how long a window stays closed separates a stalled reader from a single advertisement",
                longest = millis_text(longest as i64),
                threshold = millis_text(persistence as i64 * 1_000),
                runs = summary.zero_window_runs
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
    use crate::anomaly::rule::{ObservationType, RuleExecutionScope, RuleGroup, RuleId};
    use crate::anomaly::rules::testing::{empty_summary, flow, rtt, transport};
    use crate::anomaly::rules::RuleTuningSnapshot;
    use crate::transport::state::ConnectOutcome;

    fn statistics(samples: u64, mean: Option<u64>) -> RttStatistics {
        RttStatistics {
            samples,
            min_micros: mean.map(|_| 5_000),
            max_micros: mean.map(|_| 400_000),
            mean_micros: mean,
            excluded_ambiguous: 2,
            excluded_zero_window: 0,
            excluded_backwards: 0,
        }
    }

    fn perf_thresholds() -> DetectionThresholds {
        let mut thresholds = DetectionThresholds::new();
        thresholds.tcp.retransmission_rate_threshold = Some(0.05);
        thresholds.performance.high_rtt_threshold_ms = Some(200);
        thresholds.performance.minimum_rtt_samples = Some(3);
        thresholds.performance.low_throughput_threshold_bps = Some(1_000);
        thresholds.performance.minimum_payload_bytes = Some(64);
        thresholds.tcp.zero_window_persistence_ms = Some(1_000);
        thresholds
    }

    /// One perf rule definition, the way the registry declares it.
    fn definition(number: u32) -> DetectionRule {
        let scope = if number == 5 {
            RuleExecutionScope::TransportSession
        } else {
            RuleExecutionScope::Flow
        };
        let required = match number {
            2 => vec![ObservationType::RttStatistics],
            5 => vec![
                ObservationType::TransportSummary,
                ObservationType::TcpBehaviour,
            ],
            _ => vec![ObservationType::TransportSummary],
        };
        let anomaly = match number {
            1 => AnomalyType::HighRetransmissionRate,
            2 => AnomalyType::HighRtt,
            3 => AnomalyType::LowThroughput,
            4 => AnomalyType::LongIdleInterval,
            _ => AnomalyType::TcpZeroWindow,
        };
        super::super::testing::rule(
            RuleGroup::Performance,
            number,
            anomaly,
            crate::anomaly::severity::Severity::Medium,
            scope,
            &required,
        )
    }

    /// Judges one perf rule over one direction's statistics.
    fn judged(
        number: u32,
        summary: &TransportFlowSummary,
        statistics: &RttStatistics,
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        let key = flow();
        let input = rtt(summary, statistics, &key);
        super::super::evaluate(&definition(number), &input, thresholds)
    }

    #[test]
    fn a_retransmission_share_over_the_threshold_is_reported() {
        let summary = TransportFlowSummary {
            data_segments: 100,
            payload_retransmissions: 12,
            forward_payload_bytes: 12_000,
            ..empty_summary()
        };
        let hits = judged(
            1,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .description
            .contains("12 of 100 eligible data segment"));
        assert!(hits[0].description.contains("12.0%"));
        assert!(matches!(
            hits[0].attributes.get("eligible_data_segments"),
            Some(AttributeValue::Count(100))
        ));
    }

    /// A derived metric is a claim about packets, so it cites the range it was
    /// computed over (§16.4's chain, PCAP-PLAN-001 §4-A3's M3 criterion).
    #[test]
    fn a_measured_rate_cites_the_frames_it_was_measured_over() {
        let summary = TransportFlowSummary {
            data_segments: 100,
            payload_retransmissions: 12,
            forward_payload_bytes: 12_000,
            first_packet: Some(4),
            last_packet: Some(97),
            ..empty_summary()
        };
        let hits = judged(
            1,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].evidence.len(), 1);
        assert_eq!(
            hits[0].evidence[0].frame_range(),
            Some((4, 97)),
            "the citation spans the direction's stamped frames"
        );
    }

    #[test]
    fn an_unstamped_direction_cites_no_frames_it_never_saw() {
        let summary = TransportFlowSummary {
            data_segments: 100,
            payload_retransmissions: 12,
            forward_payload_bytes: 12_000,
            ..empty_summary()
        };
        let hits = judged(
            1,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits.len(), 1, "the rate is still judged");
        assert!(
            hits[0].evidence.is_empty(),
            "a stampless capture names no frames, and the rule invents none"
        );
    }

    #[test]
    fn a_small_share_is_judged_and_found_normal() {
        let summary = TransportFlowSummary {
            data_segments: 100,
            payload_retransmissions: 2,
            forward_payload_bytes: 12_000,
            ..empty_summary()
        };
        assert!(judged(
            1,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds()
        )
        .is_empty());
    }

    #[test]
    fn an_empty_denominator_is_insufficient_data_not_a_zero_rate() {
        let summary = TransportFlowSummary {
            forward_payload_bytes: 12_000,
            ..empty_summary()
        };
        let hits = judged(
            1,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("denominator"));
    }

    #[test]
    fn a_payload_floor_below_the_sample_quality_minimum_is_stated() {
        let summary = TransportFlowSummary {
            data_segments: 10,
            payload_retransmissions: 9,
            forward_payload_bytes: 20,
            ..empty_summary()
        };
        let hits = judged(
            1,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("below the 64 byte floor"));
    }

    #[test]
    fn an_unconfigured_rate_threshold_is_insufficient_data() {
        let summary = TransportFlowSummary {
            data_segments: 100,
            payload_retransmissions: 90,
            forward_payload_bytes: 12_000,
            ..empty_summary()
        };
        let mut thresholds = perf_thresholds();
        thresholds.tcp.retransmission_rate_threshold = None;
        let hits = judged(1, &summary, &statistics(10, Some(10_000)), &thresholds);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }

    #[test]
    fn a_mean_round_trip_past_its_budget_names_its_sample_quality() {
        let summary = empty_summary();
        let hits = judged(
            2,
            &summary,
            &statistics(10, Some(300_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .description
            .contains("mean round trip over 10 sample(s) was 300ms"));
        assert!(hits[0]
            .description
            .contains("2 ambiguous sample(s) excluded"));
    }

    #[test]
    fn a_short_round_trip_is_judged_and_found_normal() {
        let hits = judged(
            2,
            &empty_summary(),
            &statistics(10, Some(50_000)),
            &perf_thresholds(),
        );
        assert!(hits.is_empty());
    }

    #[test]
    fn too_few_samples_to_judge_a_round_trip_is_said_so() {
        let hits = judged(
            2,
            &empty_summary(),
            &statistics(2, Some(300_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("below the 3 required"));
    }

    #[test]
    fn a_direction_with_no_round_trip_sample_cannot_be_judged() {
        let hits = judged(
            2,
            &empty_summary(),
            &statistics(0, None),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("no usable round-trip sample"));
    }

    #[test]
    fn a_payload_rate_under_the_floor_is_reported_as_unique_payload() {
        let summary = TransportFlowSummary {
            started_at_micros: Some(1_000_000),
            ended_at_micros: Some(11_000_000),
            forward_payload_bytes: 1_000,
            ..empty_summary()
        };
        let hits = judged(
            3,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits.len(), 1, "800 bit/s is under the 1000 bit/s floor");
        assert!(hits[0].description.contains("unique payload throughput"));
        assert!(hits[0]
            .description
            .contains("wire throughput is a different measure"));
        assert!(matches!(
            hits[0].attributes.get("throughput_bps"),
            Some(AttributeValue::Count(800))
        ));
    }

    #[test]
    fn a_healthy_throughput_is_judged_and_found_normal() {
        let summary = TransportFlowSummary {
            started_at_micros: Some(1_000_000),
            ended_at_micros: Some(2_000_000),
            forward_payload_bytes: 100_000,
            ..empty_summary()
        };
        assert!(judged(
            3,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds()
        )
        .is_empty());
    }

    #[test]
    fn a_direction_without_payload_has_no_throughput_to_measure() {
        let summary = TransportFlowSummary {
            started_at_micros: Some(1_000_000),
            ended_at_micros: Some(11_000_000),
            ..empty_summary()
        };
        let hits = judged(
            3,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("no payload"));
    }

    #[test]
    fn an_unbounded_observation_span_stops_a_rate_from_being_computed() {
        let summary = TransportFlowSummary {
            forward_payload_bytes: 1_000,
            ..empty_summary()
        };
        let hits = judged(
            3,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("the time it was observed for is unknown"));
    }

    #[test]
    fn a_long_silence_is_reported_as_an_observation() {
        let mut thresholds = perf_thresholds();
        thresholds.per_rule.insert(
            RuleId::new(RuleGroup::Performance, 4).expect("id"),
            RuleTuningSnapshot {
                threshold_ms: Some(30_000),
                ..RuleTuningSnapshot::default()
            },
        );
        let summary = TransportFlowSummary {
            started_at_micros: Some(0),
            ended_at_micros: Some(120_000_000),
            max_idle_micros: Some(45_000_000),
            max_idle_bounds: Some((11, 12)),
            forward_payload_bytes: 1_000,
            ..empty_summary()
        };
        let hits = judged(4, &summary, &statistics(10, Some(10_000)), &thresholds);
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .description
            .contains("longest silence between two consecutive observations was 45000ms"));
        assert!(hits[0]
            .description
            .contains("can be a keep-alive or ordinary business waiting"));
        assert_eq!(
            hits[0].evidence[0].frame_range(),
            Some((11, 12)),
            "the silence cites the two frames it falls between"
        );
    }

    #[test]
    fn a_silence_without_a_configured_length_is_not_judged() {
        let summary = TransportFlowSummary {
            max_idle_micros: Some(45_000_000),
            ..empty_summary()
        };
        let hits = judged(
            4,
            &summary,
            &statistics(10, Some(10_000)),
            &perf_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("threshold_ms is not configured"));
    }

    #[test]
    fn a_gap_that_never_reached_the_threshold_is_found_normal() {
        let mut thresholds = perf_thresholds();
        thresholds.per_rule.insert(
            RuleId::new(RuleGroup::Performance, 4).expect("id"),
            RuleTuningSnapshot {
                threshold_ms: Some(30_000),
                ..RuleTuningSnapshot::default()
            },
        );
        let summary = TransportFlowSummary {
            max_idle_micros: Some(5_000_000),
            ..empty_summary()
        };
        assert!(judged(4, &summary, &statistics(10, Some(10_000)), &thresholds).is_empty());
    }

    #[test]
    fn a_persistent_zero_window_is_ranked_above_a_single_advertisement() {
        let summary = TransportFlowSummary {
            zero_window_runs: 2,
            zero_window_micros: 5_000_000,
            outcome: ConnectOutcome::Established {
                duration_micros: Some(10_000),
            },
            ..empty_summary()
        };
        let facts = vec![
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(7),
                consecutive: 3,
                duration_micros: Some(2_400_000),
            },
            TcpBehaviourFact::ZeroWindow {
                packet_number: Some(21),
                consecutive: 1,
                duration_micros: Some(400_000),
            },
        ];
        let key = flow();
        let input = transport(&summary, &facts, &key);
        let hits = super::super::evaluate(&definition(5), &input, &perf_thresholds());
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("no space for 2400ms"));
        assert_eq!(hits[0].evidence.len(), 1, "first and last advertisement");
    }

    #[test]
    fn a_short_zero_window_is_judged_and_left_to_the_behaviour_rule() {
        let summary = TransportFlowSummary {
            zero_window_runs: 1,
            zero_window_micros: 200_000,
            ..empty_summary()
        };
        let facts = vec![TcpBehaviourFact::ZeroWindow {
            packet_number: Some(7),
            consecutive: 1,
            duration_micros: Some(200_000),
        }];
        let key = flow();
        let input = transport(&summary, &facts, &key);
        let hits = super::super::evaluate(&definition(5), &input, &perf_thresholds());
        assert!(
            hits.is_empty(),
            "200ms is under the 1000ms persistence line"
        );
    }

    #[test]
    fn a_flow_without_a_zero_window_needs_no_persistence_judgement() {
        let summary = empty_summary();
        let key = flow();
        let input = transport(&summary, &[], &key);
        assert!(super::super::evaluate(&definition(5), &input, &perf_thresholds()).is_empty());
    }

    #[test]
    fn a_run_that_never_closed_has_no_duration_to_judge() {
        let summary = TransportFlowSummary {
            zero_window_runs: 1,
            ..empty_summary()
        };
        let facts = vec![TcpBehaviourFact::ZeroWindow {
            packet_number: None,
            consecutive: 4,
            duration_micros: None,
        }];
        let key = flow();
        let input = transport(&summary, &facts, &key);
        let hits = super::super::evaluate(&definition(5), &input, &perf_thresholds());
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("never measured"));
    }
}
