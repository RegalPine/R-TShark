//! DNS transaction rules (PCAP-SD-005 §8, `PCAP-RULE-DNS-001~006`).
//!
//! The facts come from A2's correlation table: one `DnsExchange` already states
//! whether an answer arrived, which response code it carried, how long the round
//! trip took and whether the query looked like a retry. These predicates read
//! that record and a threshold; nothing here re-parses a DNS message, because
//! §6.2 makes the exchange engine the only place correlation is decided.
//!
//! Two of §8's cautions shape the whole file. An unanswered query is only a
//! timeout when the observation actually reached the budget, and a capture that
//! stopped early is reported as unfinished instead (§8.1). A response code is a
//! protocol fact, never a verdict about the authority behind it (§8.2, §8.3).
use super::support::millis_text;
use super::support::Judge;
use crate::anomaly::finding::{AnomalyAttributes, AttributeValue, RuleHit};
use crate::anomaly::rule::{DetectionRule, RuleInput};
use crate::anomaly::rules::DetectionThresholds;
use crate::anomaly::timeout::{TimeoutDetector, TimeoutKind};
use crate::exchange::dns::DnsExchange;
use crate::exchange::dns::DnsRetryClassification;
use crate::exchange::model::ExchangeQuality;

/// The response codes the three rcode rules name (§8.2~§8.4).
const NXDOMAIN: u8 = 3;
const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;

/// Judges one DNS rule against one reconstructed transaction.
pub(super) fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let RuleInput::Dns { exchange, .. } = input else {
        return;
    };
    let judge = Judge::new(rule, input, thresholds);
    match rule.rule_id.number().unwrap_or_default() {
        1 => query_timeout(&judge, exchange, thresholds, out),
        2 => response_code(&judge, exchange, out, NXDOMAIN, "NXDOMAIN", "the name was answered as not existing, which is a protocol fact; whether it is a problem depends on what the client was trying to reach"),
        3 => response_code(&judge, exchange, out, SERVFAIL, "SERVFAIL", "the server reported a serving failure; it is not by itself proof that the authoritative service is unavailable"),
        4 => response_code(&judge, exchange, out, REFUSED, "REFUSED", "the server declined to process the query; the reason is not in the response"),
        5 => retry(&judge, exchange, thresholds, out),
        6 => slow_response(&judge, exchange, thresholds, out),
        // The registry freezes six DNS rules; any other number judges nothing.
        _ => {}
    }
}

/// Whether this transaction has an answer to read. An exchange in `Pending` or
/// `Incomplete` state without a response frame never does.
fn is_answered(exchange: &DnsExchange) -> bool {
    exchange.response_packet.is_some()
}

/// The two frames §8 asks a DNS finding to cite: the query and, when there is
/// one, the answer.
fn frames(
    judge: &Judge<'_>,
    exchange: &DnsExchange,
) -> Vec<crate::evidence::reference::EvidenceRef> {
    let mut packets = vec![exchange.query_packet];
    if let Some(response) = exchange.response_packet {
        if response != exchange.query_packet {
            packets.push(response);
        }
    }
    judge.ends(&packets)
}

/// The transaction identity §8.1 asks the finding to carry, so a reader can
/// re-find the query without re-correlating it.
fn identity(attributes: &mut AnomalyAttributes, exchange: &DnsExchange) {
    attributes.code(
        "transaction_id",
        u32::from(exchange.correlation_key.transaction_id),
    );
    if let Some(name) = &exchange.correlation_key.query_name {
        attributes.insert("query_name", AttributeValue::Text(name.clone()));
    }
    if let Some(kind) = exchange.correlation_key.query_type {
        attributes.code("query_type", u32::from(kind));
    }
}

/// §8.1: a query with no matching response inside the configured window, stated
/// as unfinished whenever the window itself did not reach the budget.
fn query_timeout(
    judge: &Judge<'_>,
    exchange: &DnsExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    if is_answered(exchange) {
        return;
    }
    let Some(budget) = thresholds.timeout_ms_for(TimeoutKind::Dns, judge.rule_id()) else {
        out.push(judge.insufficient(
            "no dns timeout budget is configured, so the observation window that would bound the query is undefined",
        ));
        return;
    };
    let elapsed = judge.window().elapsed_since(exchange.started_at);
    if elapsed.is_none() {
        out.push(judge.insufficient(
            "neither the query nor the end of the observation carried a usable timestamp, so the wait cannot be measured",
        ));
        return;
    }
    let verdict = TimeoutDetector::from_millis(budget).evaluate(elapsed, TimeoutKind::Dns);
    let mut attributes = AnomalyAttributes::new();
    identity(&mut attributes, exchange);
    if let Some(elapsed) = elapsed {
        attributes.micros("elapsed_micros", elapsed as u64);
    }
    attributes.micros("budget_micros", budget * 1_000);
    if judge.below_minimum(1) {
        return;
    }
    let hit = if verdict.timed_out {
        // The observation itself ran past the budget, so an early end cannot
        // undo the measurement; a capture-quality limit is still stated.
        if exchange.quality == ExchangeQuality::IncompleteCapture {
            judge
                .partial(
                    format!(
                        "the query was still unanswered after {} against a {} budget",
                        millis_text(elapsed.unwrap_or_default()),
                        millis_text(budget as i64 * 1_000)
                    ),
                    "the capture does not contain the whole interaction, so the answer may exist outside it",
                )
                // §16.5: the same incompleteness is not only a limit of this
                // finding, it is a record weighing against reading the silence
                // as a server that never answered.
                .with_counter_evidence(judge.capture_gap())
        } else {
            judge.hit(format!(
                "the query was still unanswered after {} against a {} budget",
                millis_text(elapsed.unwrap_or_default()),
                millis_text(budget as i64 * 1_000)
            ))
        }
    } else {
        // §8.1: an observation that stopped before the budget expired marks
        // the transaction incomplete, never timed out.
        judge.partial(
            format!(
                "no response was matched within {} of observation, shorter than the {} budget, so the transaction is unfinished rather than timed out",
                millis_text(elapsed.unwrap_or_default()),
                millis_text(budget as i64 * 1_000)
            ),
            if judge.window().truncated {
                "the capture ended early, so a later answer cannot be excluded"
            } else {
                "the observation never reached the timeout budget"
            },
        )
        // The wait was cut short by the end of the records, which §16.5 counts
        // as counter-evidence against the timeout reading the budget would
        // otherwise invite.
        .with_counter_evidence(judge.capture_gap())
    };
    out.push(hit.evidence(frames(judge, exchange)).attributes(attributes));
}

/// §8.2~§8.4: one response code, reported as the protocol fact it is with the
/// caution that code's own section states.
fn response_code(
    judge: &Judge<'_>,
    exchange: &DnsExchange,
    out: &mut Vec<RuleHit>,
    want: u8,
    label: &str,
    caution: &str,
) {
    if !is_answered(exchange) {
        // There is no answer to read a code from: the transaction's own
        // silence is §8.1's subject, not a claim that this code was absent.
        out.push(
            judge.insufficient(
                "no response was matched to the query, so its response code is unknown",
            ),
        );
        return;
    }
    if exchange.response_code != Some(want) || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    identity(&mut attributes, exchange);
    attributes.code("response_code", u32::from(want));
    if let Some(rtt) = exchange.rtt_micros {
        attributes.micros("rtt_micros", rtt as u64);
    }
    let name = exchange
        .correlation_key
        .query_name
        .as_deref()
        .unwrap_or("(name not parsed)");
    out.push(
        judge
            .hit(format!("the response to {name} carried {label}; {caution}"))
            .evidence(frames(judge, exchange))
            .attributes(attributes),
    );
}

/// §8.5: the same query observed again. A confirmed repeat and a merely
/// likely one are different claims, so they carry different qualities.
fn retry(
    judge: &Judge<'_>,
    exchange: &DnsExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    if !thresholds.dns.enable_retry_detection {
        out.push(
            judge.insufficient(
                "dns.enable_retry_detection is off, so repeated queries are not judged",
            ),
        );
        return;
    }
    let (description, confirmed) = match exchange.retry_classification {
        DnsRetryClassification::ConfirmedRetry => (
            "the same query was observed again and the engine marked it as a retransmission".to_string(),
            true,
        ),
        DnsRetryClassification::PossibleRetry => (
            "the same correlation key was queried more than once inside the retry interpretation, which is likely a client retry"
                .to_string(),
            false,
        ),
        // One query, or queries far enough apart to be separate lookups: both
        // are judged and neither is a retry.
        DnsRetryClassification::IndependentQuery | DnsRetryClassification::Unknown => return,
    };
    if judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    identity(&mut attributes, exchange);
    attributes.insert(
        "retry_classification",
        AttributeValue::Text(exchange.retry_classification.to_string()),
    );
    let hit = if confirmed {
        judge.hit(description)
    } else {
        judge.partial(
            description,
            "the repeat was matched by correlation key only, so a retry is inferred and not confirmed",
        )
    };
    out.push(hit.evidence(frames(judge, exchange)).attributes(attributes));
}

/// §8.6: an answer that took longer than the budget. The measured round trip
/// is compared directly, and a single slow lookup is kept apart from a
/// long-term resolver problem.
fn slow_response(
    judge: &Judge<'_>,
    exchange: &DnsExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(budget) = thresholds.dns.slow_response_threshold_ms else {
        out.push(judge.insufficient(
            "dns.slow_response_threshold_ms is not configured, so no round trip qualifies as slow",
        ));
        return;
    };
    if !is_answered(exchange) {
        // No answer, therefore no round trip: the wait belongs to §8.1.
        return;
    }
    let Some(rtt) = exchange.rtt_micros else {
        out.push(judge.insufficient(
            "the transaction carried no usable pair of timestamps, so its round trip was never measured",
        ));
        return;
    };
    if rtt < budget as i64 * 1_000 || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    identity(&mut attributes, exchange);
    attributes.micros("rtt_micros", rtt as u64);
    attributes.micros("threshold_micros", budget * 1_000);
    attributes.count("samples", 1);
    out.push(
        judge
            .hit(format!(
                "the response took {rtt} against a {budget} budget; this one lookup was slow and does not by itself describe resolver performance over time",
                rtt = millis_text(rtt),
                budget = millis_text(budget as i64 * 1_000)
            ))
            .evidence(frames(judge, exchange))
            .attributes(attributes),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::category::AnomalyType;
    use crate::anomaly::counter_evidence::CounterEvidenceImpact;
    use crate::anomaly::finding::FindingQuality;
    use crate::anomaly::rule::{ObservationType, RuleExecutionScope, RuleGroup};
    use crate::anomaly::rules::testing::{exchange, window};
    use crate::anomaly::severity::Severity;
    use crate::exchange::dns::DnsCorrelationKey;
    use crate::exchange::model::ExchangeState;
    use std::net::IpAddr;

    /// The transaction under test, as few fields as a rule can tell apart.
    fn transaction(
        state: ExchangeState,
        quality: ExchangeQuality,
        response_code: Option<u8>,
        response_packet: Option<u64>,
        rtt_micros: Option<i64>,
        retry: DnsRetryClassification,
    ) -> DnsExchange {
        DnsExchange {
            exchange_id: exchange(1),
            correlation_key: DnsCorrelationKey {
                src: "10.0.0.1".parse::<IpAddr>().expect("ip"),
                dst: "10.0.0.2".parse::<IpAddr>().expect("ip"),
                sport: 5000,
                dport: 53,
                transaction_id: 6_707,
                query_name: Some("example.com".into()),
                query_type: Some(1),
            },
            response_code,
            state,
            quality,
            started_at: super::super::testing::at(10),
            completed_at: super::super::testing::at(11),
            rtt_micros,
            query_packet: 4,
            response_packet,
            retry_classification: retry,
        }
    }

    fn judged(
        number: u32,
        anomaly: AnomalyType,
        subject: &DnsExchange,
        truncated: bool,
    ) -> Vec<RuleHit> {
        judged_with(
            number,
            anomaly,
            subject,
            truncated,
            &DetectionThresholds::default(),
        )
    }

    fn judged_with(
        number: u32,
        anomaly: AnomalyType,
        subject: &DnsExchange,
        truncated: bool,
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        let rule = super::super::testing::rule(
            RuleGroup::Dns,
            number,
            anomaly,
            Severity::Medium,
            RuleExecutionScope::ProtocolExchange,
            &[ObservationType::DnsExchange],
        );
        let input = RuleInput::Dns {
            capture_id: "a.pcap",
            exchange: subject,
            window: window(100, truncated),
        };
        super::super::evaluate(&rule, &input, thresholds)
    }

    fn dns_thresholds() -> DetectionThresholds {
        let mut thresholds = DetectionThresholds::new();
        thresholds.dns.udp_timeout_ms = Some(5_000);
        thresholds.dns.slow_response_threshold_ms = Some(200);
        thresholds.dns.enable_retry_detection = true;
        thresholds
    }

    #[test]
    fn a_query_answered_long_after_the_budget_is_a_timeout() {
        // The observation reached 100s while the query started at 10s.
        let subject = transaction(
            ExchangeState::Incomplete,
            ExchangeQuality::IncompleteCapture,
            None,
            None,
            None,
            DnsRetryClassification::Unknown,
        );
        let hits = judged_with(
            1,
            AnomalyType::DnsTimeout,
            &subject,
            false,
            &dns_thresholds(),
        );
        assert_eq!(hits.len(), 1, "one aggregated timeout finding");
        assert_eq!(hits[0].anomaly_type, AnomalyType::DnsTimeout);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0].description.contains("unanswered after 90000ms"));
        assert_eq!(hits[0].evidence.len(), 1, "only the query is citable");
        // §16.5: the incompleteness that makes this a partial finding is also
        // a record weighing against reading the silence as a dead server.
        assert_eq!(hits[0].counter_evidence.len(), 1);
        assert_eq!(
            hits[0].counter_evidence[0].impact,
            CounterEvidenceImpact::CaptureGapInWindow
        );
        assert!(
            !hits[0].counter_evidence[0].is_traceable(),
            "the answer that may exist outside the capture has no frame in it"
        );
    }

    /// §8.1 read with §16.5: a wait the records cut short is an unfinished
    /// transaction, and the end of the records is stated as counter-evidence
    /// against the timeout reading the budget would otherwise invite.
    #[test]
    fn a_wait_the_observation_stopped_on_records_the_gap_not_a_timeout() {
        let subject = transaction(
            ExchangeState::Incomplete,
            ExchangeQuality::Complete,
            None,
            None,
            None,
            DnsRetryClassification::Unknown,
        );
        let mut thresholds = dns_thresholds();
        // A budget the 90s of observation never reached.
        thresholds.dns.udp_timeout_ms = Some(120_000);
        let hits = judged_with(1, AnomalyType::DnsTimeout, &subject, true, &thresholds);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(
            hits[0]
                .description
                .contains("unfinished rather than timed out"),
            "the finding names the wait what the records show: {}",
            hits[0].description
        );
        assert_eq!(hits[0].counter_evidence.len(), 1);
        let record = &hits[0].counter_evidence[0];
        assert_eq!(record.impact, CounterEvidenceImpact::CaptureGapInWindow);
        assert!(
            record
                .description
                .to_uppercase()
                .contains(AnomalyType::DnsTimeout.as_str()),
            "the record names the conclusion it weighs on: {record:?}"
        );
    }

    #[test]
    fn a_completed_transaction_is_not_a_timeout() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(0),
            Some(9),
            Some(1_000),
            DnsRetryClassification::Unknown,
        );
        assert!(judged(1, AnomalyType::DnsTimeout, &subject, false).is_empty());
    }

    #[test]
    fn an_unconfigured_budget_is_insufficient_data_not_a_clean_query() {
        let subject = transaction(
            ExchangeState::Pending,
            ExchangeQuality::Complete,
            None,
            None,
            None,
            DnsRetryClassification::Unknown,
        );
        let hits = judged(1, AnomalyType::DnsTimeout, &subject, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("no dns timeout budget is configured"));
    }

    #[test]
    fn a_window_shorter_than_the_budget_marks_the_query_unfinished() {
        let mut thresholds = dns_thresholds();
        thresholds.dns.udp_timeout_ms = Some(500_000);
        let subject = transaction(
            ExchangeState::Pending,
            ExchangeQuality::Complete,
            None,
            None,
            None,
            DnsRetryClassification::Unknown,
        );
        let hits = judged_with(1, AnomalyType::DnsTimeout, &subject, true, &thresholds);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("unfinished rather than timed out"));
        assert!(hits[0]
            .description
            .contains("shorter than the 500000ms budget"));
    }

    #[test]
    fn each_answered_code_is_reported_by_its_own_rule() {
        for (number, anomaly, code, label) in [
            (2, AnomalyType::DnsNxDomain, 3, "NXDOMAIN"),
            (3, AnomalyType::DnsServFail, 2, "SERVFAIL"),
            (4, AnomalyType::DnsRefused, 5, "REFUSED"),
        ] {
            let subject = transaction(
                ExchangeState::Completed,
                ExchangeQuality::Complete,
                Some(code),
                Some(9),
                Some(1_000),
                DnsRetryClassification::Unknown,
            );
            let hits = judged(number, anomaly, &subject, false);
            assert_eq!(hits.len(), 1, "{label} is reported");
            assert!(hits[0].description.contains(label));
            assert_eq!(hits[0].evidence.len(), 1, "query and answer span one frame");
        }
    }

    #[test]
    fn a_noerror_answer_satisfies_every_code_rule() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(0),
            Some(9),
            Some(1_000),
            DnsRetryClassification::Unknown,
        );
        for number in 2..=4 {
            assert!(judged(number, AnomalyType::DnsNxDomain, &subject, false).is_empty());
        }
    }

    #[test]
    fn an_unanswered_query_leaves_the_code_rules_unable_to_judge() {
        let subject = transaction(
            ExchangeState::Pending,
            ExchangeQuality::Complete,
            None,
            None,
            None,
            DnsRetryClassification::Unknown,
        );
        for number in 2..=4 {
            let hits = judged(number, AnomalyType::DnsNxDomain, &subject, false);
            assert_eq!(hits.len(), 1, "rule {number} records the gap");
            assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        }
    }

    #[test]
    fn nxdomain_states_the_protocol_fact_without_a_verdict_about_intent() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(3),
            Some(9),
            Some(1_000),
            DnsRetryClassification::Unknown,
        );
        let hits = judged(2, AnomalyType::DnsNxDomain, &subject, false);
        assert!(hits[0]
            .description
            .contains("whether it is a problem depends on what the client was trying to reach"));
        assert!(hits[0].description.contains("example.com"));
    }

    #[test]
    fn a_confirmed_retry_is_reported_whole_and_a_possible_one_as_partial() {
        let confirmed = transaction(
            ExchangeState::Pending,
            ExchangeQuality::Complete,
            None,
            None,
            None,
            DnsRetryClassification::ConfirmedRetry,
        );
        let hits = judged_with(
            5,
            AnomalyType::DnsRetry,
            &confirmed,
            false,
            &dns_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::Complete);

        let possible = DnsExchange {
            retry_classification: DnsRetryClassification::PossibleRetry,
            ..confirmed
        };
        let hits = judged_with(
            5,
            AnomalyType::DnsRetry,
            &possible,
            false,
            &dns_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0].description.contains("likely a client retry"));
    }

    #[test]
    fn a_single_query_and_a_disabled_knob_are_not_retries() {
        let single = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(0),
            Some(9),
            Some(1_000),
            DnsRetryClassification::IndependentQuery,
        );
        assert!(
            judged_with(5, AnomalyType::DnsRetry, &single, false, &dns_thresholds()).is_empty()
        );

        let mut thresholds = dns_thresholds();
        thresholds.dns.enable_retry_detection = false;
        let repeat = transaction(
            ExchangeState::Pending,
            ExchangeQuality::Complete,
            None,
            None,
            None,
            DnsRetryClassification::ConfirmedRetry,
        );
        let hits = judged_with(5, AnomalyType::DnsRetry, &repeat, false, &thresholds);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("enable_retry_detection is off"));
    }

    #[test]
    fn a_slow_answer_keeps_its_measurement_and_its_caution() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(0),
            Some(9),
            Some(400_000),
            DnsRetryClassification::Unknown,
        );
        let hits = judged_with(
            6,
            AnomalyType::DnsSlowResponse,
            &subject,
            false,
            &dns_thresholds(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("400ms against a 200ms budget"));
        assert!(hits[0]
            .description
            .contains("does not by itself describe resolver performance over time"));
        assert!(matches!(
            hits[0].attributes.get("rtt_micros"),
            Some(AttributeValue::Micros(400_000))
        ));
    }

    #[test]
    fn a_fast_answer_is_judged_and_found_normal() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(0),
            Some(9),
            Some(50_000),
            DnsRetryClassification::Unknown,
        );
        let hits = judged_with(
            6,
            AnomalyType::DnsSlowResponse,
            &subject,
            false,
            &dns_thresholds(),
        );
        assert!(hits.is_empty(), "a measured fast answer is a judgement");
    }

    #[test]
    fn a_missing_threshold_is_insufficient_even_for_a_fast_answer() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Complete,
            Some(0),
            Some(9),
            Some(50_000),
            DnsRetryClassification::Unknown,
        );
        let hits = judged(6, AnomalyType::DnsSlowResponse, &subject, false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }

    #[test]
    fn a_transaction_without_a_measured_round_trip_cannot_be_called_slow() {
        let subject = transaction(
            ExchangeState::Completed,
            ExchangeQuality::Partial,
            Some(0),
            Some(9),
            None,
            DnsRetryClassification::Unknown,
        );
        let hits = judged_with(
            6,
            AnomalyType::DnsSlowResponse,
            &subject,
            false,
            &dns_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("never measured"));
    }
}
