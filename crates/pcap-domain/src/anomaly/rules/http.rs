//! HTTP request/response rules (PCAP-SD-005 §10, `PCAP-RULE-HTTP-001~006`).
//!
//! A2's conversation table states what was paired: a request, an optional
//! response status, the stamps around them and, when it could not pair
//! anything, which failure reading applies. These predicates judge exactly
//! those facts and nothing more, which is why two of them stay deliberately
//! modest about what they can claim.
//!
//! §10.1 lists explanations a request timeout must first rule out, §10.3
//! forbids reading an unpaired response as server misbehaviour, §10.4 and
//! §10.5 keep an error status from escalating by itself, and §10.6 warns that
//! a response start is a time-to-first-byte and not a completed interaction.
use super::support::millis_text;
use super::support::Judge;
use crate::anomaly::finding::{AnomalyAttributes, AttributeValue, RuleHit};
use crate::anomaly::rule::{DetectionRule, RuleInput};
use crate::anomaly::rules::DetectionThresholds;
use crate::anomaly::timeout::{TimeoutDetector, TimeoutKind};
use crate::exchange::http::{HttpExchange, HttpExchangeFailureType};

/// Judges one HTTP rule against one reconstructed exchange.
pub(super) fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let RuleInput::Http { exchange, .. } = input else {
        return;
    };
    let judge = Judge::new(rule, input, thresholds);
    match rule.rule_id.number().unwrap_or_default() {
        1 => request_timeout(&judge, exchange, thresholds, out),
        2 => response_incomplete(&judge, exchange, out),
        3 => unmatched_response(&judge, exchange, out),
        4 => status_class(&judge, exchange, out, 4, "4xx", thresholds.http.report_4xx, "the client sent something the server would not serve; whether that is a fault depends on the client's intent (§10.4)"),
        5 => status_class(&judge, exchange, out, 5, "5xx", thresholds.http.report_5xx, "the server returned an error, which is a fact about its response and not a determined root cause (§10.5)"),
        6 => slow_response(&judge, exchange, thresholds, out),
        // The registry freezes six HTTP rules; any other number judges nothing.
        _ => {}
    }
}

/// Whether the exchange has an answer at all.
fn answered(exchange: &HttpExchange) -> bool {
    exchange.status_code.is_some()
}

/// The target and method §10.5 asks an HTTP finding to keep, so the reader can
/// find the request again.
fn request_identity(attributes: &mut AnomalyAttributes, exchange: &HttpExchange) {
    if let Some(method) = &exchange.method {
        attributes.insert("method", AttributeValue::Text(method.clone()));
    }
    if let Some(uri) = &exchange.request_uri {
        attributes.insert("request_uri", AttributeValue::Text(uri.clone()));
    }
    if let Some(host) = &exchange.host {
        attributes.insert("host", AttributeValue::Text(host.clone()));
    }
}

/// A description of the request, for findings that may lack one of its parts.
fn target(exchange: &HttpExchange) -> String {
    match (&exchange.method, &exchange.request_uri) {
        (Some(method), Some(uri)) => format!("{method} {uri}"),
        (Some(method), None) => format!("{method} (target not parsed)"),
        _ => "the request".to_string(),
    }
}

/// §10.1: a whole request with no response inside the budget, after the
/// explanations §10.1 requires ruling out have been checked.
fn request_timeout(
    judge: &Judge<'_>,
    exchange: &HttpExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    if answered(exchange) || exchange.method.is_none() {
        // Either a response arrived, or there is no request to time out: an
        // unpaired response is §10.3's subject.
        return;
    }
    // §10.1: a stronger explanation for the missing response means this rule
    // did not judge a timeout at all.
    let excluded = match exchange.failure_type {
        Some(HttpExchangeFailureType::CaptureIncomplete) => Some(
            "the exchange was dropped by the bounded pending limit, so the response was not observable",
        ),
        Some(HttpExchangeFailureType::RequestIncomplete) => Some(
            "the request itself was not parsed as complete, so nothing was waiting for an answer",
        ),
        Some(HttpExchangeFailureType::ConnectionReset) => Some(
            "the connection was reset before an answer, which is the stronger explanation §10.1 asks to exclude",
        ),
        Some(HttpExchangeFailureType::ProtocolMalformed) => Some(
            "the conversation was malformed at the HTTP layer, so the request may never have been valid",
        ),
        _ if judge.window().truncated => Some(
            "the capture or the read stopped before the response budget could elapse",
        ),
        _ => None,
    };
    if let Some(reason) = excluded {
        out.push(judge.insufficient(reason));
        return;
    }
    let Some(budget) = thresholds.timeout_ms_for(TimeoutKind::Http, judge.rule_id()) else {
        out.push(judge.insufficient(
            "http.response_timeout_ms is not configured, so no observation window bounds the request",
        ));
        return;
    };
    let elapsed = judge.window().elapsed_since(exchange.started_at);
    if elapsed.is_none() {
        out.push(judge.insufficient(
            "the request carries no stamp comparable to the end of observation, so the wait is unmeasurable",
        ));
        return;
    }
    let verdict = TimeoutDetector::from_millis(budget).evaluate(elapsed, TimeoutKind::Http);
    if !verdict.timed_out || judge.below_minimum(1) {
        // The measured wait stayed inside the budget: judged, nothing found.
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    request_identity(&mut attributes, exchange);
    attributes.micros("elapsed_micros", elapsed.unwrap_or_default() as u64);
    attributes.micros("budget_micros", budget * 1_000);
    out.push(
        judge
            .hit(format!(
                "{} received no response after {waited}, past its {budget} budget; the finding states that this capture recorded no answer",
                target(exchange),
                waited = millis_text(elapsed.unwrap_or_default()),
                budget = millis_text(budget as i64 * 1_000)
            ))
            .evidence(judge.frame(exchange.request_packet))
            .attributes(attributes),
    );
}

/// §10.2: a response that began and never reached an observable end.
fn response_incomplete(judge: &Judge<'_>, exchange: &HttpExchange, out: &mut Vec<RuleHit>) {
    if !answered(exchange) || exchange.method.is_none() {
        // No response started, so there is no unfinished response to report;
        // an unpaired response is §10.3's subject.
        return;
    }
    let stated = match exchange.failure_type {
        Some(HttpExchangeFailureType::ResponseIncomplete) => {
            Some("the response was dissected as ending before its message did")
        }
        Some(HttpExchangeFailureType::ConnectionReset) => {
            Some("the connection was reset while the response was still arriving")
        }
        Some(HttpExchangeFailureType::ProtocolMalformed) => {
            Some("the response could not be parsed past its start")
        }
        _ => None,
    };
    let Some(reason) = stated else {
        // The observation layer carries no statement about whether the
        // response message finished: A2 parses the status line and headers
        // only. §10.2 therefore cannot be judged, and says so rather than
        // reporting every response as complete (PCAP-PLAN-001 §11 gap G-01).
        out.push(judge.insufficient(
            "the observation records the response start but no evidence that its message ended, so §10.2 cannot be judged",
        ));
        return;
    };
    if judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    request_identity(&mut attributes, exchange);
    if let Some(status) = exchange.status_code {
        attributes.code("status_code", u32::from(status));
    }
    if let Some(duration) = exchange.duration_micros {
        attributes.micros("duration_micros", duration as u64);
    }
    let mut hit = judge.partial(
        format!(
            "the response to {} began and did not finish: {reason}",
            target(exchange)
        ),
        "the response's own message boundary was never observed, so how much of it arrived is unknown",
    );
    if judge.window().truncated {
        // §16.5: when the records stop, the missing tail of the response may
        // simply lie past them. The finding that the captured response did not
        // finish stays; the record says what limits reading it as a broken
        // transfer.
        hit.add_counter_evidence(judge.capture_gap());
    }
    out.push(
        hit.evidence(
            judge.ends(
                &[
                    exchange.request_packet,
                    exchange.response_packet.unwrap_or_default(),
                ]
                .into_iter()
                .filter(|packet| *packet > 0)
                .collect::<Vec<_>>(),
            ),
        )
        .attributes(attributes),
    );
}

/// §10.3: a response with no request that can be paired to it.
fn unmatched_response(judge: &Judge<'_>, exchange: &HttpExchange, out: &mut Vec<RuleHit>) {
    if answered(exchange) && exchange.method.is_none() {
        if judge.below_minimum(1) {
            return;
        }
        let mut attributes = AnomalyAttributes::new();
        if let Some(status) = exchange.status_code {
            attributes.code("status_code", u32::from(status));
        }
        if let Some(host) = &exchange.host {
            attributes.insert("host", AttributeValue::Text(host.clone()));
        }
        attributes.insert(
            "explanation",
            AttributeValue::Text(
                "mid-capture start, uncaptured request, parse failure or correlation ambiguity"
                    .into(),
            ),
        );
        // §10.3 lists several harmless readings of the same shape, so the
        // finding holds while stating that it cannot separate them.
        out.push(
            judge
                .partial(
                    format!(
                        "a response with status {} was recorded with no request that can be paired to it; this does not show server misbehaviour",
                        exchange.status_code.unwrap_or_default()
                    ),
                    "a capture that began mid-conversation, an uncaptured request and a parse failure all look the same here",
                )
                .evidence(judge.frame(exchange.response_packet.unwrap_or_default()))
                .attributes(attributes),
        );
        return;
    }
    if answered(exchange) {
        // The response has its request: §10.3 is judged and does not apply.
        return;
    }
    out.push(judge.insufficient(
        "no response was recorded, so there was nothing whose pairing could be checked",
    ));
}

/// §10.4 and §10.5: one status class, reported only when configuration asks
/// for it and never escalated by the status alone.
fn status_class(
    judge: &Judge<'_>,
    exchange: &HttpExchange,
    out: &mut Vec<RuleHit>,
    class: u16,
    label: &str,
    enabled: bool,
    caution: &str,
) {
    if !answered(exchange) {
        // No status was observed, so this class was not returned; the missing
        // answer belongs to §10.1.
        return;
    }
    let Some(status) = exchange.status_code else {
        return;
    };
    if status / 100 != class {
        // The status was read and is of another class: judged, nothing found.
        return;
    }
    if !enabled {
        out.push(judge.insufficient(format!(
            "http.report_{class}xx is off, so {label} responses are not turned into findings"
        )));
        return;
    }
    if judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    request_identity(&mut attributes, exchange);
    attributes.code("status_code", u32::from(status));
    if let Some(duration) = exchange.duration_micros {
        attributes.micros("duration_micros", duration as u64);
    }
    out.push(
        judge
            .hit(format!(
                "{} returned {label} status {status}; {caution}",
                target(exchange)
            ))
            .evidence(
                judge.ends(
                    &[
                        exchange.request_packet,
                        exchange.response_packet.unwrap_or_default(),
                    ]
                    .into_iter()
                    .filter(|packet| *packet > 0)
                    .collect::<Vec<_>>(),
                ),
            )
            .attributes(attributes),
    );
}

/// §10.6: a request-to-response gap longer than the budget, stated as the
/// partial measurement of the interaction that it is.
fn slow_response(
    judge: &Judge<'_>,
    exchange: &HttpExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let Some(budget) = thresholds.http.slow_response_threshold_ms else {
        out.push(judge.insufficient(
            "http.slow_response_threshold_ms is not configured, so no duration qualifies as slow",
        ));
        return;
    };
    if !answered(exchange) || exchange.method.is_none() {
        // There is no completed request-response pair to time.
        return;
    }
    let Some(duration) = exchange.duration_micros else {
        out.push(judge.insufficient(
            "the request and its response carry no comparable pair of stamps, so the interaction was never timed",
        ));
        return;
    };
    if duration < budget as i64 * 1_000 || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    request_identity(&mut attributes, exchange);
    if let Some(status) = exchange.status_code {
        attributes.code("status_code", u32::from(status));
    }
    attributes.micros("duration_micros", duration as u64);
    attributes.micros("threshold_micros", budget * 1_000);
    // §10.6: only the response's arrival was timestamped, so what is measured
    // is the time to the first bytes of the answer, not its full completion.
    out.push(
        judge
            .partial(
                format!(
                    "{} waited {waited} for its response against a {budget} budget; this is the time to the response being seen, not to it being finished",
                    target(exchange),
                    waited = millis_text(duration),
                    budget = millis_text(budget as i64 * 1_000)
                ),
                "the observation records when the response appeared and not when it ended, so §10.6's completion time is unavailable",
            )
            .evidence(judge.ends(
                &[exchange.request_packet, exchange.response_packet.unwrap_or_default()]
                    .into_iter()
                    .filter(|packet| *packet > 0)
                    .collect::<Vec<_>>(),
            ))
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
    use crate::anomaly::rules::testing::{at, exchange, window};
    use crate::anomaly::severity::Severity;
    use crate::exchange::model::{ExchangeQuality, ExchangeState};
    use std::net::IpAddr;

    /// A paired GET that answered 200 in 40ms, the shape most tests edit.
    fn paired() -> HttpExchange {
        HttpExchange {
            exchange_id: exchange(1),
            flow_key: (
                "10.0.0.1".parse::<IpAddr>().expect("ip"),
                "10.0.0.2".parse::<IpAddr>().expect("ip"),
                5000,
                80,
            ),
            method: Some("GET".into()),
            request_uri: Some("/index.html".into()),
            status_code: Some(200),
            host: Some("example.com".into()),
            state: ExchangeState::Completed,
            quality: ExchangeQuality::Complete,
            failure_type: None,
            started_at: at(10),
            completed_at: at(10),
            duration_micros: Some(40_000),
            request_packet: 5,
            response_packet: Some(9),
        }
    }

    fn judged(
        number: u32,
        subject: &HttpExchange,
        thresholds: &DetectionThresholds,
        truncated: bool,
    ) -> Vec<RuleHit> {
        let rule = super::super::testing::rule(
            RuleGroup::Http,
            number,
            AnomalyType::HttpRequestTimeout,
            Severity::Medium,
            RuleExecutionScope::ProtocolExchange,
            &[ObservationType::HttpExchange],
        );
        let input = RuleInput::Http {
            capture_id: "a.pcap",
            exchange: subject,
            window: window(100, truncated),
        };
        super::super::evaluate(&rule, &input, thresholds)
    }

    fn http_thresholds() -> DetectionThresholds {
        let mut thresholds = DetectionThresholds::new();
        thresholds.http.response_timeout_ms = Some(5_000);
        thresholds.http.slow_response_threshold_ms = Some(200);
        thresholds.http.report_4xx = true;
        thresholds.http.report_5xx = true;
        thresholds
    }

    #[test]
    fn a_request_past_its_budget_without_an_answer_times_out() {
        let subject = HttpExchange {
            status_code: None,
            response_packet: None,
            duration_micros: None,
            completed_at: None,
            state: ExchangeState::Incomplete,
            failure_type: Some(HttpExchangeFailureType::ResponseNotObserved),
            ..paired()
        };
        let hits = judged(1, &subject, &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .description
            .contains("GET /index.html received no response after 90000ms"));
        assert_eq!(
            hits[0].evidence.len(),
            1,
            "the request frame is the evidence"
        );
    }

    #[test]
    fn an_answered_request_is_not_a_timeout() {
        assert!(judged(1, &paired(), &http_thresholds(), false).is_empty());
    }

    #[test]
    fn a_stronger_explanation_blocks_the_timeout_claim() {
        for failure in [
            HttpExchangeFailureType::ConnectionReset,
            HttpExchangeFailureType::RequestIncomplete,
            HttpExchangeFailureType::CaptureIncomplete,
            HttpExchangeFailureType::ProtocolMalformed,
        ] {
            let subject = HttpExchange {
                status_code: None,
                response_packet: None,
                failure_type: Some(failure),
                ..paired()
            };
            let hits = judged(1, &subject, &http_thresholds(), false);
            assert_eq!(
                hits[0].quality,
                FindingQuality::InsufficientData,
                "{failure} is excluded by §10.1"
            );
        }
    }

    #[test]
    fn a_capture_that_stopped_early_is_not_read_as_a_timeout() {
        let subject = HttpExchange {
            status_code: None,
            response_packet: None,
            ..paired()
        };
        let hits = judged(1, &subject, &http_thresholds(), true);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("stopped before the response budget"));
    }

    #[test]
    fn an_unconfigured_budget_is_insufficient_data() {
        let subject = HttpExchange {
            status_code: None,
            response_packet: None,
            ..paired()
        };
        let hits = judged(1, &subject, &DetectionThresholds::default(), false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("response_timeout_ms is not configured"));
    }

    #[test]
    fn an_incomplete_response_is_reported_when_the_observation_states_one() {
        let subject = HttpExchange {
            failure_type: Some(HttpExchangeFailureType::ResponseIncomplete),
            quality: ExchangeQuality::Partial,
            ..paired()
        };
        let hits = judged(2, &subject, &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("dissected as ending before its message did"));
        assert!(
            hits[0].counter_evidence.is_empty(),
            "the observation ran to the end of the capture, so nothing weighs against the reading"
        );
    }

    /// §16.5: when the records stop, the rest of the response may simply lie
    /// past them. The finding that the captured response did not finish stays
    /// reported, and the gap is stated beside it.
    #[test]
    fn an_unfinished_response_the_records_stopped_on_records_the_gap() {
        let subject = HttpExchange {
            failure_type: Some(HttpExchangeFailureType::ResponseIncomplete),
            quality: ExchangeQuality::Partial,
            ..paired()
        };
        let hits = judged(2, &subject, &http_thresholds(), true);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].counter_evidence.len(), 1);
        let record = &hits[0].counter_evidence[0];
        assert_eq!(record.impact, CounterEvidenceImpact::CaptureGapInWindow);
        assert!(record.description.contains("100s"), "{record:?}");
        assert_eq!(
            record.impact.weakens(),
            Some(crate::anomaly::confidence::ConfidenceFactor::MissingPackets)
        );
    }

    #[test]
    fn a_response_whose_completion_was_never_observed_cannot_be_judged() {
        // Gap G-01: the dissected fields state the response start only.
        let hits = judged(2, &paired(), &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("cannot be judged"));
    }

    #[test]
    fn a_pending_request_has_no_unfinished_response_to_report() {
        let subject = HttpExchange {
            status_code: None,
            response_packet: None,
            ..paired()
        };
        assert!(judged(2, &subject, &http_thresholds(), false).is_empty());
    }

    #[test]
    fn an_unpaired_response_is_reported_without_blaming_the_server() {
        let subject = HttpExchange {
            method: None,
            request_uri: None,
            status_code: Some(503),
            state: ExchangeState::Incomplete,
            quality: ExchangeQuality::Partial,
            failure_type: Some(HttpExchangeFailureType::RequestIncomplete),
            started_at: None,
            duration_micros: None,
            request_packet: 7,
            response_packet: Some(7),
            ..paired()
        };
        let hits = judged(3, &subject, &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("does not show server misbehaviour"));
    }

    #[test]
    fn a_paired_response_leaves_nothing_for_the_pairing_rule_to_report() {
        assert!(judged(3, &paired(), &http_thresholds(), false).is_empty());
    }

    #[test]
    fn an_unanswered_request_cannot_have_its_pairing_checked() {
        let subject = HttpExchange {
            status_code: None,
            response_packet: None,
            ..paired()
        };
        let hits = judged(3, &subject, &http_thresholds(), false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }

    #[test]
    fn each_error_class_is_reported_with_the_status_that_caused_it() {
        let client = HttpExchange {
            status_code: Some(404),
            ..paired()
        };
        let hits = judged(4, &client, &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("4xx status 404"));
        assert!(hits[0]
            .description
            .contains("whether that is a fault depends on the client's intent"));

        let server = HttpExchange {
            status_code: Some(500),
            ..paired()
        };
        let hits = judged(5, &server, &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("5xx status 500"));
        assert!(hits[0].description.contains("not a determined root cause"));
        assert!(matches!(
            hits[0].attributes.get("status_code"),
            Some(AttributeValue::Code(500))
        ));
    }

    #[test]
    fn a_status_of_the_other_class_is_judged_and_left_alone() {
        let ok = paired();
        assert!(judged(4, &ok, &http_thresholds(), false).is_empty());
        assert!(judged(5, &ok, &http_thresholds(), false).is_empty());
    }

    #[test]
    fn a_disabled_class_is_recorded_as_not_judged() {
        let mut thresholds = http_thresholds();
        thresholds.http.report_5xx = false;
        let server = HttpExchange {
            status_code: Some(503),
            ..paired()
        };
        let hits = judged(5, &server, &thresholds, false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("report_5xx is off"));
    }

    #[test]
    fn a_slow_response_is_timed_as_time_to_first_byte() {
        let subject = HttpExchange {
            duration_micros: Some(900_000),
            completed_at: at(10),
            ..paired()
        };
        let hits = judged(6, &subject, &http_thresholds(), false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0].description.contains("waited 900ms"));
        assert!(hits[0].description.contains("not to it being finished"));
    }

    #[test]
    fn a_fast_response_is_judged_and_found_normal() {
        assert!(judged(6, &paired(), &http_thresholds(), false).is_empty());
    }

    #[test]
    fn an_untimed_interaction_cannot_be_called_slow() {
        let subject = HttpExchange {
            duration_micros: None,
            ..paired()
        };
        let hits = judged(6, &subject, &http_thresholds(), false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("never timed"));
    }

    #[test]
    fn a_missing_slow_threshold_is_insufficient_data() {
        let mut thresholds = http_thresholds();
        thresholds.http.slow_response_threshold_ms = None;
        let subject = HttpExchange {
            duration_micros: Some(900_000),
            ..paired()
        };
        let hits = judged(6, &subject, &thresholds, false);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }
}
