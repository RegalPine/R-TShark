//! TLS handshake rules (PCAP-SD-005 §9, `PCAP-RULE-TLS-001~004`).
//!
//! A2's `TlsHandshakeTable` already states which handshake records were visible
//! and how far they got; these predicates turn that record into the four
//! judgements §9 names. §9.1's demand to *distinguish* the ways a handshake can
//! be unfinished drives the shape of TLS-001: the finding says which stage the
//! observation stopped at, and whether encryption, an early capture end or an
//! alert is what limits the claim.
//!
//! §9.2 and §9.4 are the two prohibitions this file obeys literally: an
//! incomplete capture is never sufficient evidence of a timeout, and a missing
//! ServerHello is never sufficient evidence of a negotiation failure.
use super::support::millis_text;
use super::support::Judge;
use crate::anomaly::finding::{AnomalyAttributes, AttributeValue, FindingQuality, RuleHit};
use crate::anomaly::rule::{DetectionRule, RuleInput};
use crate::anomaly::rules::DetectionThresholds;
use crate::anomaly::timeout::{TimeoutDetector, TimeoutKind};
use crate::exchange::model::ExchangeQuality;
use crate::exchange::tls::{
    TlsCompletionConfidence, TlsExchange, TlsHandshakeState, TlsVisibilityLevel,
};

/// A warning alert with description 0 is the orderly `close_notify`, ordinary
/// traffic rather than an anomaly (§9.3, §13.4).
const CLOSE_NOTIFY: u8 = 0;
/// Alert descriptions that state a negotiation the two sides could not settle
/// (§9.4: handshake_failure, protocol_version, inappropriate_fallback).
const NEGOTIATION_FAILURE_DESCRIPTIONS: [u8; 3] = [40, 70, 86];

/// Judges one TLS rule against one reconstructed handshake.
pub(super) fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    let RuleInput::Tls { exchange, .. } = input else {
        return;
    };
    let judge = Judge::new(rule, input, thresholds);
    match rule.rule_id.number().unwrap_or_default() {
        1 => handshake_incomplete(&judge, exchange, out),
        2 => handshake_timeout(&judge, exchange, thresholds, out),
        3 => alert(&judge, exchange, thresholds, out),
        4 => negotiation_failure(&judge, exchange, out),
        // The registry freezes four TLS rules; any other number judges nothing.
        _ => {}
    }
}

/// The frames §9 asks a TLS finding to cite: the handshake records the exchange
/// collected, first and last.
fn frames(
    judge: &Judge<'_>,
    exchange: &TlsExchange,
) -> Vec<crate::evidence::reference::EvidenceRef> {
    judge.ends(&exchange.packet_references)
}

/// Whether the observation itself stopped before the handshake finished.
fn stopped_early(judge: &Judge<'_>, exchange: &TlsExchange) -> bool {
    judge.window().truncated || exchange.quality == ExchangeQuality::IncompleteCapture
}

/// The server name, when the ClientHello made it visible, kept on every TLS
/// finding so a reader can tie it to the identity it was reaching for.
fn subject(exchange: &TlsExchange) -> String {
    exchange
        .server_name
        .as_deref()
        .map(|name| format!(" to {name}"))
        .unwrap_or_default()
}

/// §9.1: the handshake never reached an observable completed stage, naming which
/// of §9.1's cases applies.
fn handshake_incomplete(judge: &Judge<'_>, exchange: &TlsExchange, out: &mut Vec<RuleHit>) {
    let name = subject(exchange);
    let mut attributes = AnomalyAttributes::new();
    attributes.insert(
        "handshake_state",
        AttributeValue::Text(exchange.state.as_str().to_string()),
    );
    attributes.insert(
        "visibility",
        AttributeValue::Text(exchange.visibility.to_string()),
    );
    attributes.insert(
        "completion_confidence",
        AttributeValue::Text(exchange.completion_confidence.to_string()),
    );
    if stopped_early(judge, exchange) {
        attributes.insert(
            "limitation",
            AttributeValue::Text("the capture does not contain the whole interaction".into()),
        );
    }
    let hit = match exchange.state {
        TlsHandshakeState::Completed => {
            // §9.1 lists "TLS 1.3 加密阶段不可见" as its own case: a completion
            // inferred from encrypted records was never observed, so the rule
            // cannot call the handshake complete and must not call it broken.
            if exchange.completion_confidence != TlsCompletionConfidence::Confirmed
                && matches!(
                    exchange.visibility,
                    TlsVisibilityLevel::EncryptedPayloadOnly | TlsVisibilityLevel::Unknown
                )
            {
                out.push(
                    judge
                        .insufficient(
                            "the handshake records are encrypted, so completion could only be inferred from record types and was never observed",
                        )
                        .attributes(attributes),
                );
            }
            return;
        }
        TlsHandshakeState::Alerted => {
            // An alert ended the handshake: that is §9.3's finding, and the
            // unfinished state is its consequence, stated here as its own.
            judge.hit(format!(
                "the TLS handshake{name} stopped at an alert record; the alert itself is reported as its own observation"
            ))
        }
        TlsHandshakeState::Ambiguous => judge
            .hit(format!(
                "more than one handshake candidate remained possible for TLS{name}, so no single completion could be judged"
            ))
            .quality(FindingQuality::Ambiguous),
        TlsHandshakeState::Unknown => {
            out.push(
                judge
                    .insufficient("no TLS record could be attributed to a handshake, so completion was never judged")
                    .attributes(attributes),
            );
            return;
        }
        // The handshake was seen starting and then stopped: the stage it
        // stopped at is part of the finding, because §9.1 asks for it.
        state => {
            let reached = match state {
                TlsHandshakeState::ClientHelloObserved => {
                    "a ClientHello was recorded and no ServerHello answered it"
                }
                TlsHandshakeState::ServerHelloObserved => {
                    "a ServerHello was recorded and the handshake did not proceed past it"
                }
                TlsHandshakeState::Handshaking => {
                    "the handshake was in progress and stopped before a completion record"
                }
                TlsHandshakeState::TimedOut => {
                    "the handshake stopped while pending after its observation window expired"
                }
                _ => "the handshake stopped before any completion was recorded",
            };
            let description = format!("the TLS handshake{name} never completed: {reached}");
            if stopped_early(judge, exchange) {
                judge
                    .partial(
                        description,
                        "the capture or the read stopped early, so a later completion cannot be excluded",
                    )
                    // §16.5: the early stop weighs against reading the missing
                    // completion as a broken handshake, while §9.1's finding
                    // stays reported.
                    .with_counter_evidence(judge.capture_gap())
            } else {
                judge.hit(description)
            }
        }
    };
    out.push(hit.evidence(frames(judge, exchange)).attributes(attributes));
}

/// §9.2: a handshake still pending past the configured budget. The budget has
/// to be reached inside the observed data; an early capture end never is.
fn handshake_timeout(
    judge: &Judge<'_>,
    exchange: &TlsExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    // §9.2 judges a handshake that is still awaiting its completion records.
    // A finished, refused, unattributed or unresolved handshake is not a
    // pending one: §9.1 owns those readings. `Incomplete` belongs here because
    // it is the state A2's finalization reaches for a handshake the reading
    // never saw completed — still awaiting its records, which is exactly what
    // §9.2 compares against a budget. It is judged as a limited claim below,
    // which is how §9.2's prohibition on an incomplete capture as *sufficient*
    // evidence is obeyed rather than silently skipped: declining to look would
    // make an unjudged handshake read as no timeout.
    if !matches!(
        exchange.state,
        TlsHandshakeState::ClientHelloObserved
            | TlsHandshakeState::ServerHelloObserved
            | TlsHandshakeState::Handshaking
            | TlsHandshakeState::TimedOut
            | TlsHandshakeState::Incomplete
    ) {
        return;
    }
    let Some(budget) = thresholds.timeout_ms_for(TimeoutKind::Tls, judge.rule_id()) else {
        out.push(judge.insufficient(
            "tls.handshake_timeout_ms is not configured, so no pending handshake can be compared to a budget",
        ));
        return;
    };
    // The wait runs from the ClientHello to whichever came later, the last
    // record the exchange itself saw or the end of the observation.
    let end = judge.window().last_seen.or(exchange.completed_at);
    let elapsed = TimeoutDetector::elapsed(exchange.started_at, end);
    if elapsed.is_none() {
        out.push(judge.insufficient(
            "the handshake carries no start stamp comparable to the end of observation, so the wait is unmeasurable",
        ));
        return;
    }
    let verdict = TimeoutDetector::from_millis(budget).evaluate(elapsed, TimeoutKind::Tls);
    if !verdict.timed_out || judge.below_minimum(1) {
        // Either the measured wait stayed inside the budget, or the
        // observation never reached it; §9.2 forbids reading either as a
        // timeout. §9.1 owns the unfinished handshake in that case.
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.micros("elapsed_micros", elapsed.unwrap_or_default() as u64);
    attributes.micros("budget_micros", budget * 1_000);
    attributes.insert(
        "handshake_state",
        AttributeValue::Text(exchange.state.as_str().to_string()),
    );
    let name = subject(exchange);
    let description = format!(
        "the TLS handshake{name} was still {state} after {waited}, past its {budget} budget",
        state = exchange.state.as_str(),
        waited = millis_text(elapsed.unwrap_or_default()),
        budget = millis_text(budget as i64 * 1_000)
    );
    // §9.2: a capture that stopped early may have simply missed the rest, so
    // even a budget the data outlived is stated as a limited claim.
    let hit = if stopped_early(judge, exchange) {
        judge
            .partial(
                description,
                "the capture is incomplete, which §9.2 forbids treating as sufficient evidence of a handshake timeout",
            )
            .with_counter_evidence(judge.capture_gap())
    } else {
        judge.hit(description)
    };
    out.push(hit.evidence(frames(judge, exchange)).attributes(attributes));
}

/// §9.3: a visible alert, with the level, description and stage it asks for.
fn alert(
    judge: &Judge<'_>,
    exchange: &TlsExchange,
    thresholds: &DetectionThresholds,
    out: &mut Vec<RuleHit>,
) {
    if !thresholds.tls.enable_alert_detection {
        out.push(
            judge
                .insufficient("tls.enable_alert_detection is off, so alert records are not judged"),
        );
        return;
    }
    if exchange.state != TlsHandshakeState::Alerted {
        // An alert was looked for and not recorded, unless encryption hid the
        // records an alert would have travelled in (§9.3: only a *visible*
        // alert can be identified).
        if matches!(
            exchange.visibility,
            TlsVisibilityLevel::EncryptedPayloadOnly | TlsVisibilityLevel::Unknown
        ) {
            out.push(judge.insufficient(
                "the session records are encrypted or unattributed, so an alert could not have been seen even if one was sent",
            ));
        }
        return;
    }
    if exchange.alert_level == Some(1) && exchange.alert_description == Some(CLOSE_NOTIFY) {
        // A clean close_notify is an ordinary orderly shutdown, not a deviation.
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.insert(
        "handshake_state",
        AttributeValue::Text(exchange.state.as_str().to_string()),
    );
    if let Some(level) = exchange.alert_level {
        attributes.code("alert_level", u32::from(level));
    }
    if let Some(description) = exchange.alert_description {
        attributes.code("alert_description", u32::from(description));
    }
    let name = subject(exchange);
    let detail = match (exchange.alert_level, exchange.alert_description) {
        (Some(level), Some(description)) => {
            format!(
                "level {level} description {description} on the {state} stage",
                state = exchange.state.as_str()
            )
        }
        (Some(level), None) => format!("level {level} with no description recorded"),
        (None, Some(description)) => format!("description {description} with no level recorded"),
        (None, None) => "whose level and description the observation does not record".to_string(),
    };
    let description = format!(
        "a TLS alert record ended the handshake{name}: {detail}; an alert states how the session stopped, not why the peer sent it"
    );
    // §9.3 asks for level and description, so a missing pair is a stated gap in
    // the finding rather than a silently weakened claim.
    let hit = if exchange.alert_level.is_none() || exchange.alert_description.is_none() {
        judge.partial(
            description,
            "the alert level and description are not carried by the observation layer, so §9.3's output is only partly stated",
        )
    } else {
        judge.hit(description)
    };
    out.push(hit.evidence(frames(judge, exchange)).attributes(attributes));
}

/// §9.4: a negotiation failure, which needs positive evidence and is never
/// inferred from a ClientHello that went unanswered.
fn negotiation_failure(judge: &Judge<'_>, exchange: &TlsExchange, out: &mut Vec<RuleHit>) {
    if exchange.state != TlsHandshakeState::Alerted {
        // No refusal was recorded. §9.4 explicitly forbids reading an
        // unanswered ClientHello as a negotiation failure, and no other
        // visible evidence in the exchange states an incompatibility.
        return;
    }
    let Some(description) = exchange.alert_description else {
        out.push(judge.insufficient(
            "the alert description is not recorded, so a negotiation failure cannot be told apart from any other alert",
        ));
        return;
    };
    if !NEGOTIATION_FAILURE_DESCRIPTIONS.contains(&description) || judge.below_minimum(1) {
        return;
    }
    let mut attributes = AnomalyAttributes::new();
    attributes.code("alert_description", u32::from(description));
    if let Some(level) = exchange.alert_level {
        attributes.code("alert_level", u32::from(level));
    }
    attributes.insert(
        "handshake_state",
        AttributeValue::Text(exchange.state.as_str().to_string()),
    );
    let name = subject(exchange);
    out.push(
        judge
            .hit(format!(
                "the handshake{name} stopped with alert description {description}, which states a version or cipher suite the two sides could not agree on"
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
    use crate::anomaly::rule::{ObservationType, RuleExecutionScope, RuleGroup};
    use crate::anomaly::rules::testing::{at, exchange, window};
    use crate::anomaly::severity::Severity;
    use std::net::IpAddr;

    fn handshake(
        state: TlsHandshakeState,
        visibility: TlsVisibilityLevel,
        confidence: TlsCompletionConfidence,
    ) -> TlsExchange {
        TlsExchange {
            exchange_id: exchange(1),
            flow_key: (
                "10.0.0.1".parse::<IpAddr>().expect("ip"),
                "10.0.0.2".parse::<IpAddr>().expect("ip"),
                5000,
                443,
            ),
            state,
            quality: ExchangeQuality::Complete,
            completion_confidence: confidence,
            visibility,
            server_name: Some("example.com".into()),
            alert_level: None,
            alert_description: None,
            started_at: at(10),
            completed_at: at(11),
            rtt_micros: Some(1_000_000),
            packet_references: vec![3, 9],
        }
    }

    fn judged(
        number: u32,
        anomaly: AnomalyType,
        subject: &TlsExchange,
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        let rule = super::super::testing::rule(
            RuleGroup::Tls,
            number,
            anomaly,
            Severity::Medium,
            if number == 3 {
                RuleExecutionScope::ProtocolExchange
            } else {
                RuleExecutionScope::ApplicationSession
            },
            &[ObservationType::TlsExchange],
        );
        let input = RuleInput::Tls {
            capture_id: "a.pcap",
            exchange: subject,
            window: window(100, false),
        };
        super::super::evaluate(&rule, &input, thresholds)
    }

    /// The same judgement over an observation that stopped half-way: the case
    /// §16.5's capture gap is stated against.
    fn judged_cut_off(
        number: u32,
        anomaly: AnomalyType,
        subject: &TlsExchange,
        thresholds: &DetectionThresholds,
    ) -> Vec<RuleHit> {
        let rule = super::super::testing::rule(
            RuleGroup::Tls,
            number,
            anomaly,
            Severity::Medium,
            RuleExecutionScope::ApplicationSession,
            &[ObservationType::TlsExchange],
        );
        let input = RuleInput::Tls {
            capture_id: "a.pcap",
            exchange: subject,
            window: window(100, true),
        };
        super::super::evaluate(&rule, &input, thresholds)
    }

    fn tls_thresholds() -> DetectionThresholds {
        let mut thresholds = DetectionThresholds::new();
        thresholds.tls.handshake_timeout_ms = Some(5_000);
        thresholds.tls.enable_alert_detection = true;
        thresholds
    }

    #[test]
    fn a_client_hello_with_no_answer_is_an_unfinished_handshake() {
        let subject = handshake(
            TlsHandshakeState::ClientHelloObserved,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Unknown,
        );
        let hits = judged(
            1,
            AnomalyType::TlsHandshakeIncomplete,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .description
            .contains("a ClientHello was recorded and no ServerHello answered it"));
        assert!(hits[0].description.contains("example.com"));
        assert_eq!(
            hits[0].evidence.len(),
            1,
            "first and last record span one range"
        );
    }

    #[test]
    fn a_confirmed_completion_is_judged_and_found_normal() {
        let subject = handshake(
            TlsHandshakeState::Completed,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Confirmed,
        );
        assert!(judged(
            1,
            AnomalyType::TlsHandshakeIncomplete,
            &subject,
            &tls_thresholds()
        )
        .is_empty());
    }

    #[test]
    fn an_encrypted_inferred_completion_is_not_claimed_complete() {
        let subject = handshake(
            TlsHandshakeState::Completed,
            TlsVisibilityLevel::EncryptedPayloadOnly,
            TlsCompletionConfidence::Inferred,
        );
        let hits = judged(
            1,
            AnomalyType::TlsHandshakeIncomplete,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits.len(), 1, "§9.1 makes the encrypted stage its own case");
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("the handshake records are encrypted"));
    }

    #[test]
    fn an_unattributed_record_set_cannot_be_judged_at_all() {
        let subject = handshake(
            TlsHandshakeState::Unknown,
            TlsVisibilityLevel::Unknown,
            TlsCompletionConfidence::Unknown,
        );
        let hits = judged(
            1,
            AnomalyType::TlsHandshakeIncomplete,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }

    #[test]
    fn an_ambiguous_candidate_set_is_recorded_as_ambiguous() {
        let subject = handshake(
            TlsHandshakeState::Ambiguous,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Unknown,
        );
        let hits = judged(
            1,
            AnomalyType::TlsHandshakeIncomplete,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::Ambiguous);
        assert!(!hits[0].quality.supports_conclusion());
    }

    #[test]
    fn an_early_capture_end_makes_incompleteness_a_limited_claim() {
        let mut subject = handshake(
            TlsHandshakeState::Handshaking,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        subject.quality = ExchangeQuality::IncompleteCapture;
        let hits = judged(
            1,
            AnomalyType::TlsHandshakeIncomplete,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("stopped before a completion record"));
        // §16.5: the same early end that softens the claim is a record beside
        // it, so a reader sees why the incompleteness is not the whole answer.
        assert_eq!(hits[0].counter_evidence.len(), 1);
        assert_eq!(
            hits[0].counter_evidence[0].impact,
            CounterEvidenceImpact::CaptureGapInWindow
        );
    }

    /// §16.5 with §9.2: an incomplete capture is forbidden as sufficient
    /// evidence of a handshake timeout, and the timeout the records cut short
    /// now states that prohibition as a record of its own.
    #[test]
    fn a_timeout_whose_records_stopped_early_records_the_gap() {
        let subject = handshake(
            TlsHandshakeState::ServerHelloObserved,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Inferred,
        );
        let hits = judged_cut_off(
            2,
            AnomalyType::TlsHandshakeTimeout,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert_eq!(hits[0].counter_evidence.len(), 1);
        let record = &hits[0].counter_evidence[0];
        assert_eq!(record.impact, CounterEvidenceImpact::CaptureGapInWindow);
        assert!(
            !record.is_traceable(),
            "the completion the capture never reached has no frame to cite"
        );
    }

    #[test]
    fn a_pending_handshake_past_its_budget_times_out() {
        let subject = handshake(
            TlsHandshakeState::ServerHelloObserved,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Inferred,
        );
        let hits = judged(
            2,
            AnomalyType::TlsHandshakeTimeout,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits.len(), 1, "90s of observation beat a 5s budget");
        assert!(hits[0].description.contains("past its 5000ms budget"));
        assert!(matches!(
            hits[0].attributes.get("elapsed_micros"),
            Some(AttributeValue::Micros(90_000_000))
        ));
    }

    #[test]
    fn a_handshake_the_reading_left_unfinished_is_still_compared_to_the_budget() {
        // `Incomplete` is what A2's finalization stamps on a handshake nobody
        // answered. §9.2 still judges it, and because the capture is what ran
        // out, the claim is stated as a limited one rather than dropped.
        let mut subject = handshake(
            TlsHandshakeState::Incomplete,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Unknown,
        );
        // The pairing A2 actually produces: an unfinished handshake the
        // capture ran out on carries incomplete-capture quality.
        subject.quality = ExchangeQuality::IncompleteCapture;
        let hits = judged(
            2,
            AnomalyType::TlsHandshakeTimeout,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits.len(), 1, "90s of observation beat a 5s budget");
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0].description.contains("past its 5000ms budget"));
        assert!(matches!(
            hits[0].attributes.get("limitation"),
            Some(AttributeValue::Text(text)) if text.contains("§9.2")
        ));
    }

    #[test]
    fn an_unconfigured_budget_is_insufficient_data_for_a_timeout() {
        let subject = handshake(
            TlsHandshakeState::ClientHelloObserved,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Unknown,
        );
        let hits = judged(
            2,
            AnomalyType::TlsHandshakeTimeout,
            &subject,
            &DetectionThresholds::default(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0]
            .description
            .contains("handshake_timeout_ms is not configured"));
    }

    #[test]
    fn a_wait_shorter_than_the_budget_is_not_a_timeout() {
        let subject = handshake(
            TlsHandshakeState::ClientHelloObserved,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Unknown,
        );
        let mut thresholds = tls_thresholds();
        thresholds.tls.handshake_timeout_ms = Some(500_000);
        let hits = judged(2, AnomalyType::TlsHandshakeTimeout, &subject, &thresholds);
        assert!(hits.is_empty());
    }

    #[test]
    fn an_incomplete_capture_softens_a_timeout_but_does_not_erase_it() {
        let mut subject = handshake(
            TlsHandshakeState::Handshaking,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        subject.quality = ExchangeQuality::IncompleteCapture;
        let hits = judged(
            2,
            AnomalyType::TlsHandshakeTimeout,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0].description.contains("past its 5000ms budget"));
    }

    #[test]
    fn a_visible_alert_is_reported_with_level_and_description() {
        let mut subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        subject.alert_level = Some(2);
        subject.alert_description = Some(40);
        let hits = judged(3, AnomalyType::TlsAlert, &subject, &tls_thresholds());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].quality, FindingQuality::Complete);
        assert!(hits[0].description.contains("level 2 description 40"));
        assert!(matches!(
            subject.alert_description,
            Some(description) if NEGOTIATION_FAILURE_DESCRIPTIONS.contains(&description)
        ));
    }

    #[test]
    fn a_clean_close_notify_is_ordinary_traffic() {
        let mut subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Confirmed,
        );
        subject.alert_level = Some(1);
        subject.alert_description = Some(CLOSE_NOTIFY);
        assert!(judged(3, AnomalyType::TlsAlert, &subject, &tls_thresholds()).is_empty());
    }

    #[test]
    fn an_alert_without_a_description_states_its_own_gap() {
        let subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        let hits = judged(3, AnomalyType::TlsAlert, &subject, &tls_thresholds());
        assert_eq!(hits[0].quality, FindingQuality::Partial);
        assert!(hits[0]
            .description
            .contains("level and description the observation does not record"));
    }

    #[test]
    fn encrypted_records_hide_alerts_the_rule_cannot_see() {
        let subject = handshake(
            TlsHandshakeState::Completed,
            TlsVisibilityLevel::EncryptedPayloadOnly,
            TlsCompletionConfidence::Inferred,
        );
        let hits = judged(3, AnomalyType::TlsAlert, &subject, &tls_thresholds());
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("could not have been seen"));
    }

    #[test]
    fn a_disabled_alert_knob_is_recorded_as_not_judged() {
        let mut subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        subject.alert_level = Some(2);
        subject.alert_description = Some(70);
        let mut thresholds = tls_thresholds();
        thresholds.tls.enable_alert_detection = false;
        let hits = judged(3, AnomalyType::TlsAlert, &subject, &thresholds);
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
    }

    #[test]
    fn an_explicit_handshake_failure_is_a_negotiation_failure() {
        let mut subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        subject.alert_level = Some(2);
        subject.alert_description = Some(40);
        let hits = judged(
            4,
            AnomalyType::TlsNegotiationFailure,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0].description.contains("could not agree on"));
    }

    #[test]
    fn an_unanswered_client_hello_is_never_a_negotiation_failure() {
        let subject = handshake(
            TlsHandshakeState::ClientHelloObserved,
            TlsVisibilityLevel::HandshakePartiallyVisible,
            TlsCompletionConfidence::Unknown,
        );
        assert!(
            judged(
                4,
                AnomalyType::TlsNegotiationFailure,
                &subject,
                &tls_thresholds()
            )
            .is_empty(),
            "§9.4 forbids inferring it"
        );
    }

    #[test]
    fn an_alert_of_another_reason_is_not_a_negotiation_failure() {
        let mut subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        subject.alert_level = Some(2);
        subject.alert_description = Some(10);
        assert!(judged(
            4,
            AnomalyType::TlsNegotiationFailure,
            &subject,
            &tls_thresholds()
        )
        .is_empty());
    }

    #[test]
    fn an_alert_without_a_description_cannot_establish_a_negotiation_failure() {
        let subject = handshake(
            TlsHandshakeState::Alerted,
            TlsVisibilityLevel::PlaintextVisible,
            TlsCompletionConfidence::Unknown,
        );
        let hits = judged(
            4,
            AnomalyType::TlsNegotiationFailure,
            &subject,
            &tls_thresholds(),
        );
        assert_eq!(hits[0].quality, FindingQuality::InsufficientData);
        assert!(hits[0].description.contains("cannot be told apart"));
    }
}
