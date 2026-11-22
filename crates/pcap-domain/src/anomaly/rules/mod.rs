//! Rule predicates and the parameters they read.
//!
//! A3.2 landed the resolved threshold snapshot every predicate is handed and the
//! execution bounds the orchestration obeys (§19.1); A3.4~A3.8b add the
//! per-group judgement functions next to them. Keeping both here lets a rule
//! read a fact and a number from the same layer without the domain ever
//! learning about serialization, configuration files or IO
//! (PCAP-PLAN-001 C-02).
//!
//! The contract every group file obeys is stated once, at [`evaluate`]: a
//! predicate is a pure function of the facts it was given and the thresholds it
//! was given, it reports [`RuleHit`]s and nothing else, and when it cannot
//! judge it says so through [`FindingQuality::InsufficientData`] rather than
//! by staying silent (§5.5, §18.2). Silence means "judged, nothing found";
//! only an explicit insufficient-data hit keeps a run from claiming that an
//! anomaly is absent because it could not see it.
//!
//! [`FindingQuality::InsufficientData`]: crate::anomaly::finding::FindingQuality::InsufficientData
pub mod resources;
pub mod thresholds;

mod capture;
mod dns;
mod http;
mod performance;
mod support;
mod tcp;
mod tls;

pub use resources::{DetectionResourcePolicy, ResourcePolicyError};
pub use thresholds::{
    DetectionThresholds, DnsThresholds, HttpThresholds, PerformanceThresholds, RuleTuningSnapshot,
    TcpThresholds, TlsThresholds,
};

use crate::anomaly::finding::RuleHit;
use crate::anomaly::rule::{DetectionRule, RuleGroup, RuleInput, RuleTarget};

/// Judges one rule against one object.
///
/// The rule's declared execution scope decides whether this input is even a
/// question the rule was asked to answer ([`RuleTarget::of`] and
/// [`RuleInput::target`] are the two halves of that routing, so a scope string
/// and a routing decision cannot drift apart); a mismatch produces no hits and
/// the planner is responsible for never planning that pair (§5.4, §6.2).
///
/// Hits come out in the order the group predicates push them, which is a
/// deterministic function of the input, so the same capture and the same rule
/// set always produce the same findings (PCAP-PLAN-001 §7 determinism).
pub fn evaluate(
    rule: &DetectionRule,
    input: &RuleInput<'_>,
    thresholds: &DetectionThresholds,
) -> Vec<RuleHit> {
    if RuleTarget::of(rule.execution_scope) != input.target() {
        return Vec::new();
    }
    let mut out = Vec::new();
    match rule.rule_id.group() {
        Some(RuleGroup::Tcp) => tcp::evaluate(rule, input, thresholds, &mut out),
        Some(RuleGroup::Dns) => dns::evaluate(rule, input, thresholds, &mut out),
        Some(RuleGroup::Tls) => tls::evaluate(rule, input, thresholds, &mut out),
        Some(RuleGroup::Http) => http::evaluate(rule, input, thresholds, &mut out),
        Some(RuleGroup::Performance) => performance::evaluate(rule, input, thresholds, &mut out),
        Some(RuleGroup::Capture) => capture::evaluate(rule, input, thresholds, &mut out),
        // An identity that names no group judges nothing; the registry rejects
        // such a rule before it is ever planned (PCAP-PLAN-001 §11.6 D-04).
        None => {}
    }
    out
}

#[cfg(test)]
pub(super) mod testing {
    use crate::anomaly::category::AnomalyType;
    use crate::anomaly::confidence::SeverityPolicy;
    use crate::anomaly::rule::{
        DetectionRule, ObservationRequirement, ObservationType, RuleExecutionScope, RuleGroup,
        RuleId, RuleInput, RuleVersion,
    };
    use crate::anomaly::severity::Severity;
    use crate::capture::quality::CaptureQualityAssessment;
    use crate::exchange::model::ExchangeId;
    use crate::flow::model::FlowKey;
    use crate::packet::model::Endpoint;
    use crate::packet::observation::PacketTimestamp;
    use crate::transport::facts::{TcpBehaviourFact, TransportFlowState, TransportFlowSummary};

    /// One rule definition assembled the way the registry would, so a predicate
    /// test states the policy it expects rather than importing the registry.
    pub fn rule(
        group: RuleGroup,
        number: u32,
        anomaly_type: AnomalyType,
        severity: Severity,
        scope: RuleExecutionScope,
        required: &[ObservationType],
    ) -> DetectionRule {
        let requirements = required
            .iter()
            .copied()
            .map(ObservationRequirement::required)
            .collect();
        DetectionRule::new(
            RuleId::new(group, number).expect("valid rule id"),
            "test rule",
            "predicate under test",
            anomaly_type,
            RuleVersion::INITIAL,
            SeverityPolicy::new(severity),
            scope,
            requirements,
        )
    }

    /// The directional key one test conversation belongs to.
    pub fn flow() -> FlowKey {
        FlowKey::observed(
            Endpoint::network("10.0.0.1".to_string(), Some(5000)),
            Endpoint::network("10.0.0.2".to_string(), Some(80)),
            "tcp",
        )
        .expect("distinct endpoints")
    }

    /// A summary that measured nothing, the base a test edits to the state it
    /// wants to describe.
    pub fn empty_summary() -> TransportFlowSummary {
        TransportFlowState::new().finish()
    }

    pub fn transport<'a>(
        summary: &'a TransportFlowSummary,
        facts: &'a [TcpBehaviourFact],
        flow: &'a FlowKey,
    ) -> RuleInput<'a> {
        RuleInput::Transport {
            capture_id: "a.pcap",
            flow,
            summary,
            facts,
            window: crate::anomaly::rule::ObservationWindow::new(
                Some(PacketTimestamp {
                    seconds: 100,
                    nanoseconds: 0,
                }),
                false,
            ),
        }
    }

    pub fn rtt<'a>(
        summary: &'a TransportFlowSummary,
        statistics: &'a crate::transport::rtt::RttStatistics,
        flow: &'a FlowKey,
    ) -> RuleInput<'a> {
        RuleInput::Rtt {
            capture_id: "a.pcap",
            flow,
            summary,
            statistics,
            window: crate::anomaly::rule::ObservationWindow::new(
                Some(PacketTimestamp {
                    seconds: 100,
                    nanoseconds: 0,
                }),
                false,
            ),
        }
    }

    pub fn capture<'a>(quality: &'a CaptureQualityAssessment, truncated: bool) -> RuleInput<'a> {
        RuleInput::Capture {
            capture_id: "a.pcap",
            quality,
            window: crate::anomaly::rule::ObservationWindow::new(
                Some(PacketTimestamp {
                    seconds: 100,
                    nanoseconds: 0,
                }),
                truncated,
            ),
        }
    }

    /// An exchange identifier, for the interaction-level inputs.
    pub fn exchange(number: u64) -> ExchangeId {
        ExchangeId::new(number).expect("valid exchange id")
    }

    /// A stamp in whole seconds.
    pub fn at(seconds: i64) -> Option<PacketTimestamp> {
        Some(PacketTimestamp {
            seconds,
            nanoseconds: 0,
        })
    }

    /// A window that reached `seconds` and either stopped early or did not.
    pub fn window(seconds: i64, truncated: bool) -> crate::anomaly::rule::ObservationWindow {
        crate::anomaly::rule::ObservationWindow::new(Some(at(seconds).expect("stamp")), truncated)
    }
}
