//! The rule definition model (PCAP-SD-005 §5.1). A `DetectionRule` is pure
//! metadata: what the rule is called, which anomaly type and category it
//! reports, the severity and confidence policies it stands behind, the scope
//! it runs over, and the observations it requires. The judgement itself is a
//! domain predicate added in A3.4~A3.8b; keeping the definition free of any
//! engine, serialization or IO lets the same table drive configuration, the
//! registry and a report's "which rules ran" section from one source of truth.
use super::super::category::{AnomalyCategory, AnomalyType};
use super::super::confidence::{ConfidencePolicy, SeverityPolicy};
use super::identity::{RuleId, RuleVersion};
use super::input::ObservationRequirement;
use super::scope::RuleExecutionScope;

/// One detection rule as the registry, the configuration and the report all see
/// it (PCAP-SD-005 §5.1), field for field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionRule {
    pub rule_id: RuleId,
    pub name: String,
    pub description: String,
    pub category: AnomalyCategory,
    pub anomaly_type: AnomalyType,
    pub version: RuleVersion,
    pub severity_policy: SeverityPolicy,
    pub confidence_policy: ConfidencePolicy,
    pub execution_scope: RuleExecutionScope,
    pub input_requirements: Vec<ObservationRequirement>,
    pub enabled: bool,
}

impl DetectionRule {
    /// A rule with the policies the specification gives every detection by
    /// default: severity from the type's own impact, a medium confidence floor,
    /// and enabled until configuration says otherwise.
    ///
    /// The eight parameters are §5.1's eight definition fields the caller has to
    /// state; the two the specification pins are set here, so a builder would add
    /// a type per field without shortening one call site.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rule_id: RuleId,
        name: impl Into<String>,
        description: impl Into<String>,
        anomaly_type: AnomalyType,
        version: RuleVersion,
        severity_policy: SeverityPolicy,
        execution_scope: RuleExecutionScope,
        input_requirements: Vec<ObservationRequirement>,
    ) -> Self {
        Self {
            rule_id,
            name: name.into(),
            description: description.into(),
            category: anomaly_type.category(),
            anomaly_type,
            version,
            severity_policy,
            confidence_policy: ConfidencePolicy::new(
                crate::diagnosis::confidence::ConfidenceLevel::Medium,
            ),
            execution_scope,
            input_requirements,
            enabled: true,
        }
    }

    /// Whether the rule's declared scope covers the given entity, so the
    /// planner never routes a finding object to a rule that cannot judge it.
    pub fn applies_to(&self, entity: &super::super::entity::AnomalyEntityReference) -> bool {
        self.execution_scope.covers(entity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::rule::RuleGroup;
    use crate::anomaly::severity::Severity;
    use crate::diagnosis::confidence::ConfidenceLevel;

    fn rule() -> DetectionRule {
        DetectionRule::new(
            RuleId::new(RuleGroup::Tcp, 1).expect("valid id"),
            "TCP SYN Retransmission",
            "repeated SYN positions inside one connection",
            AnomalyType::TcpRetransmission,
            RuleVersion::INITIAL,
            SeverityPolicy::new(Severity::Medium),
            RuleExecutionScope::TransportSession,
            vec![ObservationRequirement::required(
                crate::anomaly::rule::ObservationType::TransportSummary,
            )],
        )
    }

    #[test]
    fn a_rule_derives_its_category_from_the_type() {
        let rule = rule();
        assert_eq!(rule.category, AnomalyType::TcpRetransmission.category());
        assert!(rule.enabled, "enabled until configuration narrows it");
    }

    #[test]
    fn a_rule_starts_with_a_medium_confidence_floor() {
        assert_eq!(rule().confidence_policy.base(), ConfidenceLevel::Medium);
    }

    #[test]
    fn scope_decides_which_entities_a_rule_may_judge() {
        let rule = rule();
        let flow = crate::anomaly::entity::AnomalyEntityReference::Flow(
            crate::flow::model::FlowKey::observed(
                crate::packet::model::Endpoint::network("10.0.0.1", Some(1)),
                crate::packet::model::Endpoint::network("10.0.0.2", Some(2)),
                "tcp",
            )
            .expect("distinct endpoints"),
        );
        // A transport-session rule does not judge a lone directional flow.
        assert!(!rule.applies_to(&flow));
    }
}
