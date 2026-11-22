//! Severity of an aggregated anomaly (PCAP-SD-005 §13).
//!
//! Severity answers one question: how much does this deviation affect the
//! communication the capture was carrying? It is computed from the findings'
//! own impact class and the corroborating rules, never from how certain the
//! evidence is — that is [`super::confidence`]'s separate job (§13.1, §14.1).
//!
//! §13.4 is the guard the registry freezes per rule: a single HTTP 5xx or a
//! lone RST is a fact about one response or one segment, and its policy forbids
//! contextual escalation, so no amount of surrounding context lifts it to
//! Critical by itself.
use pcap_domain::{AnomalyFinding, DetectionRule, FindingQuality, RuleId, Severity};
use std::collections::BTreeMap;

/// How much corroborating support raises a severity by one level. Two
/// independent rules is the specification's bar for "context" (§13.3).
const ESCALATION_SUPPORT: usize = 2;

/// Computes the severity of one anomaly from the findings aggregated under it.
#[derive(Clone, Debug)]
pub struct SeverityAssessor {
    /// The policies the run's rule set carries, indexed by rule id, so a
    /// configuration override is honoured and an escalation guard survives.
    policies: BTreeMap<RuleId, pcap_domain::SeverityPolicy>,
}

impl SeverityAssessor {
    /// Indexes the rule set's severity policies.
    pub fn new(rules: &[DetectionRule]) -> Self {
        Self {
            policies: rules
                .iter()
                .map(|rule| (rule.rule_id.clone(), rule.severity_policy))
                .collect(),
        }
    }

    /// The severity a group of findings supports.
    ///
    /// The base is the strongest severity any finding claims; it is raised one
    /// level only when at least [`ESCALATION_SUPPORT`] independent rules back
    /// the anomaly and the rule that set the base allows contextual escalation.
    /// A finding whose own quality cannot support a conclusion never raises
    /// anything: an ambiguous reading is not evidence of impact.
    pub fn assess(&self, findings: &[AnomalyFinding]) -> Severity {
        let supporting: Vec<&AnomalyFinding> = findings
            .iter()
            .filter(|finding| finding.quality.supports_conclusion())
            .collect();
        let Some(strongest) = supporting
            .iter()
            .map(|finding| finding.severity)
            .max()
            .or_else(|| findings.first().map(|finding| finding.severity))
        else {
            return Severity::default();
        };
        let rules = self.distinct_rules(&supporting);
        if rules < ESCALATION_SUPPORT || strongest.is_advisory() || strongest == Severity::Critical
        {
            return strongest;
        }
        let guard = self
            .policy_of(&supporting, strongest)
            .is_some_and(|policy| policy.allows_contextual_escalation());
        if !guard {
            return strongest;
        }
        // Only a High that two independent rules back reaches Critical; a
        // Medium or Low gains a single step and no more (§13.3).
        match strongest {
            Severity::High => Severity::Critical,
            Severity::Medium => Severity::High,
            Severity::Low => Severity::Medium,
            _ => strongest,
        }
    }

    /// How many distinct rules contributed a supporting finding.
    fn distinct_rules(&self, findings: &[&AnomalyFinding]) -> usize {
        let mut ids: Vec<RuleId> = findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids.len()
    }

    /// The policy of one rule that reported the strongest severity, `None`
    /// when the run's rule set does not carry it (a stale finding id, which
    /// the assessor then treats as unescalatable rather than guessing).
    fn policy_of(
        &self,
        findings: &[&AnomalyFinding],
        strongest: Severity,
    ) -> Option<pcap_domain::SeverityPolicy> {
        findings
            .iter()
            .filter(|finding| finding.severity == strongest)
            .find_map(|finding| self.policies.get(&finding.rule_id).copied())
    }

    /// Whether a finding's quality is too thin to carry its severity into an
    /// aggregation, stated here so the aggregator and the report agree.
    pub fn counts_for_impact(finding: &AnomalyFinding) -> bool {
        finding.quality != FindingQuality::InsufficientData
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, AnomalyType, Confidence, FindingId, RuleGroup, RuleHit,
        RuleVersion, SeverityPolicy,
    };

    fn rule(number: u32, severity: Severity, escalation: bool) -> DetectionRule {
        let policy = if escalation {
            SeverityPolicy::new(severity)
        } else {
            SeverityPolicy::fixed(severity)
        };
        let mut rule = DetectionRule::new(
            RuleId::new(RuleGroup::Http, number).expect("valid id"),
            "test rule",
            "policy under test",
            AnomalyType::HttpServerError,
            RuleVersion::INITIAL,
            policy,
            pcap_domain::RuleExecutionScope::ProtocolExchange,
            Vec::new(),
        );
        rule.severity_policy = policy;
        rule
    }

    fn finding(number: u32, severity: Severity, quality: FindingQuality) -> AnomalyFinding {
        let hit = RuleHit::new(
            RuleId::new(RuleGroup::Http, number).expect("valid id"),
            RuleVersion::INITIAL,
            AnomalyType::HttpServerError,
            severity,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            "finding",
        )
        .quality(quality);
        AnomalyFinding::from_hit(FindingId::from_count(u64::from(number) + 1), hit)
    }

    #[test]
    fn a_single_error_status_keeps_the_severity_its_rule_declares() {
        let assessor = SeverityAssessor::new(&[rule(5, Severity::Medium, false)]);
        let findings = vec![finding(5, Severity::Medium, FindingQuality::Complete)];
        assert_eq!(assessor.assess(&findings), Severity::Medium);
    }

    #[test]
    fn a_guarded_rule_cannot_be_escalated_by_a_second_rule() {
        let assessor = SeverityAssessor::new(&[
            rule(5, Severity::High, false),
            rule(6, Severity::High, false),
        ]);
        let findings = vec![
            finding(5, Severity::High, FindingQuality::Complete),
            finding(6, Severity::High, FindingQuality::Complete),
        ];
        assert_eq!(
            assessor.assess(&findings),
            Severity::High,
            "§13.4: a lone 5xx is not lifted to Critical by co-occurrence"
        );
    }

    #[test]
    fn two_unguarded_high_rules_reach_critical_together() {
        let assessor =
            SeverityAssessor::new(&[rule(1, Severity::High, true), rule(2, Severity::High, true)]);
        let findings = vec![
            finding(1, Severity::High, FindingQuality::Complete),
            finding(2, Severity::High, FindingQuality::Partial),
        ];
        assert_eq!(assessor.assess(&findings), Severity::Critical);
    }

    #[test]
    fn one_rule_alone_never_escalates() {
        let assessor = SeverityAssessor::new(&[rule(1, Severity::Medium, true)]);
        let findings = vec![finding(1, Severity::Medium, FindingQuality::Complete)];
        assert_eq!(assessor.assess(&findings), Severity::Medium);
    }

    #[test]
    fn an_advisory_severity_is_never_raised_by_context() {
        let assessor =
            SeverityAssessor::new(&[rule(1, Severity::Low, true), rule(2, Severity::Low, true)]);
        let findings = vec![
            finding(1, Severity::Info, FindingQuality::Complete),
            finding(2, Severity::Low, FindingQuality::Complete),
        ];
        assert_eq!(
            assessor.assess(&findings),
            Severity::Low,
            "§13.2: a hint stays a hint however often it is seen"
        );
    }

    #[test]
    fn an_ambiguous_finding_does_not_carry_its_severity_into_the_group() {
        let assessor = SeverityAssessor::new(&[
            rule(1, Severity::High, true),
            rule(2, Severity::Medium, true),
        ]);
        let findings = vec![
            finding(1, Severity::High, FindingQuality::Ambiguous),
            finding(2, Severity::Medium, FindingQuality::Complete),
        ];
        assert_eq!(
            assessor.assess(&findings),
            Severity::Medium,
            "only one supported rule remains, so nothing escalates"
        );
    }

    #[test]
    fn severity_ignores_the_confidence_of_the_same_findings() {
        // The same two findings, one band apart in confidence: the severity is
        // identical, which is §13/§14's independence stated as a test.
        let assessor = SeverityAssessor::new(&[
            rule(1, Severity::Medium, true),
            rule(2, Severity::Medium, true),
        ]);
        let mut first = finding(1, Severity::Medium, FindingQuality::Complete);
        let mut second = finding(2, Severity::Medium, FindingQuality::Complete);
        let confident = Confidence::new(0.95, Vec::new());
        first.confidence = confident.clone();
        second.confidence = Confidence::new(0.05, Vec::new());
        let thin = assessor.assess(&[first.clone(), second.clone()]);
        first.confidence = confident.clone();
        second.confidence = confident;
        let strong = assessor.assess(&[first, second]);
        assert_eq!(thin, strong);
    }
}
