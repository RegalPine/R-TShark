//! Anomaly detection vocabulary (PCAP-SD-005 §4~§18).
//!
//! A3.1 settled the identity and severity vocabulary; A3.2 adds the rule
//! definition model; A3.4~A3.8b add the rule predicates; the aggregation
//! (deduplication, relation, lifecycle) types are declared here so a finding,
//! an anomaly and their relations agree on naming before the orchestrator
//! computes them.
pub mod category;
pub mod confidence;
pub mod counter_evidence;
pub mod dedup;
pub mod entity;
pub mod finding;
pub mod lifecycle;
pub mod relation;
pub mod rule;
pub mod rules;
pub mod severity;
pub mod timeout;

pub use category::{AnomalyCategory, AnomalyType, UnknownAnomalyType};
pub use confidence::{Confidence, ConfidenceFactor, ConfidencePolicy, SeverityPolicy};
pub use counter_evidence::{CounterEvidence, CounterEvidenceImpact};
pub use dedup::{AnomalyDeduplicationKey, TimeBucket, TimeBucketWidth};
pub use entity::{Anomaly, AnomalyEntityReference, AnomalyId};
pub use finding::{
    AnomalyAttributes, AnomalyFinding, AttributeValue, FindingId, FindingQuality, RuleHit,
};
pub use lifecycle::{AnomalyLifecycle, AnomalyLifecycleState};
pub use relation::{AnomalyRelation, AnomalyRelationType};
pub use rule::{
    DetectionRule, InvalidRuleVersion, ObservationRequirement, ObservationType, ObservationWindow,
    RuleExecutionScope, RuleGroup, RuleId, RuleIdError, RuleInput, RuleTarget, RuleVersion,
};
pub use rules::{
    DetectionResourcePolicy, DetectionThresholds, DnsThresholds, HttpThresholds,
    PerformanceThresholds, ResourcePolicyError, RuleTuningSnapshot, TcpThresholds, TlsThresholds,
};
pub use severity::{InvalidSeverity, Severity};
pub use timeout::{TimeoutDetector, TimeoutKind, TimeoutVerdict};
