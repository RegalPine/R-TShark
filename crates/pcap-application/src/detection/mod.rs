//! The detection orchestration of PCAP-SD-005 §6 and §13~§18.
//!
//! The rule *predicates* live in the domain (`pcap-domain::anomaly::rules`):
//! they are pure functions of a fact and a threshold. Everything that decides
//! *what a run means* lives here — which rules were executed and on what, how
//! severity and confidence are computed independently of each other, how
//! findings are deduplicated, aggregated, related, and how the run reports the
//! coverage it achieved instead of implying an absence it never tested (§18.2).
//!
//! The layering SD-005 §2.1 draws and the components §3.2 lists sit as
//! follows, so the architecture and the upstream and downstream duties are
//! stated in code and not only in the specification:
//!
//! - **L1 protocol observation** and **L2 behaviour reconstruction** are A1's
//!   and A2's finished work. This layer reads their facts and never decodes a
//!   packet itself.
//! - **L3 anomaly detection** is `pcap-domain::anomaly::rules` (the predicates)
//!   together with this module (the run) and `pcap-infrastructure::detection`
//!   (the registry, the finding index, the evidence index, the artifact store).
//! - **L4 diagnostic evaluation** is A4's. It consumes the anomaly, relation,
//!   evidence and coverage report this module emits, which is why nothing here
//!   names a cause: a finding says what was seen, never why it happened
//!   (§23.15).
//!
//! Each of the twelve components §3.2 names has exactly one home:
//!
//! - Observation Adapter and Context Builder: `execution::detection::build_context`
//!   feeding `detection::context::EvaluationContext`.
//! - Rule Registry: `pcap_infrastructure::detection::rule_registry`.
//! - Rule Planner: the registry's own order, narrowed per request by
//!   `detection::context::RequestFilter`.
//! - Rule Executor: `execution::detection::execute_table` over
//!   `detection::context::execute_rule`.
//! - Anomaly Evaluator: `pcap_domain::AnomalyFinding::from_hit`.
//! - Deduplication Engine: `detection::deduplication`.
//! - Correlation Engine: `detection::correlation`.
//! - Severity Evaluator: `detection::severity`.
//! - Confidence Evaluator: `detection::confidence`.
//! - Evidence Manager: the ids `detection::aggregation` issues, held by
//!   `pcap_ports::evidence` and implemented in
//!   `pcap_infrastructure::detection::{evidence_index, artifact_store}`.
//! - Finding Aggregator: `detection::aggregation`.
//!
//! `detection::coverage` has no §3.2 counterpart: §18 requires a statement of
//! what was not judged, and it is reported rather than evaluated.
pub mod aggregation;
pub mod confidence;
pub mod context;
pub mod correlation;
pub mod coverage;
pub mod deduplication;
pub mod service;
pub mod severity;

pub use aggregation::{aggregate, AggregatedFindings, EvidenceCitation, EvidenceLocator};
pub use confidence::ConfidenceAssessor;
pub use context::{
    execute_rule, EvaluationContext, FlowObservation, RequestFilter, RuleOutcome, SkipReason,
};
pub use correlation::{relate, RelatedAnomalies};
pub use coverage::{CoverageReport, RuleCoverage, RuleStatus};
pub use deduplication::{DeduplicationOutcome, Deduplicator, FindingGroup};
pub use service::{
    AnomalyService, ConfigurationSnapshot, DetectionOutcome, DetectionRequest, DetectionSummary,
};
pub use severity::SeverityAssessor;
