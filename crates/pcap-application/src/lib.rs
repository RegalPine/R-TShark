//! Use case orchestration.
//!
//! Each question a client can ask has one service ([`services`]), each long
//! running answer has one lifecycle owner ([`execution`]), and the vocabulary
//! shared by them is in [`error`]. The layer depends on ports only: it never
//! names an engine, a file format or a wire protocol, and it never returns a
//! serialized value, so the same services serve any transport.
//!
//! Reading is always streaming and always honest. A use case consumes records
//! as the engine produces them, folds them into a bounded accumulator and
//! reports the coverage it measured: how many records were read, how many
//! failed to decode and why the reading stopped.
pub mod detection;
pub mod diagnosis;
pub mod error;
pub mod execution;
pub mod report;
pub mod services;

pub use detection::{
    AnomalyService, ConfidenceAssessor, ConfigurationSnapshot, CoverageReport, Deduplicator,
    DetectionOutcome, DetectionRequest, DetectionSummary, EvaluationContext, EvidenceCitation,
    RuleCoverage, RuleOutcome, RuleStatus, SeverityAssessor, SkipReason,
};
pub use diagnosis::{
    correlate, CorrelationCluster, CorrelationDimension, DiagnosticRequest, DiagnosticService,
    EvidenceVerdict,
};
pub use error::{domain_error, from_domain};
pub use execution::detection::{analyse_anomalies, count_severity};
pub use execution::diagnosis::{DiagnosisOutcome, DiagnosticSettings};
pub use execution::exchange::{
    analyse_exchanges, ExchangeAnalysisOutcome, ExchangeConfig, ExchangeIssue,
};
pub use execution::pipeline::{CatalogError, StageCatalog, StagePlan};
pub use execution::registry::{
    ProgressReporter, TaskCompletion, TaskOutcome, TaskRegistry, TaskReport, TaskResult,
    DEFAULT_CANCEL_GRACE, DEFAULT_MAX_TASKS,
};
pub use execution::run::{
    PipelineRun, StageWiring, ANOMALY_TARGETS, DIAGNOSIS_TARGETS, FLOW_TARGETS, SESSION_TARGETS,
};
pub use execution::scan::{is_record_defect, scan, stop_reason, ScanReport};
pub use execution::transport::{
    analyse_transport, FlowFactBook, TransportAnalysisConfig, TransportAnalysisOutcome,
    UdpAnalysisSummary, MAX_FACTS_PER_FLOW,
};
pub use report::ReportLimits;
pub use services::capture::{CaptureFacts, CaptureService};
pub use services::evidence::{
    EvidenceAnswer, EvidenceProvenance, EvidenceService, RelatedConclusion, MAX_RELATED_CONCLUSIONS,
};
pub use services::flow::{FlowAnalysis, FlowService};
pub use services::packet::{PacketPage, PacketService};
pub use services::session::{SessionAnalysis, SessionBreakdown, SessionService};
pub use services::statistics::{StatisticsService, TrafficStatistics};
pub use services::task::{
    anomalies_of, diagnosis_of, flows_of, sessions_of, TaskAccepted, TaskService,
};
pub use services::{
    AggregateLimits, RequestScope, DEFAULT_RECORD_BUDGET, MAX_FILTER_BYTES, MAX_OFFSET,
    MAX_PAGE_WINDOW,
};

// Not every fixture is used by every test target, and the fakes are written to
// be read as a description of the ports rather than as a minimal stub set.
#[cfg(test)]
#[allow(dead_code)]
mod support;
