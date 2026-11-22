//! Execution machinery shared by the use cases.
//!
//! [`scan`] owns the single rule for reading a record stream honestly,
//! [`registry`] owns the lifecycle of the analyses a client runs asynchronously,
//! [`pipeline`] owns the stage vocabulary, [`stages`] the nine implementations
//! that run it and [`artifacts`] the run workspace they exchange values
//! through. [`plan`] binds the two into one validated execution plan and
//! [`run`] drives a plan over the scheduler to one task result. None of
//! them knows anything about TShark, JSON or the wire protocol.
pub mod artifacts;
pub mod detection;
pub mod diagnosis;
pub mod exchange;
pub mod pipeline;
pub mod plan;
pub mod registry;
pub mod run;
pub mod scan;
pub mod stages;
pub mod transport;

pub use artifacts::{keys, RunArtifacts, RunParameters};
pub use detection::{analyse_anomalies, count_severity};
pub use diagnosis::{DiagnosisOutcome, DiagnosticSettings};
pub use exchange::{analyse_exchanges, ExchangeAnalysisOutcome, ExchangeConfig, ExchangeIssue};
pub use pipeline::{CatalogError, StageCatalog, StagePlan};
pub use plan::{ExecutionPlan, PlanError, StageBinding};
pub use registry::{
    ProgressReporter, TaskCompletion, TaskOutcome, TaskRegistry, TaskReport, TaskResult,
    DEFAULT_CANCEL_GRACE, DEFAULT_MAX_TASKS,
};
pub use run::{
    PipelineRun, StageWiring, ANOMALY_TARGETS, DIAGNOSIS_TARGETS, FLOW_TARGETS, SESSION_TARGETS,
};
pub use scan::{is_record_defect, scan, stop_reason, ScanReport};
pub use stages::{RegistryError, StageRegistry};
pub use transport::{
    analyse_transport, TransportAnalysisConfig, TransportAnalysisOutcome, UdpAnalysisSummary,
};
