//! Execution machinery shared by the use cases.
//!
//! [`scan`] owns the single rule for reading a record stream honestly,
//! [`registry`] owns the lifecycle of the analyses a client runs asynchronously
//! and [`pipeline`] owns the stage vocabulary a future orchestrator plans
//! against. None of them knows anything about TShark, JSON or the wire protocol.
pub mod detection;
pub mod diagnosis;
pub mod exchange;
pub mod pipeline;
pub mod registry;
pub mod scan;
pub mod transport;

pub use detection::{analyse_anomalies, count_severity};
pub use diagnosis::{DiagnosisOutcome, DiagnosticSettings};
pub use exchange::{analyse_exchanges, ExchangeAnalysisOutcome, ExchangeConfig, ExchangeIssue};
pub use pipeline::{CatalogError, StageCatalog, StagePlan};
pub use registry::{
    ProgressReporter, TaskCompletion, TaskOutcome, TaskRegistry, TaskReport, TaskResult,
    DEFAULT_CANCEL_GRACE, DEFAULT_MAX_TASKS,
};
pub use scan::{is_record_defect, scan, stop_reason, ScanReport};
pub use transport::{
    analyse_transport, TransportAnalysisConfig, TransportAnalysisOutcome, UdpAnalysisSummary,
};
