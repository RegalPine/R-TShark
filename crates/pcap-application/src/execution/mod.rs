//! Execution machinery shared by the use cases.
//!
//! [`scan`] owns the single rule for reading a record stream honestly, and
//! [`registry`] owns the lifecycle of the analyses a client runs asynchronously.
//! Neither knows anything about TShark, JSON or the wire protocol.
pub mod registry;
pub mod scan;

pub use registry::{
    ProgressReporter, TaskCompletion, TaskOutcome, TaskRegistry, TaskReport, TaskResult,
    DEFAULT_CANCEL_GRACE, DEFAULT_MAX_TASKS,
};
pub use scan::{is_record_defect, scan, stop_reason, ScanReport};
