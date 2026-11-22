//! Stage orchestration over a dependency chain (PCAP-PLAN-001 A5.3,
//! PCAP-SD-008 §8, §9, §14).
//!
//! [`executor`] runs one stage against one [`StageContext`] and records the
//! disposition it reached; [`scheduler`] launches the stages whose
//! dependencies are ready, at most a bounded number at a time, and applies
//! the specification's failure policy when a stage does not finish. Neither
//! module knows what a stage computes: they schedule the vocabulary the
//! ports declare, so the same engine drives every target set.
pub mod executor;
pub mod scheduler;

pub use executor::{execute_stage, StageDisposition, StageExecution};
pub use scheduler::{StageFailurePolicy, StageScheduler, DEFAULT_MAX_PARALLEL_STAGES};
