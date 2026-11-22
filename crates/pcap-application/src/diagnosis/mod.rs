//! The diagnostic intelligence layer (PCAP-SD-006 §3~§10, PCAP-PLAN-001
//! A4.2 and A4.4~A4.6).
//!
//! Three pieces live here: the seven-dimension correlator that ties one
//! run's anomalies into clusters, the per-hypothesis evidence evaluator that
//! classifies observations into the six outcomes, and the service that
//! orchestrates the six layers (context → generation → evaluation →
//! competition → determination → explanation). The scoring policy and the
//! rule registration live in infrastructure (DR-020); this crate only calls
//! them through the ports.
pub mod correlator;
pub mod evidence;
pub mod service;
pub mod snapshot;

pub use correlator::{correlate, CorrelationCluster, CorrelationDimension};
pub use evidence::EvidenceVerdict;
pub use service::{DiagnosticRequest, DiagnosticService};
pub use snapshot::SnapshotFacts;
