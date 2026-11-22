//! Diagnosis-side infrastructure (PCAP-SD-006 §6/§7, PCAP-PLAN-001 DR-020):
//! the built-in hypothesis rules and the weighted scoring policy.
//!
//! The rule set and the weight table are static knowledge the domain models
//! only as templates; registering them and computing scores are capabilities
//! the application borrows through the ports, so the domain stays a pure
//! model and the policy stays swappable.
pub mod rules;
pub mod scoring;
pub mod timeline;

pub use rules::BuiltinHypothesisRules;
pub use scoring::WeightedScoringPolicy;
pub use timeline::{TimelineBuild, TimelineEngine, TimelineInputs};
