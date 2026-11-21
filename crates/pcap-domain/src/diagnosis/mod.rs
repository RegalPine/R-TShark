//! Fault diagnosis vocabulary: verification status and confidence bands.
//! The correlator, hypothesis templates and findings arrive with
//! PCAP-PLAN-001 A4.
pub mod confidence;

pub use confidence::{ConfidenceLevel, ValidationStatus};
