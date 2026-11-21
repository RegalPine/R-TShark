//! Anomaly detection vocabulary: severity and rule identity. Finding
//! aggregation and confidence scoring arrive with PCAP-PLAN-001 A3.
pub mod rule;
pub mod severity;

pub use rule::{RuleGroup, RuleId, RuleIdError, RuleVersion};
pub use severity::{InvalidSeverity, Severity};
