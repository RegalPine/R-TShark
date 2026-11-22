//! Resource facts one deployment runs under (PCAP-SD-012 section 4).
pub mod budget;
pub use budget::{ResourceBudget, DEFAULT_TRACKED_FLOWS, DEFAULT_TRACKED_SESSIONS};
