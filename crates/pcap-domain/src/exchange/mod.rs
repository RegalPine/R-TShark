//! Protocol request/response interactions: state and quality vocabulary.
//! The exchange engine that produces them arrives with PCAP-PLAN-001 A2.
pub mod model;

pub use model::{ExchangeId, ExchangeQuality, ExchangeState};
