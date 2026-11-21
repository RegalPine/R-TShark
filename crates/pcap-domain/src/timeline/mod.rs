//! Timeline event vocabulary: identifiers, sources and scopes.
//! The timeline engine that fills them arrives with PCAP-PLAN-001 A4.7.
pub mod event;

pub use event::{EventSource, TimelineEventId, TimelineScope};
