//! Timeline vocabulary: identifiers, sources, scopes, event types and the
//! timeline aggregate. The engine that fills them arrives with
//! PCAP-PLAN-001 A4.7 (PCAP-SD-007 §5).
pub mod event;
pub mod model;
pub mod quality;

pub use event::{
    EventGroup, EventSource, EventType, TimelineEvent, TimelineEventId, TimelineScope,
};
pub use model::{Timeline, TimelineId};
pub use quality::TimelineQuality;
