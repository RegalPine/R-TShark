//! Engine-independent network capture concepts.
//!
//! Models are grouped by the question they answer: what a capture is
//! ([`capture`]), what a record is ([`packet`]), how records group into flows
//! ([`flow`]) and TCP sessions ([`session`]), how an analysis task lives
//! ([`task`]), and how results declare their coverage ([`result`]). Shared
//! typed quantities live in [`shared`].
//!
//! The crate performs no IO and depends on no serialization: engine and wire
//! formats are the job of the adapters.
pub mod capture;
pub mod error;
pub mod flow;
pub mod packet;
pub mod result;
pub mod session;
pub mod shared;
pub mod task;

pub use capture::model::{CaptureFormat, CaptureResource, CaptureSource};
pub use error::DomainError;
pub use flow::model::{BidirectionalFlow, DirectionalComponent, FlowDirection, FlowKey};
pub use flow::service::{direction_of, flow_key, protocol_label, rank_flows, UNKNOWN_PROTOCOL};
pub use packet::model::{
    Endpoint, EndpointKind, PacketDetail, PacketNumber, PacketRecord, ProtocolField, ProtocolLayer,
};
pub use result::model::{AnalysisResult, AnalysisScope};
pub use result::service::{
    CategoryTotals, RankedCategory, RankedCounter, StatisticsGrouping, CAPTURED_BYTE_DEFINITION,
    ORIGINAL_BYTE_DEFINITION, OVERFLOW_CATEGORY, PACKET_DEFINITION,
};
pub use session::model::{
    flags, HandshakeStatus, LifecycleStatus, TcpSessionKey, TcpSessionObservation,
};
pub use session::service::{is_tcp, observe as observe_session_record, session_of};
pub use shared::value_objects::{
    ByteCount, CaptureResourceId, Completeness, DissectionStatus, PacketCount, PacketId,
    TerminationReason, Timestamp,
};
pub use task::model::{TaskProgress, TaskStatus};
