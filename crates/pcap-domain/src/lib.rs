//! Engine-independent network capture concepts.
//!
//! Models are grouped by the question they answer: what a capture is
//! ([`capture`]), what a record is ([`packet`]), how records group into flows
//! ([`flow`]) and TCP sessions ([`session`]), how transport behaviour reads
//! ([`transport`]), how requests pair with responses ([`exchange`]), what
//! deviates from normal ([`anomaly`]), what that means ([`diagnosis`]), what
//! evidence supports the claim ([`evidence`]), when it happened
//! ([`timeline`]), and how all of it is presented ([`report`]). How an
//! analysis task and the stages inside it live ([`task`]), and how results
//! declare their coverage ([`result`]). Shared typed quantities live in
//! [`shared`].
//!
//! The troubleshooting modules are the vocabulary that later phases of
//! PCAP-PLAN-001 fill in: each states the specification section it comes from
//! and the phase that implements the computation, so the crate boundary, the
//! module names and the stable labels are settled once instead of per phase.
//!
//! The crate performs no IO and depends on no serialization: engine and wire
//! formats are the job of the adapters.
pub mod anomaly;
pub mod capture;
pub mod diagnosis;
pub mod error;
pub mod evidence;
pub mod exchange;
pub mod flow;
pub mod packet;
pub mod report;
pub mod result;
pub mod session;
pub mod shared;
pub mod task;
pub mod timeline;
pub mod transport;

pub use anomaly::rule::{RuleGroup, RuleId, RuleIdError, RuleVersion};
pub use anomaly::severity::{InvalidSeverity, Severity};
pub use capture::model::{CaptureFormat, CaptureResource, CaptureSource};
pub use diagnosis::confidence::{ConfidenceLevel, ValidationStatus};
pub use error::DomainError;
pub use evidence::reference::{
    EvidenceId, EvidenceQuality, EvidenceRef, EvidenceSourceRef, EvidenceType,
};
pub use exchange::model::{ExchangeId, ExchangeQuality, ExchangeState};
pub use flow::model::{BidirectionalFlow, DirectionalComponent, FlowDirection, FlowKey};
pub use flow::service::{direction_of, flow_key, protocol_label, rank_flows, UNKNOWN_PROTOCOL};
pub use packet::model::{
    Endpoint, EndpointKind, PacketDetail, PacketNumber, PacketRecord, ProtocolField, ProtocolLayer,
};
pub use report::model::ReportSection;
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
pub use task::pipeline::{ArtifactKind, ArtifactLifecycle, StageKind};
pub use timeline::event::{EventSource, TimelineEventId, TimelineScope};
