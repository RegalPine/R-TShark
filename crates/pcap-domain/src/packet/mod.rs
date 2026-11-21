//! Packet record and protocol tree concepts.
pub mod model;
pub mod observation;

pub use model::{
    Endpoint, EndpointKind, PacketDetail, PacketNumber, PacketRecord, ProtocolField, ProtocolLayer,
};
pub use observation::{
    ApplicationObservation, FrameObservation, LinkObservation, NetworkObservation,
    ObservationIssues, PacketObservation, PacketQuality, PacketTimestamp, TcpObservation,
    TransportObservation, UdpObservation, BASE_PROTOCOLS,
};
