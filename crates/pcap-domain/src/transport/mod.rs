//! Transport-layer behaviour facts: TCP sequence space, connection lifecycle,
//! retransmission, acknowledgements, receive windows and round-trip estimates.
//!
//! The behaviour itself is computed while observations are reconstructed, not
//! here (PCAP-PLAN-001 A1.6~A1.9, PCAP-SD-003 §8~§11). This module is the
//! reserved home for the typed facts those steps emit so that later phases do
//! not have to invent a place for them, and it states the one rule the compute
//! must obey: it reports observed behaviour, never an anomaly conclusion
//! (PCAP-SD-003 §2, PCAP-SD-005 §2).
//!
//! [`sequence`] unfolds the 32 bit ring into positions a retransmission can be
//! decided on, [`state`] walks the observed lifecycle of a connection,
//! [`acknowledgment`] counts duplicate acknowledgements, [`window`] measures
//! advertised space, [`rtt`] applies Karn's rule to round trips, and
//! [`facts`] reduces standardized observations into the facts themselves.
pub mod acknowledgment;
pub mod facts;
pub mod rtt;
pub mod sequence;
pub mod state;
pub mod window;

pub use acknowledgment::{
    AckFact, AcknowledgementObservation, AcknowledgementTracker, DUPLICATE_ACK_THRESHOLD,
};
pub use facts::{
    observation_direction, EngineEvidence, TcpBehaviourFact, TransportFlowState,
    TransportFlowSummary,
};
pub use rtt::{RttEstimator, RttMeasurement, RttStatistics, SampleOutcome};
pub use sequence::{
    seq_delta, seq_ge, seq_gt, seq_le, seq_lt, PayloadRanges, Placement, SequenceAnchor,
    DEFAULT_RANGE_LIMIT, HALF_RING,
};
pub use state::{
    ConnectOutcome, ConnectionEvent, ConnectionFact, ConnectionPhase, ConnectionStateMachine,
};
pub use window::{
    elapsed_micros, WindowAdvertisement, WindowFact, WindowObserver, WINDOW_DEFINITION,
};
