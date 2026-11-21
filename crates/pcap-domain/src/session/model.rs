//! TCP session observations. Every label describes recorded evidence only;
//! absent evidence is reported as not observed rather than inferred.
use crate::flow::model::FlowDirection;
use crate::packet::model::{Endpoint, PacketRecord};
use crate::shared::value_objects::{ByteCount, PacketCount, Timestamp};
use crate::DomainError;
use std::fmt;

/// TCP control bits the session model reasons about.
pub mod flags {
    pub const FIN: u16 = 0x01;
    pub const SYN: u16 = 0x02;
    pub const RST: u16 = 0x04;
    pub const ACK: u16 = 0x10;
}

/// Endpoint pair of a session, stored in canonical order so both directions
/// collapse onto the same observation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TcpSessionKey {
    pub a: Endpoint,
    pub b: Endpoint,
}

impl TcpSessionKey {
    /// Orders the observed endpoints and reports which side the packet came from.
    pub fn from_observation(
        source: Endpoint,
        destination: Endpoint,
    ) -> Result<(Self, FlowDirection), DomainError> {
        if source == destination {
            return Err(DomainError::IdenticalFlowEndpoints);
        }
        if source <= destination {
            Ok((
                Self {
                    a: source,
                    b: destination,
                },
                FlowDirection::Forward,
            ))
        } else {
            Ok((
                Self {
                    a: destination,
                    b: source,
                },
                FlowDirection::Reverse,
            ))
        }
    }

    pub fn session_id(&self) -> String {
        format!("{}-{}", self.a.display(), self.b.display())
    }
}

/// How much of the handshake the capture actually shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandshakeStatus {
    /// No SYN was seen in either direction.
    NotObserved,
    /// SYN was seen but the matching SYN/ACK never appeared.
    Incomplete,
    /// A SYN and the SYN/ACK answering it were both recorded.
    SynSynAckObserved,
}

/// Lifecycle evidence recorded for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LifecycleStatus {
    /// No packet was recorded for this pair.
    NotObserved,
    /// Neither a full close nor a reset was recorded.
    Incomplete,
    /// FIN was recorded from both endpoints.
    ClosedObserved,
    /// A reset was recorded in either direction.
    Reset,
}

impl HandshakeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not_observed",
            Self::Incomplete => "incomplete",
            Self::SynSynAckObserved => "syn_synack_observed",
        }
    }
}

impl LifecycleStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not_observed",
            Self::Incomplete => "incomplete",
            Self::ClosedObserved => "closed_observed",
            Self::Reset => "reset",
        }
    }
}

impl fmt::Display for HandshakeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for LifecycleStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Counts one more occurrence of an observed event without wrapping.
const fn bump(count: PacketCount) -> PacketCount {
    PacketCount(count.get().saturating_add(1))
}

/// Counters observed for one TCP endpoint pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpSessionObservation {
    pub key: TcpSessionKey,
    pub packets: PacketCount,
    pub captured_bytes: ByteCount,
    pub syn_a: PacketCount,
    pub syn_b: PacketCount,
    pub syn_ack_a: PacketCount,
    pub syn_ack_b: PacketCount,
    pub fin_a: PacketCount,
    pub fin_b: PacketCount,
    pub rst_a: PacketCount,
    pub rst_b: PacketCount,
    pub retransmission_packets: PacketCount,
    pub out_of_order_packets: PacketCount,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
}

impl TcpSessionObservation {
    pub fn new(key: TcpSessionKey) -> Self {
        Self {
            key,
            packets: PacketCount::zero(),
            captured_bytes: ByteCount::zero(),
            syn_a: PacketCount::zero(),
            syn_b: PacketCount::zero(),
            syn_ack_a: PacketCount::zero(),
            syn_ack_b: PacketCount::zero(),
            fin_a: PacketCount::zero(),
            fin_b: PacketCount::zero(),
            rst_a: PacketCount::zero(),
            rst_b: PacketCount::zero(),
            retransmission_packets: PacketCount::zero(),
            out_of_order_packets: PacketCount::zero(),
            first_seen: Timestamp::Unknown,
            last_seen: Timestamp::Unknown,
        }
    }

    pub fn session_id(&self) -> String {
        self.key.session_id()
    }

    pub fn syn_packets(&self) -> PacketCount {
        PacketCount(self.syn_a.get().saturating_add(self.syn_b.get()))
    }

    pub fn syn_ack_packets(&self) -> PacketCount {
        PacketCount(self.syn_ack_a.get().saturating_add(self.syn_ack_b.get()))
    }

    pub fn fin_packets(&self) -> PacketCount {
        PacketCount(self.fin_a.get().saturating_add(self.fin_b.get()))
    }

    pub fn rst_packets(&self) -> PacketCount {
        PacketCount(self.rst_a.get().saturating_add(self.rst_b.get()))
    }

    /// Absorbs one TCP record into the observation.
    pub fn record(&mut self, packet: &PacketRecord, direction: FlowDirection) {
        self.packets = PacketCount(self.packets.get().saturating_add(1));
        self.captured_bytes = self.captured_bytes.saturating_add(packet.captured_length);
        self.first_seen = Timestamp::earliest(Some(self.first_seen), packet.timestamp);
        self.last_seen = Timestamp::latest(Some(self.last_seen), packet.timestamp);
        if packet.retransmission {
            self.retransmission_packets =
                PacketCount(self.retransmission_packets.get().saturating_add(1));
        }
        if packet.out_of_order {
            self.out_of_order_packets =
                PacketCount(self.out_of_order_packets.get().saturating_add(1));
        }
        let Some(bits) = packet.tcp_flags else {
            return;
        };
        // `a` is the canonically first endpoint, so a forward record was sent by `a`.
        let from_a = direction == FlowDirection::Forward;
        if bits & flags::SYN != 0 {
            if bits & flags::ACK != 0 {
                if from_a {
                    self.syn_ack_a = bump(self.syn_ack_a);
                } else {
                    self.syn_ack_b = bump(self.syn_ack_b);
                }
            } else if from_a {
                self.syn_a = bump(self.syn_a);
            } else {
                self.syn_b = bump(self.syn_b);
            }
        }
        if bits & flags::FIN != 0 {
            if from_a {
                self.fin_a = bump(self.fin_a);
            } else {
                self.fin_b = bump(self.fin_b);
            }
        }
        if bits & flags::RST != 0 {
            if from_a {
                self.rst_a = bump(self.rst_a);
            } else {
                self.rst_b = bump(self.rst_b);
            }
        }
    }

    pub fn handshake_observed(&self) -> bool {
        (self.syn_a.get() > 0 && self.syn_ack_b.get() > 0)
            || (self.syn_b.get() > 0 && self.syn_ack_a.get() > 0)
    }

    pub fn handshake_status(&self) -> HandshakeStatus {
        if self.syn_packets() == PacketCount::zero() {
            HandshakeStatus::NotObserved
        } else if self.handshake_observed() {
            HandshakeStatus::SynSynAckObserved
        } else {
            HandshakeStatus::Incomplete
        }
    }

    pub fn lifecycle_status(&self) -> LifecycleStatus {
        if self.packets == PacketCount::zero() {
            LifecycleStatus::NotObserved
        } else if self.rst_packets() != PacketCount::zero() {
            LifecycleStatus::Reset
        } else if self.fin_a != PacketCount::zero() && self.fin_b != PacketCount::zero() {
            LifecycleStatus::ClosedObserved
        } else {
            LifecycleStatus::Incomplete
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::model::PacketNumber;
    use crate::shared::value_objects::DissectionStatus;

    fn a() -> Endpoint {
        Endpoint::network("10.0.0.1", Some(1234))
    }

    fn b() -> Endpoint {
        Endpoint::network("10.0.0.2", Some(443))
    }

    fn tcp(direction: FlowDirection, tcp_flags: Option<u16>, at: i64) -> PacketRecord {
        let (source, destination) = match direction {
            FlowDirection::Forward => (a(), b()),
            FlowDirection::Reverse => (b(), a()),
        };
        PacketRecord {
            number: PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::micros(at),
            source,
            destination,
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(60),
            original_length: ByteCount(60),
            tcp_flags,
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: None,
        }
    }

    fn new_session() -> TcpSessionObservation {
        let (key, _) = TcpSessionKey::from_observation(a(), b()).expect("distinct endpoints");
        TcpSessionObservation::new(key)
    }

    #[test]
    fn both_directions_land_on_the_same_session() {
        let (forward, direction) = TcpSessionKey::from_observation(a(), b()).expect("valid");
        let (backward, reverse) = TcpSessionKey::from_observation(b(), a()).expect("valid");
        assert_eq!(forward, backward);
        assert_eq!(direction, FlowDirection::Forward);
        assert_eq!(reverse, FlowDirection::Reverse);
        assert_eq!(forward.session_id(), "10.0.0.1:1234-10.0.0.2:443");
        assert!(matches!(
            TcpSessionKey::from_observation(a(), a()),
            Err(DomainError::IdenticalFlowEndpoints)
        ));
    }

    #[test]
    fn a_completed_handshake_and_close_are_reported_as_observed() {
        let mut session = new_session();
        session.record(
            &tcp(FlowDirection::Forward, Some(0x02), 10),
            FlowDirection::Forward,
        );
        session.record(
            &tcp(FlowDirection::Reverse, Some(0x12), 20),
            FlowDirection::Reverse,
        );
        session.record(
            &tcp(FlowDirection::Forward, Some(0x10), 30),
            FlowDirection::Forward,
        );
        assert_eq!(
            session.handshake_status(),
            HandshakeStatus::SynSynAckObserved
        );
        assert!(session.handshake_observed());
        assert_eq!(session.lifecycle_status(), LifecycleStatus::Incomplete);
        assert_eq!(session.packets, PacketCount(3));
        assert_eq!(session.captured_bytes, ByteCount(180));
        assert_eq!(session.first_seen, Timestamp::micros(10));
        assert_eq!(session.last_seen, Timestamp::micros(30));

        session.record(
            &tcp(FlowDirection::Forward, Some(0x01), 40),
            FlowDirection::Forward,
        );
        session.record(
            &tcp(FlowDirection::Reverse, Some(0x01), 50),
            FlowDirection::Reverse,
        );
        assert_eq!(session.lifecycle_status(), LifecycleStatus::ClosedObserved);
        assert_eq!(session.fin_packets(), PacketCount(2));
        assert_eq!(session.fin_a, PacketCount(1));
        assert_eq!(session.fin_b, PacketCount(1));
    }

    #[test]
    fn a_half_open_handshake_stays_incomplete() {
        let mut session = new_session();
        session.record(
            &tcp(FlowDirection::Forward, Some(0x02), 10),
            FlowDirection::Forward,
        );
        assert_eq!(session.handshake_status(), HandshakeStatus::Incomplete);
        assert_eq!(session.syn_packets(), PacketCount(1));
        assert_eq!(session.syn_a, PacketCount(1), "a forward SYN comes from a");
        assert_eq!(session.syn_b, PacketCount::zero());
    }

    #[test]
    fn reset_dominates_the_lifecycle() {
        let mut session = new_session();
        session.record(
            &tcp(FlowDirection::Forward, Some(0x11), 10),
            FlowDirection::Forward,
        );
        session.record(
            &tcp(FlowDirection::Reverse, Some(0x04), 20),
            FlowDirection::Reverse,
        );
        assert_eq!(session.lifecycle_status(), LifecycleStatus::Reset);
        assert_eq!(session.rst_b, PacketCount(1));
    }

    #[test]
    fn empty_and_unflagged_sessions_are_not_observed() {
        let session = new_session();
        assert_eq!(session.handshake_status(), HandshakeStatus::NotObserved);
        assert_eq!(session.lifecycle_status(), LifecycleStatus::NotObserved);
        assert_eq!(session.handshake_status().as_str(), "not_observed");
        assert_eq!(session.lifecycle_status().as_str(), "not_observed");

        let mut data_only = new_session();
        data_only.record(
            &tcp(FlowDirection::Forward, None, 10),
            FlowDirection::Forward,
        );
        let mut retransmitted = tcp(FlowDirection::Forward, Some(0x18), 20);
        retransmitted.retransmission = true;
        retransmitted.out_of_order = true;
        data_only.record(&retransmitted, FlowDirection::Forward);
        assert_eq!(data_only.handshake_status(), HandshakeStatus::NotObserved);
        assert_eq!(data_only.packets, PacketCount(2));
        assert_eq!(data_only.retransmission_packets, PacketCount(1));
        assert_eq!(data_only.out_of_order_packets, PacketCount(1));
    }

    #[test]
    fn labels_are_the_contract_strings() {
        assert_eq!(
            HandshakeStatus::SynSynAckObserved.as_str(),
            "syn_synack_observed"
        );
        assert_eq!(LifecycleStatus::ClosedObserved.as_str(), "closed_observed");
        assert_eq!(LifecycleStatus::Reset.to_string(), "reset");
    }
}
