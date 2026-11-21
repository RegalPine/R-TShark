//! Session classification rules: which records belong to a TCP session and
//! which side of the canonical pair they were observed from.
use crate::flow::model::FlowDirection;
use crate::packet::model::{Endpoint, EndpointKind, PacketRecord};
use crate::session::model::{TcpSessionKey, TcpSessionObservation};
use crate::DomainError;
use std::collections::BTreeMap;

/// True when the engine dissected the record as TCP.
pub fn is_tcp(record: &PacketRecord) -> bool {
    record.transport() == Some("tcp")
}

/// Session identity of one record.
///
/// A session needs both network endpoints and their ports; a record that
/// reaches the TCP layer without them is reported as unattributable instead of
/// being merged into a guessed session.
pub fn session_of(
    record: &PacketRecord,
) -> Result<Option<(TcpSessionKey, FlowDirection)>, DomainError> {
    if !is_tcp(record) {
        return Ok(None);
    }
    let usable = |endpoint: &Endpoint| {
        endpoint.kind == EndpointKind::Network
            && endpoint.port.is_some()
            && !endpoint.address.is_empty()
    };
    if !usable(&record.source) || !usable(&record.destination) {
        return Ok(None);
    }
    if record.source == record.destination {
        return Ok(None);
    }
    TcpSessionKey::from_observation(record.source.clone(), record.destination.clone()).map(Some)
}

/// Absorbs a record into its session, creating nothing for unattributable ones.
/// Returns whether the record was attributed at all.
pub fn observe(
    sessions: &mut BTreeMap<TcpSessionKey, TcpSessionObservation>,
    record: &PacketRecord,
) -> Result<bool, DomainError> {
    let Some((key, direction)) = session_of(record)? else {
        return Ok(false);
    };
    let key_for_observation = key.clone();
    sessions
        .entry(key)
        .or_insert_with(|| TcpSessionObservation::new(key_for_observation))
        .record(record, direction);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::model::{Endpoint, PacketNumber};
    use crate::session::model::TcpSessionObservation;
    use crate::shared::value_objects::{ByteCount, DissectionStatus, Timestamp};

    fn tcp(source: &str, port: u16, destination: &str, dport: u16, flags: u16) -> PacketRecord {
        PacketRecord {
            number: PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::micros(1),
            source: Endpoint::network(source, Some(port)),
            destination: Endpoint::network(destination, Some(dport)),
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(60),
            original_length: ByteCount(60),
            tcp_flags: Some(flags),
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: None,
        }
    }

    #[test]
    fn only_tcp_records_open_a_session() {
        let udp = PacketRecord {
            protocols: Some("frame:eth:ip:udp".into()),
            ..tcp("10.0.0.1", 1, "10.0.0.2", 2, 0)
        };
        assert!(!is_tcp(&udp));
        assert!(session_of(&udp).expect("no invariant").is_none());
    }

    #[test]
    fn both_directions_land_on_one_session() {
        let a_to_b = tcp("10.0.0.1", 1234, "10.0.0.2", 443, 0x02);
        let b_to_a = tcp("10.0.0.2", 443, "10.0.0.1", 1234, 0x12);
        let (left, left_direction) = session_of(&a_to_b).expect("valid").expect("a session");
        let (right, right_direction) = session_of(&b_to_a).expect("valid").expect("a session");
        assert_eq!(left, right);
        assert_eq!(left_direction, FlowDirection::Forward);
        assert_eq!(right_direction, FlowDirection::Reverse);
    }

    #[test]
    fn records_without_ports_are_not_attributed() {
        let portless = PacketRecord {
            destination: Endpoint::network("10.0.0.2", None),
            ..tcp("10.0.0.1", 1234, "10.0.0.2", 443, 0x02)
        };
        assert!(session_of(&portless).expect("valid").is_none());
        let unknown = PacketRecord {
            source: Endpoint::unknown(),
            ..tcp("10.0.0.1", 1234, "10.0.0.2", 443, 0x02)
        };
        assert!(session_of(&unknown).expect("valid").is_none());
    }

    #[test]
    fn a_recorded_observation_counts_its_own_direction() {
        let mut sessions: BTreeMap<_, TcpSessionObservation> = Default::default();
        assert!(
            observe(&mut sessions, &tcp("10.0.0.1", 1234, "10.0.0.2", 443, 0x02)).expect("valid")
        );
        assert!(
            observe(&mut sessions, &tcp("10.0.0.2", 443, "10.0.0.1", 1234, 0x12)).expect("valid")
        );
        assert_eq!(sessions.len(), 1);
        let session = sessions.values().next().expect("one session");
        assert_eq!(session.syn_a.get(), 1);
        assert_eq!(session.syn_ack_b.get(), 1);
        assert!(session.handshake_observed());
    }

    #[test]
    fn unattributable_records_change_nothing() {
        let mut sessions: BTreeMap<_, TcpSessionObservation> = Default::default();
        let udp = PacketRecord {
            protocols: Some("frame:eth:ip:udp".into()),
            ..tcp("10.0.0.1", 1234, "10.0.0.2", 443, 0)
        };
        assert!(!observe(&mut sessions, &udp).expect("valid"));
        assert!(sessions.is_empty());
    }
}
