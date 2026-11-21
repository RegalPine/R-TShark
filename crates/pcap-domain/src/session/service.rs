//! Session classification rules: which records belong to a TCP session and
//! which side of the canonical pair they were observed from.
//!
//! The observation-based rules beside them serve the standardized record stream
//! (PCAP-SD-002 §8): UDP pseudo sessions and the association of application
//! protocols with the transport session that carried them (§12, §13).
use crate::flow::model::FlowDirection;
use crate::packet::model::{Endpoint, EndpointKind, PacketRecord};
use crate::packet::observation::{ApplicationObservation, PacketObservation, TransportObservation};
use crate::session::model::{
    ApplicationSessionRegistration, TcpSessionKey, TcpSessionObservation, TransportSessionRef,
    UdpDatagram, UdpSessionKey,
};
use crate::shared::value_objects::Timestamp;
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

/// Endpoints of an observation, when its transport names ports for both sides.
///
/// A transport without port semantics gets no endpoint pair: inventing ports
/// to reuse the UDP model is what §12.5 forbids.
fn observation_endpoints(observation: &PacketObservation) -> Option<(Endpoint, Endpoint, bool)> {
    let network = observation.network.as_ref()?;
    let transport = observation.transport.as_ref()?;
    let (source_port, destination_port) = transport.ports()?;
    Some((
        Endpoint::network(network.source.to_string(), Some(source_port)),
        Endpoint::network(network.destination.to_string(), Some(destination_port)),
        matches!(transport, TransportObservation::Udp(_)),
    ))
}

/// Session identity of one standardized observation (§13.2).
pub fn transport_session_of(observation: &PacketObservation) -> Option<TransportSessionRef> {
    let (source, destination, is_udp) = observation_endpoints(observation)?;
    if is_udp {
        UdpSessionKey::from_observation(source, destination)
            .ok()
            .map(|(key, _)| TransportSessionRef::Udp(key))
    } else {
        TcpSessionKey::from_observation(source, destination)
            .ok()
            .map(|(key, _)| TransportSessionRef::Tcp(key))
    }
}

/// Session identity of one UDP observation, with the side it came from.
pub fn udp_session_of(observation: &PacketObservation) -> Option<(UdpSessionKey, FlowDirection)> {
    let (source, destination, is_udp) = observation_endpoints(observation)?;
    if !is_udp {
        return None;
    }
    UdpSessionKey::from_observation(source, destination).ok()
}

/// The datagram a UDP observation contributes to its pseudo session (§12.2).
/// A frame that never reached the length field carries no payload statement,
/// which the session records as unstated instead of as zero.
pub fn udp_datagram_of(observation: &PacketObservation) -> Option<UdpDatagram> {
    let (key, direction) = udp_session_of(observation)?;
    let length = match observation.transport.as_ref()? {
        TransportObservation::Udp(udp) => udp.payload_length(),
        _ => return None,
    };
    Some(UdpDatagram {
        key,
        direction,
        at: observation
            .timestamp
            .map_or(Timestamp::Unknown, |stamp| stamp.to_timestamp()),
        captured_bytes: u64::from(observation.frame.captured_length),
        payload_bytes: length,
    })
}

/// Application protocol names an observation carried (§13.1).
pub fn application_names(observation: &PacketObservation) -> Vec<&str> {
    observation
        .application
        .iter()
        .map(|application| match application {
            ApplicationObservation::Other { protocol_name } => protocol_name.as_str(),
            ApplicationObservation::Dns(_) => "dns",
            ApplicationObservation::Tls(_) => "tls",
            ApplicationObservation::Http(_) => "http",
        })
        .collect()
}

/// Most associations the registry keeps, so hostile protocol cardinality
/// cannot grow the state with the packet count (§15.7).
pub const MAX_APPLICATION_SESSIONS: usize = 4_096;

/// Registry associating application protocol sessions with the transport
/// session that carried them (§13.2~§13.5).
///
/// It records the association and nothing else: identifying a transaction
/// inside it belongs to the protocol exchange phase, so no request, response
/// or stream is invented here (§13.1).
#[derive(Clone, Debug, Default)]
pub struct ApplicationSessionRegistry {
    entries: BTreeMap<(String, TransportSessionRef), ApplicationSessionRegistration>,
    refused: u64,
}

impl ApplicationSessionRegistry {
    /// Associates one protocol name with one transport session at one time.
    /// Returns false when the registry had reached its bound.
    pub fn note(&mut self, transport: &TransportSessionRef, protocol: &str, at: Timestamp) -> bool {
        if protocol.is_empty() {
            return false;
        }
        let key = (protocol.to_owned(), transport.clone());
        match self.entries.get_mut(&key) {
            Some(existing) => {
                existing.note(at);
                true
            }
            None => {
                if self.entries.len() >= MAX_APPLICATION_SESSIONS {
                    self.refused = self.refused.saturating_add(1);
                    return false;
                }
                self.entries.insert(
                    key,
                    ApplicationSessionRegistration::new(protocol, transport.clone(), at),
                );
                true
            }
        }
    }

    /// Associations recorded for one transport session, in protocol order.
    pub fn for_transport(
        &self,
        transport: &TransportSessionRef,
    ) -> Vec<&ApplicationSessionRegistration> {
        self.entries
            .values()
            .filter(|entry| &entry.transport == transport)
            .collect()
    }

    pub fn sessions(&self) -> impl Iterator<Item = &ApplicationSessionRegistration> {
        self.entries.values()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Associations the bound refused to record: an observation limit, stated.
    pub const fn refused(&self) -> u64 {
        self.refused
    }
}

/// Folds one observation into the registry, associating every application
/// protocol it named with the transport session carrying it (§13.2).
/// Returns how many associations the observation produced.
pub fn register_application_sessions(
    registry: &mut ApplicationSessionRegistry,
    observation: &PacketObservation,
) -> usize {
    let Some(transport) = transport_session_of(observation) else {
        return 0;
    };
    let at = observation
        .timestamp
        .map_or(Timestamp::Unknown, |stamp| stamp.to_timestamp());
    application_names(observation)
        .into_iter()
        .filter(|name| registry.note(&transport, name, at))
        .count()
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

    use crate::packet::observation::{
        ApplicationObservation, FrameObservation, NetworkObservation, PacketTimestamp,
        TcpObservation, UdpObservation,
    };
    use std::net::IpAddr;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    fn observed(
        number: u64,
        at_seconds: i64,
        source: &str,
        destination: &str,
        transport: TransportObservation,
        application: &[&str],
    ) -> PacketObservation {
        PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds: at_seconds,
                nanoseconds: 0,
            }),
            frame: FrameObservation {
                captured_length: 100,
                original_length: Some(100),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: address(source),
                destination: address(destination),
                protocol_number: Some(17),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(transport),
            application: application
                .iter()
                .map(|name| ApplicationObservation::Other {
                    protocol_name: (*name).to_string(),
                })
                .collect(),
            raw_protocols: vec!["frame".into(), "udp".into()],
        }
    }

    fn udp_observation(
        source: &str,
        sport: u16,
        destination: &str,
        dport: u16,
        at: i64,
    ) -> PacketObservation {
        observed(
            7,
            at,
            source,
            destination,
            TransportObservation::Udp(UdpObservation {
                source_port: sport,
                destination_port: dport,
                length: Some(28),
            }),
            &["dns"],
        )
    }

    #[test]
    fn a_udp_observation_becomes_a_datagram() {
        let datagram = udp_datagram_of(&udp_observation("10.0.0.1", 1234, "10.0.0.2", 53, 5))
            .expect("a UDP observation");
        assert_eq!(datagram.direction, FlowDirection::Forward);
        assert_eq!(datagram.key.session_id(), "udp-10.0.0.1:1234-10.0.0.2:53");
        assert_eq!(
            datagram.payload_bytes,
            Some(20),
            "28 declared less 8 header"
        );
        assert_eq!(datagram.captured_bytes, 100);
        assert_eq!(datagram.at, Timestamp::micros(5_000_000));
        // Only UDP feeds the pseudo sessions (§12.5).
        let tcp = observed(
            1,
            1,
            "10.0.0.1",
            "10.0.0.2",
            TransportObservation::Tcp(TcpObservation {
                source_port: 1234,
                destination_port: 443,
                sequence_number: Some(1),
                acknowledgement_number: Some(1),
                flags: Some(0x10),
                window_size: Some(64_000),
                payload_length: Some(0),
            }),
            &[],
        );
        assert!(udp_datagram_of(&tcp).is_none());
        assert!(udp_session_of(&tcp).is_none());
        let portless = observed(
            2,
            2,
            "10.0.0.1",
            "10.0.0.2",
            TransportObservation::Other {
                protocol_number: Some(1),
            },
            &[],
        );
        assert!(
            udp_datagram_of(&portless).is_none(),
            "a transport without ports names no session"
        );
    }

    #[test]
    fn a_session_reference_names_its_carrier() {
        let udp = transport_session_of(&udp_observation("10.0.0.1", 1234, "10.0.0.2", 53, 5))
            .expect("addressed observation");
        assert_eq!(udp.kind(), "udp");
        assert_eq!(udp.session_id(), "udp-10.0.0.1:1234-10.0.0.2:53");
        let tcp = transport_session_of(&observed(
            1,
            1,
            "10.0.0.1",
            "10.0.0.2",
            TransportObservation::Tcp(TcpObservation {
                source_port: 1234,
                destination_port: 443,
                sequence_number: None,
                acknowledgement_number: None,
                flags: None,
                window_size: None,
                payload_length: None,
            }),
            &[],
        ))
        .expect("addressed observation");
        assert_eq!(tcp.kind(), "tcp");
        assert_eq!(tcp.session_id(), "10.0.0.1:1234-10.0.0.2:443");
        assert_ne!(tcp, udp);
    }

    #[test]
    fn an_application_session_is_associated_once_per_transport() {
        let mut registry = ApplicationSessionRegistry::default();
        let client = udp_observation("10.0.0.1", 1234, "10.0.0.2", 53, 5);
        assert_eq!(register_application_sessions(&mut registry, &client), 1);
        let answer = udp_observation("10.0.0.2", 53, "10.0.0.1", 1234, 6);
        assert_eq!(register_application_sessions(&mut registry, &answer), 1);
        assert_eq!(registry.len(), 1, "both directions ride one session");
        let registration = registry.sessions().next().expect("one association");
        assert_eq!(registration.protocol, "dns");
        assert_eq!(registration.packets.get(), 2);
        assert_eq!(registration.duration_micros(), Some(1_000_000));
        // An observation without an application layer associates nothing.
        let mut bare = udp_observation("10.0.0.1", 1234, "10.0.0.2", 53, 7);
        bare.application.clear();
        assert_eq!(register_application_sessions(&mut registry, &bare), 0);
        // Neither does one whose transport names no session.
        let portless = observed(
            3,
            3,
            "10.0.0.1",
            "10.0.0.2",
            TransportObservation::Other {
                protocol_number: Some(47),
            },
            &["gre"],
        );
        assert_eq!(register_application_sessions(&mut registry, &portless), 0);
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn the_registry_bounds_its_associations() {
        let mut registry = ApplicationSessionRegistry::default();
        let transport = transport_session_of(&udp_observation("10.0.0.1", 1234, "10.0.0.2", 53, 5))
            .expect("addressed observation");
        let mut recorded = 0;
        for index in 0..(MAX_APPLICATION_SESSIONS + 16) {
            let name = format!("proto{index}");
            recorded += usize::from(registry.note(&transport, &name, Timestamp::micros(1)));
        }
        assert_eq!(recorded, MAX_APPLICATION_SESSIONS);
        assert_eq!(registry.refused(), 16, "the excess is stated, not dropped");
        assert!(
            !registry.note(&transport, "", Timestamp::micros(1)),
            "an unnamed protocol associates nothing"
        );
    }
}
