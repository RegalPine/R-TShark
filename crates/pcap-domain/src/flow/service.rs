//! Flow classification rules: five-tuple normalization and bidirectional
//! merging. Pure functions only, so the grouping convention has one home.
use crate::flow::model::{BidirectionalFlow, FlowDirection, FlowKey};
use crate::packet::model::{Endpoint, PacketRecord};
use crate::packet::observation::{PacketObservation, TransportObservation};
use crate::DomainError;

/// Label used when a record carries no transport or application protocol.
pub const UNKNOWN_PROTOCOL: &str = "unknown";

/// Protocol a record is grouped under: its transport protocol when one was
/// dissected, otherwise the highest named protocol, otherwise `unknown`.
pub fn protocol_label(record: &PacketRecord) -> String {
    record
        .transport()
        .or_else(|| record.top_protocol())
        .unwrap_or(UNKNOWN_PROTOCOL)
        .to_owned()
}

/// Canonical key of the pair a record belongs to.
///
/// Records with an unusable endpoint (unknown, or addressed to itself) are not
/// part of any flow and yield `None` rather than a guessed key.
pub fn flow_key(record: &PacketRecord) -> Result<Option<FlowKey>, DomainError> {
    if record.source.is_unknown() || record.destination.is_unknown() {
        return Ok(None);
    }
    if record.source == record.destination {
        return Ok(None);
    }
    Ok(Some(FlowKey::observed(
        record.source.clone(),
        record.destination.clone(),
        protocol_label(record),
    )?))
}

/// Direction a record was observed in against an existing flow's pair.
pub fn direction_of(flow: &BidirectionalFlow, record: &PacketRecord) -> Option<FlowDirection> {
    if flow.key.source == record.source && flow.key.destination == record.destination {
        Some(FlowDirection::Forward)
    } else if flow.key.source == record.destination && flow.key.destination == record.source {
        Some(FlowDirection::Reverse)
    } else {
        None
    }
}

/// Ranks flows by the traffic they carry, keeping the heaviest `max` of them.
///
/// Ordering is total: bytes, then packets, then the rendered key, so equal
/// totals never reorder between runs.
pub fn rank_flows(flows: &[BidirectionalFlow], max: usize) -> Vec<BidirectionalFlow> {
    let mut ranked = flows.to_vec();
    ranked.sort_by(|left, right| {
        let left_total = left.aggregate();
        let right_total = right.aggregate();
        right_total
            .bytes
            .cmp(&left_total.bytes)
            .then_with(|| right_total.packets.cmp(&left_total.packets))
            .then_with(|| left.key.cmp(&right.key))
    });
    if max == 0 {
        return Vec::new();
    }
    ranked.truncate(max);
    ranked
}

/// Protocol a standardized observation is grouped under: the transport it was
/// seen on, otherwise the deepest protocol the engine named, otherwise
/// `unknown`. An unclassified transport number is not turned into a label.
pub fn observation_protocol_label(observation: &PacketObservation) -> String {
    let transport = match observation.transport {
        Some(TransportObservation::Tcp(_)) => Some("tcp"),
        Some(TransportObservation::Udp(_)) => Some("udp"),
        Some(TransportObservation::Other { .. }) | None => None,
    };
    transport
        .or_else(|| observation.top_protocol())
        .unwrap_or(UNKNOWN_PROTOCOL)
        .to_owned()
}

/// Key of the pair a standardized observation belongs to, with the side it was
/// observed from.
///
/// The endpoints keep their ports when the transport names them, matching the
/// record path's convention; a transport without port semantics is keyed on its
/// addresses alone instead of on guessed ports (§12.5). An observation without
/// network addressing, or addressed to itself, belongs to no flow.
pub fn observation_flow_key(observation: &PacketObservation) -> Option<(FlowKey, FlowDirection)> {
    let network = observation.network.as_ref()?;
    let ports = observation.transport.as_ref().and_then(|t| t.ports());
    let source = Endpoint::network(network.source.to_string(), ports.map(|(a, _)| a));
    let destination = Endpoint::network(network.destination.to_string(), ports.map(|(_, b)| b));
    if source == destination {
        return None;
    }
    // The key already labels which side is forward, so the convention has one
    // home instead of being decided twice.
    FlowKey::observed(source, destination, observation_protocol_label(observation))
        .ok()
        .map(|key| {
            let direction = key.direction;
            (key, direction)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::model::Endpoint;
    use crate::shared::value_objects::{ByteCount, Timestamp};

    fn record(source: &str, port: u16, destination: &str, dport: u16) -> PacketRecord {
        PacketRecord {
            number: crate::packet::model::PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::Unknown,
            source: Endpoint::network(source, Some(port)),
            destination: Endpoint::network(destination, Some(dport)),
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(100),
            original_length: ByteCount(100),
            tcp_flags: None,
            retransmission: false,
            out_of_order: false,
            dissection: crate::shared::value_objects::DissectionStatus::Dissected,
            info: None,
        }
    }

    #[test]
    fn the_transport_protocol_labels_the_flow() {
        assert_eq!(protocol_label(&record("10.0.0.1", 1, "10.0.0.2", 2)), "tcp");
        let unnamed = PacketRecord {
            protocols: None,
            ..record("10.0.0.1", 1, "10.0.0.2", 2)
        };
        assert_eq!(protocol_label(&unnamed), UNKNOWN_PROTOCOL);
    }

    #[test]
    fn both_directions_share_one_key() {
        let a = record("10.0.0.1", 1234, "10.0.0.2", 443);
        let b = record("10.0.0.2", 443, "10.0.0.1", 1234);
        let left = flow_key(&a).expect("valid").expect("a flow");
        let right = flow_key(&b).expect("valid").expect("a flow");
        assert_eq!(left.canonical(), right.canonical());
        assert_eq!(left.direction, FlowDirection::Forward);
        assert_eq!(right.direction, FlowDirection::Reverse);
    }

    #[test]
    fn unusable_endpoints_do_not_form_a_flow() {
        let mut unknown = record("10.0.0.1", 1, "10.0.0.2", 2);
        unknown.destination = Endpoint::unknown();
        assert!(flow_key(&unknown).expect("no invariant broken").is_none());
        let loopback = record("10.0.0.1", 1, "10.0.0.1", 1);
        assert!(flow_key(&loopback).expect("no invariant broken").is_none());
    }

    #[test]
    fn ranking_is_heaviest_first_and_stable() {
        let mut small = BidirectionalFlow::new(
            &flow_key(&record("10.0.0.1", 1, "10.0.0.2", 2))
                .expect("valid")
                .expect("a flow"),
        );
        small.observe(FlowDirection::Forward, Timestamp::micros(1), ByteCount(10));
        let mut large = BidirectionalFlow::new(
            &flow_key(&record("10.0.0.3", 1, "10.0.0.4", 2))
                .expect("valid")
                .expect("a flow"),
        );
        large.observe(FlowDirection::Forward, Timestamp::micros(1), ByteCount(500));
        large.observe(FlowDirection::Reverse, Timestamp::micros(2), ByteCount(500));
        let ranked = rank_flows(&[small.clone(), large.clone()], 10);
        assert_eq!(ranked[0], large);
        assert_eq!(ranked.len(), 2);
        assert_eq!(rank_flows(&[small.clone(), large.clone()], 1).len(), 1);
        assert!(rank_flows(&[large.clone()], 0).is_empty());
    }

    #[test]
    fn direction_matches_the_stored_pair() {
        let forward = record("10.0.0.1", 1234, "10.0.0.2", 443);
        let backward = record("10.0.0.2", 443, "10.0.0.1", 1234);
        let flow = BidirectionalFlow::new(&flow_key(&forward).expect("valid").expect("a flow"));
        assert_eq!(direction_of(&flow, &forward), Some(FlowDirection::Forward));
        assert_eq!(direction_of(&flow, &backward), Some(FlowDirection::Reverse));
        let other = record("10.0.0.9", 1, "10.0.0.8", 2);
        assert_eq!(direction_of(&flow, &other), None);
    }

    use crate::packet::observation::{
        FrameObservation, NetworkObservation, PacketTimestamp, TcpObservation, UdpObservation,
    };
    use std::net::IpAddr;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    fn tcp(sport: u16, dport: u16) -> TransportObservation {
        TransportObservation::Tcp(TcpObservation {
            source_port: sport,
            destination_port: dport,
            sequence_number: Some(1),
            acknowledgement_number: Some(1),
            flags: Some(0x10),
            window_size: Some(64_000),
            payload_length: Some(0),
        })
    }

    fn udp(sport: u16, dport: u16) -> TransportObservation {
        TransportObservation::Udp(UdpObservation {
            source_port: sport,
            destination_port: dport,
            length: Some(28),
        })
    }

    fn observation(
        source: &str,
        destination: &str,
        transport: Option<TransportObservation>,
        protocols: &[&str],
    ) -> PacketObservation {
        let network = transport
            .as_ref()
            .map(|_| (address(source), address(destination)));
        PacketObservation {
            packet_number: 1,
            timestamp: Some(PacketTimestamp {
                seconds: 1,
                nanoseconds: 0,
            }),
            frame: FrameObservation {
                captured_length: 74,
                original_length: Some(74),
                interface_id: None,
            },
            link: None,
            network: network.map(|(source, destination)| NetworkObservation {
                source,
                destination,
                protocol_number: Some(6),
                ttl_or_hop_limit: Some(64),
            }),
            transport,
            application: Vec::new(),
            raw_protocols: protocols.iter().map(|name| (*name).to_string()).collect(),
        }
    }

    #[test]
    fn an_observation_of_either_side_shares_one_flow_key() {
        let forward = observation(
            "10.0.0.1",
            "10.0.0.2",
            Some(tcp(1234, 443)),
            &["frame", "ip", "tcp"],
        );
        let backward = observation(
            "10.0.0.2",
            "10.0.0.1",
            Some(tcp(443, 1234)),
            &["frame", "ip", "tcp"],
        );
        let (left, left_side) = observation_flow_key(&forward).expect("a flow");
        let (right, right_side) = observation_flow_key(&backward).expect("a flow");
        assert_eq!(left.canonical(), right.canonical());
        assert_eq!(left.protocol, "tcp");
        assert_eq!(left_side, FlowDirection::Forward);
        assert_eq!(right_side, FlowDirection::Reverse);
        // The UDP pair is a separate flow: the transport is part of the key.
        let dns = observation(
            "10.0.0.1",
            "10.0.0.2",
            Some(udp(1234, 53)),
            &["frame", "ip", "udp"],
        );
        let (dns_key, _) = observation_flow_key(&dns).expect("a flow");
        assert_eq!(dns_key.protocol, "udp");
        assert_ne!(dns_key.canonical(), left.canonical());
    }

    #[test]
    fn a_transport_without_ports_is_keyed_on_its_addresses() {
        let icmp = observation(
            "10.0.0.1",
            "10.0.0.2",
            Some(TransportObservation::Other {
                protocol_number: Some(1),
            }),
            &["frame", "ip", "icmp"],
        );
        let (key, _) = observation_flow_key(&icmp).expect("a flow");
        assert_eq!(
            key.source.port, None,
            "no port was guessed for a transport that has none (§12.5)"
        );
        assert_eq!(key.protocol, "icmp");
        // An observation without addressing belongs to no flow at all.
        let unaddressed = observation("10.0.0.1", "10.0.0.2", None, &["frame"]);
        assert!(observation_flow_key(&unaddressed).is_none());
        let alone = observation(
            "10.0.0.1",
            "10.0.0.1",
            Some(udp(53, 53)),
            &["frame", "ip", "udp"],
        );
        assert!(
            observation_flow_key(&alone).is_none(),
            "a pair needs two endpoints"
        );
    }

    #[test]
    fn an_unnamed_transport_keeps_the_protocol_the_engine_named() {
        let unnamed = observation(
            "10.0.0.1",
            "10.0.0.2",
            Some(TransportObservation::Other {
                protocol_number: None,
            }),
            &["frame", "ip"],
        );
        assert_eq!(observation_protocol_label(&unnamed), "ip");
        let bare = observation("10.0.0.1", "10.0.0.2", Some(tcp(1, 2)), &[]);
        // The transport still names the flow even when the chain was lost.
        assert_eq!(observation_protocol_label(&bare), "tcp");
    }
}
