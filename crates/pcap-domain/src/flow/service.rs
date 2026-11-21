//! Flow classification rules: five-tuple normalization and bidirectional
//! merging. Pure functions only, so the grouping convention has one home.
use crate::flow::model::{BidirectionalFlow, FlowDirection, FlowKey};
use crate::packet::model::PacketRecord;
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
}
