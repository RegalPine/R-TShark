//! L2 component tests for the flow engine's addressing and volume edges
//! (PCAP-SD-014 §6.1, mapped by A6 batch 2, SD-182 traceability).
//!
//! Every test anchors its ITE number in the doc comment, so the §4-A6 mapping
//! table can name the test that proves each claim. The IPv6 and high-volume
//! edges were the two §6.1 claims no committed test carried; they live here as
//! an integration target of the domain crate so the mapping table can point at
//! a real test name instead of an assumption.

use pcap_domain::flow::model::{BidirectionalFlow, FlowDirection, FlowKey};
use pcap_domain::flow::service::rank_flows;
use pcap_domain::packet::model::Endpoint;
use pcap_domain::shared::value_objects::{ByteCount, Timestamp};
use std::collections::HashSet;

/// SD-014 §6.1 lists IPv6 beside IPv4 (ITE-FSE-002): one IPv6 pair keys one
/// flow, merges both directions onto it and stays apart from IPv4 traffic.
#[test]
fn an_ipv6_pair_merges_both_directions_and_stays_apart_from_ipv4() {
    let forward = FlowKey::observed(
        Endpoint::network("2001:db8::1", Some(1234)),
        Endpoint::network("2001:db8::2", Some(443)),
        "TCP",
    )
    .expect("a valid IPv6 pair");
    let reverse = FlowKey::observed(
        Endpoint::network("2001:db8::2", Some(443)),
        Endpoint::network("2001:db8::1", Some(1234)),
        "TCP",
    )
    .expect("the same pair seen the other way");
    // The two directions share one bidirectional pair, and the canonical
    // ordering picks the lower literal as the `a` side.
    assert!(forward.same_pair(&reverse));
    assert!(reverse.canonical() == forward.canonical());

    let mut flow = BidirectionalFlow::new(&forward);
    flow.observe(
        FlowDirection::Forward,
        Timestamp::micros(1_700_000_000_000_000),
        ByteCount(1_200),
    );
    flow.observe(
        FlowDirection::Reverse,
        Timestamp::micros(1_700_000_000_100_000),
        ByteCount(3_400),
    );
    assert_eq!(flow.a_to_b.packets.get(), 1);
    assert_eq!(flow.b_to_a.packets.get(), 1);
    assert_eq!(flow.a_to_b.bytes, ByteCount(1_200));
    assert_eq!(flow.b_to_a.bytes, ByteCount(3_400));
    assert!(flow.is_bidirectional());
    assert!(!flow.observed_one_way());

    // The IPv4 documentation pair is a different flow, and the two families
    // never fold onto one key.
    let ipv4 = FlowKey::observed(
        Endpoint::network("10.0.0.1", Some(1234)),
        Endpoint::network("10.0.0.2", Some(443)),
        "TCP",
    )
    .expect("a valid IPv4 pair");
    assert!(!ipv4.same_pair(&forward));
    assert_ne!(ipv4.canonical(), forward.canonical());
}

/// SD-014 §6.1 (ITE-FSE-012): a high flow count keeps one flow per five-tuple,
/// ranks them stably and never lets one conversation's totals leak into
/// another's.
#[test]
fn a_high_flow_count_keeps_one_flow_per_tuple_and_ranks_stably() {
    const FLOWS: u16 = 256;
    let mut keys = Vec::new();
    for index in 0..FLOWS {
        keys.push(
            FlowKey::observed(
                Endpoint::network("10.0.0.1", Some(1234)),
                Endpoint::network("10.0.0.2", Some(1_000 + index)),
                "TCP",
            )
            .expect("a valid pair"),
        );
    }
    let unique: HashSet<&FlowKey> = keys.iter().collect();
    assert_eq!(
        unique.len(),
        usize::from(FLOWS),
        "each five-tuple is its own key"
    );

    // Conversation `i` sends `i` forward bytes-heavy frames and one answer, so
    // the heaviest conversation has a known identity after ranking.
    let mut flows: Vec<BidirectionalFlow> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut flow = BidirectionalFlow::new(key);
            for round in 0..(index as u64) {
                flow.observe(
                    FlowDirection::Forward,
                    Timestamp::micros((1_700_000_000_000_000 + round) as i64),
                    ByteCount(500),
                );
            }
            flow.observe(
                FlowDirection::Reverse,
                Timestamp::micros(1_700_000_000_100_000),
                ByteCount(40),
            );
            flow
        })
        .collect();
    // Every flow keeps its own totals: the forward packets of conversation i
    // number exactly i and the reverse side exactly one, for every i.
    for (index, flow) in flows.iter().enumerate() {
        assert_eq!(flow.a_to_b.packets.get(), index as u64);
        assert_eq!(flow.b_to_a.packets.get(), 1);
    }

    // The ranking narrows to the heaviest without losing the order: with
    // distinct totals there is exactly one stable top list.
    let ranked = rank_flows(&flows, 10);
    assert_eq!(ranked.len(), 10, "the ranking honours its bound");
    let heaviest = ranked[0].a_to_b.bytes.get();
    assert_eq!(heaviest, 500 * u64::from(FLOWS - 1), "the heaviest is 255");
    assert!(
        ranked
            .windows(2)
            .all(|pair| pair[0].a_to_b.bytes.get() >= pair[1].a_to_b.bytes.get()),
        "the ranking is heaviest first"
    );
    let again = rank_flows(&flows, 10);
    assert_eq!(
        ranked
            .iter()
            .map(|flow| flow.key.to_string())
            .collect::<Vec<_>>(),
        again
            .iter()
            .map(|flow| flow.key.to_string())
            .collect::<Vec<_>>(),
        "the same table ranks the same way twice"
    );
    flows.clear();
}
