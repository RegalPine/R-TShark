//! L2 component tests for DNS transaction correlation's ambiguity edges
//! (PCAP-SD-014 §7.2, ITE-PER-004, mapped by A6 batch 2, SD-182 traceability).
//!
//! The transaction table is deliberately keyed by more than the transaction id
//! (PCAP-SD-004 §5.3), so §7.2's "same transaction id, concurrent requests"
//! ambiguity is decided by the whole key and by the retry classification. The
//! committed tests carried the rule side (PCAP-RULE-DNS-*) but nothing at the
//! correlation level; these carry it.

use pcap_domain::exchange::dns::{DnsRetryClassification, DnsTransactionTable};
use pcap_domain::exchange::model::ExchangeState;
use pcap_domain::packet::observation::{DnsFields, PacketTimestamp};
use std::net::IpAddr;

const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
const SERVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
const DNS_CLIENT_PORT: u16 = 51_111;
const DNS_SERVER_PORT: u16 = 53;

fn query(id: u16, name: &str) -> DnsFields {
    DnsFields {
        transaction_id: id,
        is_response: false,
        query_name: Some(name.to_owned()),
        query_type: Some(1),
        response_code: None,
    }
}

fn response(id: u16, name: &str, code: u8) -> DnsFields {
    DnsFields {
        transaction_id: id,
        is_response: true,
        query_name: Some(name.to_owned()),
        query_type: Some(1),
        response_code: Some(code),
    }
}

fn at(micros: i64) -> Option<PacketTimestamp> {
    Some(PacketTimestamp {
        seconds: micros / 1_000_000,
        nanoseconds: ((micros % 1_000_000) * 1_000) as u32,
    })
}

fn observed(table: &mut DnsTransactionTable, fields: &DnsFields, micros: i64, packet: u64) {
    let (src, dst, sport, dport) = if fields.is_response {
        (SERVER, CLIENT, DNS_SERVER_PORT, DNS_CLIENT_PORT)
    } else {
        (CLIENT, SERVER, DNS_CLIENT_PORT, DNS_SERVER_PORT)
    };
    table.observe(fields, src, dst, sport, dport, at(micros), packet);
}

/// §7.2 (ITE-PER-004): a query repeated under the same whole key is a retry
/// candidate, not a second transaction, and the answer still completes the one
/// exchange.
#[test]
fn a_repeated_identical_query_is_one_transaction_marked_as_a_retry() {
    let mut table = DnsTransactionTable::new(64);
    observed(&mut table, &query(0x4001, "example.com"), 1_000, 1);
    observed(&mut table, &query(0x4001, "example.com"), 4_000, 2);
    observed(&mut table, &response(0x4001, "example.com", 0), 6_000, 3);
    table.finalize();

    let exchanges = table.into_exchanges();
    assert_eq!(exchanges.len(), 1, "one key, one transaction");
    let exchange = &exchanges[0];
    assert_eq!(exchange.state, ExchangeState::Completed);
    assert_eq!(
        exchange.retry_classification,
        DnsRetryClassification::PossibleRetry,
        "the repeat is stated, not collapsed"
    );
    assert_eq!(exchange.query_packet, 1);
    assert_eq!(exchange.response_packet, Some(3));
    assert_eq!(exchange.rtt_micros, Some(5_000));
}

/// §7.2 (ITE-PER-004): the same transaction id under different names stays two
/// transactions — the multi-factor key keeps concurrent lookups from pairing
/// each other's answers.
#[test]
fn the_same_transaction_id_under_two_names_stays_two_transactions() {
    let mut table = DnsTransactionTable::new(64);
    observed(&mut table, &query(0x4242, "a.example.com"), 1_000, 1);
    observed(&mut table, &query(0x4242, "b.example.com"), 1_100, 2);
    observed(&mut table, &response(0x4242, "b.example.com", 0), 1_600, 3);
    observed(&mut table, &response(0x4242, "a.example.com", 0), 1_900, 4);
    table.finalize();

    let exchanges = table.into_exchanges();
    assert_eq!(exchanges.len(), 2, "each name is its own transaction");
    let mut started: Vec<u64> = exchanges.iter().map(|e| e.query_packet).collect();
    started.sort_unstable();
    assert_eq!(started, vec![1, 2], "both queries were kept");
    let b = exchanges
        .iter()
        .find(|e| e.query_packet == 2)
        .expect("the b.example.com exchange");
    assert_eq!(
        b.response_packet,
        Some(3),
        "its own answer, not the other's"
    );
    assert_eq!(b.rtt_micros, Some(500));
    let a = exchanges
        .iter()
        .find(|e| e.query_packet == 1)
        .expect("the a.example.com exchange");
    assert_eq!(a.response_packet, Some(4));
    assert!(a
        .correlation_key
        .query_name
        .as_deref()
        .is_some_and(|name| name == "a.example.com"));
}

/// §7.2 (ITE-PER-004): an answer nobody asked for is recorded as incomplete
/// rather than paired onto a neighbour, and a pending query the capture ends on
/// is finalized incomplete with its quality stated.
#[test]
fn an_unmatched_response_and_an_unanswered_query_end_incomplete() {
    let mut table = DnsTransactionTable::new(64);
    observed(
        &mut table,
        &response(0x5555, "orphan.example.com", 0),
        2_000,
        1,
    );
    observed(&mut table, &query(0x5556, "pending.example.com"), 2_100, 2);
    table.finalize();

    let exchanges = table.into_exchanges();
    assert_eq!(exchanges.len(), 2);
    let orphan = exchanges
        .iter()
        .find(|e| e.query_packet == 1)
        .expect("the unmatched response");
    assert_eq!(orphan.state, ExchangeState::Incomplete);
    let pending = exchanges
        .iter()
        .find(|e| e.query_packet == 2)
        .expect("the query the capture ended on");
    assert_eq!(pending.state, ExchangeState::Incomplete);
    assert_eq!(
        pending.retry_classification,
        DnsRetryClassification::Unknown,
        "one observation cannot be called a retry"
    );
}
