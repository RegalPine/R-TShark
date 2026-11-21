//! DNS transaction correlation types (SD-004 §5).
//!
//! A DNS exchange links one query to its response via a multi-factor
//! correlation key; the key is intentionally richer than transaction_id alone
//! to avoid false pairing (SD-004 §5.3).
use crate::exchange::model::{ExchangeId, ExchangeQuality, ExchangeState};
use crate::packet::observation::{DnsFields, PacketTimestamp};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

/// Correlation key: SD-004 §5.3 mandates multi-factor, forbidding use of
/// transaction_id alone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DnsCorrelationKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub transaction_id: u16,
    pub query_name: Option<String>,
    pub query_type: Option<u16>,
}

/// Classification of repeated identical queries (SD-004 §5.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DnsRetryClassification {
    /// A retransmission detected by TShark tcp.analysis.retransmission or
    /// identical packet bytes; confirmed.
    ConfirmedRetry,
    /// Same correlation key observed more than once within timeout window;
    /// likely a retry but not confirmed.
    #[default]
    PossibleRetry,
    /// The queries are temporally separated beyond any retry interpretation.
    IndependentQuery,
    /// Cannot determine — ambiguous or only one observation.
    Unknown,
}

impl fmt::Display for DnsRetryClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConfirmedRetry => "confirmed_retry",
            Self::PossibleRetry => "possible_retry",
            Self::IndependentQuery => "independent_query",
            Self::Unknown => "unknown",
        })
    }
}

/// One reconstructed DNS transaction (SD-004 §5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsExchange {
    pub exchange_id: ExchangeId,
    pub correlation_key: DnsCorrelationKey,
    pub response_code: Option<u8>,
    pub state: ExchangeState,
    pub quality: ExchangeQuality,
    pub started_at: Option<PacketTimestamp>,
    pub completed_at: Option<PacketTimestamp>,
    /// Round-trip time in microseconds, computed as completed - started.
    pub rtt_micros: Option<i64>,
    pub query_packet: u64,
    pub response_packet: Option<u64>,
    pub retry_classification: DnsRetryClassification,
}

/// Bounded accumulator for pending DNS transactions (SD-004 §5, §10).
pub struct DnsTransactionTable {
    pending: HashMap<DnsCorrelationKey, DnsExchange>,
    completed: Vec<DnsExchange>,
    next_id: u64,
    max_pending: usize,
}

impl DnsTransactionTable {
    pub fn new(max_pending: usize) -> Self {
        Self {
            pending: HashMap::new(),
            completed: Vec::new(),
            next_id: 1,
            max_pending,
        }
    }

    /// Observe a DNS field set from a packet.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        fields: &DnsFields,
        src: IpAddr,
        dst: IpAddr,
        sport: u16,
        dport: u16,
        timestamp: Option<PacketTimestamp>,
        packet_number: u64,
    ) {
        let key = DnsCorrelationKey {
            src,
            dst,
            sport,
            dport,
            transaction_id: fields.transaction_id,
            query_name: fields.query_name.clone(),
            query_type: fields.query_type,
        };

        if !fields.is_response {
            // Query observed
            if let Some(existing) = self.pending.get_mut(&key) {
                // Same key already pending → possible retry
                existing.retry_classification = DnsRetryClassification::PossibleRetry;
                return;
            }
            if self.pending.len() >= self.max_pending {
                // Resource limit: evolve oldest into completed as Incomplete
                if let Some((_, exchange)) = self.pending.iter().next() {
                    let mut evicted = exchange.clone();
                    evicted.state = ExchangeState::Incomplete;
                    evicted.quality = ExchangeQuality::IncompleteCapture;
                    self.completed.push(evicted);
                    // Remove it by key (we need to collect first)
                    if let Some(pos) = self.completed.len().checked_sub(1) {
                        let k = &self.completed[pos].correlation_key;
                        self.pending.remove(k);
                    }
                }
            }
            let id = ExchangeId::new(self.next_id).expect("id starts at 1");
            self.next_id += 1;
            let exchange = DnsExchange {
                exchange_id: id,
                correlation_key: key.clone(),
                response_code: None,
                state: ExchangeState::Pending,
                quality: ExchangeQuality::Complete,
                started_at: timestamp,
                completed_at: None,
                rtt_micros: None,
                query_packet: packet_number,
                response_packet: None,
                retry_classification: DnsRetryClassification::Unknown,
            };
            self.pending.insert(key, exchange);
        } else {
            // Response observed
            // Try direct key match first, then try reversed (src/dst swapped)
            let reversed_key = DnsCorrelationKey {
                src: dst,
                dst: src,
                sport: dport,
                dport: sport,
                transaction_id: fields.transaction_id,
                query_name: fields.query_name.clone(),
                query_type: fields.query_type,
            };
            if let Some(mut exchange) = self.pending.remove(&reversed_key) {
                exchange.state = ExchangeState::Completed;
                exchange.completed_at = timestamp;
                exchange.response_packet = Some(packet_number);
                exchange.response_code = fields.response_code;
                if let (Some(start), Some(end)) = (exchange.started_at, timestamp) {
                    exchange.rtt_micros = Some(timestamp_diff_micros(start, end));
                }
                self.completed.push(exchange);
            } else if let Some(mut exchange) = self.pending.remove(&key) {
                // Same direction match (rare but possible with some setups)
                exchange.state = ExchangeState::Completed;
                exchange.completed_at = timestamp;
                exchange.response_packet = Some(packet_number);
                exchange.response_code = fields.response_code;
                if let (Some(start), Some(end)) = (exchange.started_at, timestamp) {
                    exchange.rtt_micros = Some(timestamp_diff_micros(start, end));
                }
                self.completed.push(exchange);
            } else {
                // Unmatched response → create an incomplete exchange
                if fields.response_code == Some(3) {
                    // NXDOMAIN still means the transaction happened
                }
                let id = ExchangeId::new(self.next_id).expect("id starts at 1");
                self.next_id += 1;
                let exchange = DnsExchange {
                    exchange_id: id,
                    correlation_key: key,
                    response_code: fields.response_code,
                    state: ExchangeState::Incomplete,
                    quality: ExchangeQuality::Partial,
                    started_at: None,
                    completed_at: timestamp,
                    rtt_micros: None,
                    query_packet: packet_number,
                    response_packet: Some(packet_number),
                    retry_classification: DnsRetryClassification::Unknown,
                };
                self.completed.push(exchange);
            }
        }
    }

    /// EOF finalization: all pending exchanges become Incomplete (SD-004 §10.4).
    pub fn finalize(&mut self) {
        for (_, mut exchange) in self.pending.drain() {
            exchange.state = ExchangeState::Incomplete;
            exchange.quality = ExchangeQuality::IncompleteCapture;
            self.completed.push(exchange);
        }
    }

    pub fn into_exchanges(self) -> Vec<DnsExchange> {
        self.completed
    }
}

/// Compute microsecond difference between two PacketTimestamps.
fn timestamp_diff_micros(start: PacketTimestamp, end: PacketTimestamp) -> i64 {
    let start_us = start.seconds.saturating_mul(1_000_000) + start.nanoseconds as i64 / 1_000;
    let end_us = end.seconds.saturating_mul(1_000_000) + end.nanoseconds as i64 / 1_000;
    end_us - start_us
}
