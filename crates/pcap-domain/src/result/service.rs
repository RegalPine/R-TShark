//! Statistical conventions: how categories are labelled, counted and ranked.
//!
//! The rules live here so every use case reports the same definitions, and so a
//! bounded report still accounts for every byte it read.
use crate::flow::service::protocol_label;
use crate::packet::model::{Endpoint, EndpointKind, PacketRecord};
use crate::shared::value_objects::{ByteCount, PacketCount};
use std::collections::HashMap;
use std::fmt;

/// Definition of the packet count reported by every aggregation.
pub const PACKET_DEFINITION: &str = "packets read from the capture after filtering";
/// Definition of the byte count reported by every aggregation.
pub const CAPTURED_BYTE_DEFINITION: &str = "bytes stored in the capture (frame.cap_len)";
/// Definition of the on-the-wire byte count reported by every aggregation.
pub const ORIGINAL_BYTE_DEFINITION: &str = "bytes on the wire (frame.len)";
/// Bucket that carries every category that did not make the requested ranking.
pub const OVERFLOW_CATEGORY: &str = "other";

/// How grouped traffic is cut. Mirrors the `group_by` values of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatisticsGrouping {
    /// One group per dissected protocol.
    Protocol,
    /// One group per network or link address.
    Address,
    /// One group per address and transport port.
    Port,
}

impl StatisticsGrouping {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Address => "ip",
            Self::Port => "port",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "protocol" => Some(Self::Protocol),
            "ip" | "address" => Some(Self::Address),
            "port" | "endpoint" => Some(Self::Port),
            _ => None,
        }
    }

    /// Category label of one record under this grouping.
    pub fn label_of(self, record: &PacketRecord) -> String {
        match self {
            Self::Protocol => protocol_label(record),
            Self::Address => self.endpoint_label(&record.source),
            Self::Port => self.endpoint_label(&record.source),
        }
    }

    /// Category label of one endpoint under this grouping.
    pub fn endpoint_label(self, endpoint: &Endpoint) -> String {
        if endpoint.kind == EndpointKind::Unknown {
            return "unknown".to_owned();
        }
        match self {
            Self::Protocol => protocol_of(endpoint),
            Self::Address if endpoint.kind == EndpointKind::Network => endpoint.address.clone(),
            Self::Address | Self::Port => endpoint.display(),
        }
    }
}

/// Link-layer traffic has no protocol to group by, so the family is the label.
fn protocol_of(endpoint: &Endpoint) -> String {
    match endpoint.kind {
        EndpointKind::Link => "ethernet",
        EndpointKind::Network => "ip",
        EndpointKind::Unknown => "unknown",
    }
    .to_owned()
}

/// Measured traffic of one category.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CategoryTotals {
    pub packets: PacketCount,
    pub bytes: ByteCount,
}

impl CategoryTotals {
    pub const fn new(packets: PacketCount, bytes: ByteCount) -> Self {
        Self { packets, bytes }
    }

    pub fn add(&mut self, bytes: ByteCount) {
        self.packets = PacketCount(self.packets.get().saturating_add(1));
        self.bytes = self.bytes.saturating_add(bytes);
    }

    pub const fn is_empty(&self) -> bool {
        self.packets.get() == 0
    }

    pub fn merge(&self, other: &Self) -> Self {
        Self {
            packets: self.packets.saturating_add(other.packets),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

impl fmt::Display for CategoryTotals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} packets / {} bytes", self.packets, self.bytes)
    }
}

/// One ranked category of a bounded report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedCategory {
    pub label: String,
    pub totals: CategoryTotals,
    /// True when this row folds categories that did not make the ranking.
    pub overflow: bool,
}

/// Counts categories while keeping memory bounded.
///
/// At most `4 * max_categories` labels are tracked; the coldest are folded into
/// the overflow bucket as they leave, so a capture with millions of distinct
/// endpoints cannot grow the heap while the reported totals stay exact.
pub struct RankedCounter {
    max_categories: usize,
    tracked_limit: usize,
    totals: HashMap<String, CategoryTotals>,
    overflow: CategoryTotals,
}

impl RankedCounter {
    pub fn new(max_categories: usize) -> Self {
        let max_categories = max_categories.max(1);
        Self {
            max_categories,
            tracked_limit: max_categories.saturating_mul(4).max(max_categories + 1),
            totals: HashMap::new(),
            overflow: CategoryTotals::default(),
        }
    }

    pub const fn max_categories(&self) -> usize {
        self.max_categories
    }

    /// Counts one occurrence of a category.
    pub fn count(&mut self, label: &str, bytes: ByteCount) {
        if let Some(total) = self.totals.get_mut(label) {
            total.add(bytes);
            return;
        }
        if self.totals.len() >= self.tracked_limit {
            // Drop the coldest tracked category into the overflow bucket.
            let coldest = self
                .totals
                .iter()
                .min_by(|(_, left), (_, right)| left.packets.get().cmp(&right.packets.get()))
                .map(|(label, _)| label.clone());
            if let Some(label) = coldest {
                if let Some(evicted) = self.totals.remove(&label) {
                    self.overflow = self.overflow.merge(&evicted);
                }
            }
        }
        let mut fresh = CategoryTotals::default();
        fresh.add(bytes);
        self.totals.insert(label.to_owned(), fresh);
    }

    /// Categories currently tracked, including those that will not be reported.
    pub fn tracked(&self) -> usize {
        self.totals.len()
    }

    /// Exact totals over every counted occurrence, ranked categories or not.
    pub fn total(&self) -> CategoryTotals {
        self.totals
            .values()
            .fold(self.overflow, |sum, total| sum.merge(total))
    }

    /// Heaviest categories, with everything else folded into one overflow row.
    pub fn report(&self) -> Vec<RankedCategory> {
        let mut ranked: Vec<(&String, &CategoryTotals)> = self.totals.iter().collect();
        ranked.sort_by(|(left_label, left), (right_label, right)| {
            right
                .packets
                .get()
                .cmp(&left.packets.get())
                .then_with(|| right.bytes.get().cmp(&left.bytes.get()))
                .then_with(|| left_label.cmp(right_label))
        });
        let mut overflow = self.overflow;
        let mut reported: Vec<RankedCategory> = Vec::with_capacity(self.max_categories);
        for (index, (label, totals)) in ranked.iter().enumerate() {
            if index < self.max_categories {
                reported.push(RankedCategory {
                    label: (*label).clone(),
                    totals: **totals,
                    overflow: false,
                });
            } else {
                overflow = overflow.merge(totals);
            }
        }
        if !overflow.is_empty() {
            reported.push(RankedCategory {
                label: OVERFLOW_CATEGORY.to_owned(),
                totals: overflow,
                overflow: true,
            });
        }
        reported
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::model::PacketNumber;
    use crate::shared::value_objects::DissectionStatus;
    use crate::shared::value_objects::Timestamp;

    fn record(protocols: &str, source: &str, port: Option<u16>) -> PacketRecord {
        PacketRecord {
            number: PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::Unknown,
            source: Endpoint::network(source, port),
            destination: Endpoint::network("10.0.0.2", Some(443)),
            protocols: Some(protocols.into()),
            captured_length: ByteCount(10),
            original_length: ByteCount(10),
            tcp_flags: None,
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: None,
        }
    }

    #[test]
    fn groupings_are_named_as_the_protocol_declares_them() {
        assert_eq!(
            StatisticsGrouping::parse("protocol"),
            Some(StatisticsGrouping::Protocol)
        );
        assert_eq!(
            StatisticsGrouping::parse("ip"),
            Some(StatisticsGrouping::Address)
        );
        assert_eq!(
            StatisticsGrouping::parse("port"),
            Some(StatisticsGrouping::Port)
        );
        assert_eq!(StatisticsGrouping::parse("bytes"), None);
        assert_eq!(StatisticsGrouping::Address.as_str(), "ip");
    }

    #[test]
    fn records_label_by_protocol_and_endpoint() {
        let tcp = record("frame:eth:ip:tcp", "10.0.0.1", Some(1234));
        assert_eq!(
            StatisticsGrouping::Protocol.label_of(&tcp),
            "tcp",
            "the transport protocol names the group"
        );
        assert_eq!(
            StatisticsGrouping::Address.endpoint_label(&tcp.source),
            "10.0.0.1",
            "address grouping drops the port"
        );
        assert_eq!(
            StatisticsGrouping::Port.endpoint_label(&tcp.source),
            "10.0.0.1:1234"
        );
        assert_eq!(
            StatisticsGrouping::Address.endpoint_label(&Endpoint::unknown()),
            "unknown"
        );
    }

    #[test]
    fn the_ranking_keeps_the_heaviest_and_folds_the_rest() {
        let mut counter = RankedCounter::new(2);
        counter.count("tcp", ByteCount(100));
        counter.count("tcp", ByteCount(100));
        counter.count("udp", ByteCount(50));
        counter.count("icmp", ByteCount(10));
        counter.count("sctp", ByteCount(5));
        let report = counter.report();
        assert_eq!(report.len(), 3, "two categories plus the overflow row");
        assert_eq!(report[0].label, "tcp");
        assert_eq!(report[0].totals.packets.get(), 2);
        assert_eq!(report[1].label, "udp");
        assert_eq!(report[2].label, OVERFLOW_CATEGORY);
        assert!(report[2].overflow);
        assert_eq!(report[2].totals.packets.get(), 2);
        assert_eq!(report[2].totals.bytes.get(), 15);
        let total = counter.total();
        assert_eq!(total.packets.get(), 5, "no occurrence is lost");
        assert_eq!(total.bytes.get(), 265);
        let reported_total: u64 = report.iter().map(|row| row.totals.bytes.get()).sum();
        assert_eq!(reported_total, 265, "the rows add up to the whole");
    }

    #[test]
    fn tracking_stays_bounded_under_hostile_cardinality() {
        let mut counter = RankedCounter::new(2);
        for index in 0..500u64 {
            counter.count(&format!("endpoint-{index}"), ByteCount(1));
        }
        assert!(
            counter.tracked() <= 8,
            "at most four times the ranking is tracked, saw {}",
            counter.tracked()
        );
        assert_eq!(
            counter.total().packets.get(),
            500,
            "every occurrence is still accounted for"
        );
    }

    #[test]
    fn an_empty_counter_reports_nothing() {
        let counter = RankedCounter::new(10);
        assert!(counter.report().is_empty());
        assert!(counter.total().is_empty());
    }
}
