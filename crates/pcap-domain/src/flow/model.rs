//! Flow models. A flow is the bidirectional pair of five-tuples observed between
//! two endpoints, so each direction keeps its own measured component.
//!
//! The statistics a flow carries are stated in the definitions PCAP-SD-003
//! §14.2 separates: captured bytes, original bytes and payload bytes are three
//! numbers, never one, and a total whose definition is not on the record is not
//! comparable with another. Anything the observation did not show stays `None`
//! instead of being filled in with a plausible zero.
use crate::packet::model::Endpoint;
use crate::packet::observation::{PacketObservation, TransportObservation};
use crate::session::model::flags;
use crate::shared::value_objects::{ByteCount, PacketCount, Timestamp};
use crate::DomainError;
use std::fmt;

/// Which side of a normalized endpoint pair a record was observed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowDirection {
    /// Observed in the stored (canonical) order of the pair.
    Forward,
    /// Observed from the second endpoint back to the first.
    Reverse,
}

impl FlowDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "a_to_b",
            Self::Reverse => "b_to_a",
        }
    }

    pub const fn reversed(self) -> Self {
        match self {
            Self::Forward => Self::Reverse,
            Self::Reverse => Self::Forward,
        }
    }
}

impl fmt::Display for FlowDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Five-tuple grouping key plus the direction the record was seen in.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub source: Endpoint,
    pub destination: Endpoint,
    pub protocol: String,
    pub direction: FlowDirection,
}

impl FlowKey {
    /// Builds a key from an observed record, labelling its direction against the
    /// canonical ordering of the endpoint pair.
    pub fn observed(
        source: Endpoint,
        destination: Endpoint,
        protocol: impl Into<String>,
    ) -> Result<Self, DomainError> {
        if source == destination {
            return Err(DomainError::IdenticalFlowEndpoints);
        }
        let direction = if source <= destination {
            FlowDirection::Forward
        } else {
            FlowDirection::Reverse
        };
        Ok(Self {
            source,
            destination,
            protocol: protocol.into(),
            direction,
        })
    }

    /// The same pair with its endpoints stored in canonical order.
    pub fn canonical(&self) -> Self {
        let (source, destination) = if self.source <= self.destination {
            (self.source.clone(), self.destination.clone())
        } else {
            (self.destination.clone(), self.source.clone())
        };
        Self {
            source,
            destination,
            protocol: self.protocol.clone(),
            direction: FlowDirection::Forward,
        }
    }

    pub fn is_canonical(&self) -> bool {
        self.source <= self.destination
    }

    /// True when both keys describe the same bidirectional pair.
    pub fn same_pair(&self, other: &Self) -> bool {
        self.canonical() == other.canonical()
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} > {} / {}",
            self.source.display(),
            self.destination.display(),
            self.protocol
        )
    }
}

/// Measured traffic of one direction of a flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectionalComponent {
    pub packets: PacketCount,
    pub bytes: ByteCount,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    /// Payload the transport layer carried, a separate total because a frame
    /// byte and a payload byte are different measurements (§14.2).
    /// `None` while no observation stated one.
    pub payload_bytes: Option<ByteCount>,
    /// Payload bytes counted once, from the sequence space rather than from
    /// the segment lengths. `None` until a TCP reduction has deduplicated
    /// them, which is the difference between a wire total and a data total.
    pub unique_payload_bytes: Option<ByteCount>,
}

impl DirectionalComponent {
    pub const fn empty() -> Self {
        Self {
            packets: PacketCount::zero(),
            bytes: ByteCount::zero(),
            first_seen: Timestamp::Unknown,
            last_seen: Timestamp::Unknown,
            payload_bytes: None,
            unique_payload_bytes: None,
        }
    }

    /// Absorbs one record into this direction's totals.
    pub fn observe(&mut self, at: Timestamp, bytes: ByteCount) {
        self.packets = PacketCount(self.packets.get().saturating_add(1));
        self.bytes = self.bytes.saturating_add(bytes);
        self.first_seen = Timestamp::earliest(Some(self.first_seen), at);
        self.last_seen = Timestamp::latest(Some(self.last_seen), at);
    }

    /// Absorbs one record whose payload length is also known (§14.1).
    pub fn observe_payload(&mut self, at: Timestamp, bytes: ByteCount, payload: ByteCount) {
        self.observe(at, bytes);
        self.payload_bytes = Some(
            self.payload_bytes
                .unwrap_or(ByteCount::zero())
                .saturating_add(payload),
        );
    }

    pub const fn is_empty(&self) -> bool {
        self.packets.get() == 0
    }

    /// Sums a total one of the two may never have stated.
    ///
    /// A component that carried no traffic contributes nothing, so it cannot
    /// make a stated total unstated. A component that did carry traffic without
    /// stating the total leaves the sum unstated: counting it as zero would
    /// present an understated number as a measured one (§14.2).
    fn merge_optional(
        own: Option<ByteCount>,
        other: Option<ByteCount>,
        own_empty: bool,
        other_empty: bool,
    ) -> Option<ByteCount> {
        match (own, other) {
            (Some(left), Some(right)) => Some(left.saturating_add(right)),
            (Some(left), None) if other_empty => Some(left),
            (None, Some(right)) if own_empty => Some(right),
            _ => None,
        }
    }

    /// Sums two components, keeping the widest observed time bounds.
    pub fn merge(&self, other: &Self) -> Self {
        let (own_empty, other_empty) = (self.is_empty(), other.is_empty());
        Self {
            packets: self.packets.saturating_add(other.packets),
            bytes: self.bytes.saturating_add(other.bytes),
            first_seen: Timestamp::earliest(Some(self.first_seen), other.first_seen),
            last_seen: Timestamp::latest(Some(self.last_seen), other.last_seen),
            payload_bytes: Self::merge_optional(
                self.payload_bytes,
                other.payload_bytes,
                own_empty,
                other_empty,
            ),
            unique_payload_bytes: Self::merge_optional(
                self.unique_payload_bytes,
                other.unique_payload_bytes,
                own_empty,
                other_empty,
            ),
        }
    }
}

impl Default for DirectionalComponent {
    fn default() -> Self {
        Self::empty()
    }
}

/// Rules that produced a flow's statistics, so results from different builds
/// can be told apart instead of being compared as if they were the same (§14.4).
pub const FLOW_STATISTICS_RULES: &str = "flow-statistics-a1";

/// Which byte definition a total counts (§14.2). The three are never mixed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ByteMeasure {
    /// Bytes the capture kept of each frame, the only total a truncated
    /// capture can state for sure.
    #[default]
    CapturedBytes,
    /// Bytes that were on the wire, known only when the engine reported the
    /// original length of every frame.
    OriginalBytes,
    /// The observation never stated a length this total could be based on.
    NotStated,
}

impl ByteMeasure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CapturedBytes => "captured_bytes",
            Self::OriginalBytes => "original_bytes",
            Self::NotStated => "not_stated",
        }
    }
}

/// Where a payload total came from (§14.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PayloadMeasure {
    /// Summed from the transport header of each segment, so a retransmitted
    /// segment is counted again.
    SegmentLengths,
    /// Counted once from the sequence space, so repeats do not inflate it.
    SequenceSpace,
    /// No transport payload was observed, so no payload total exists.
    #[default]
    NotObserved,
}

impl PayloadMeasure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SegmentLengths => "segment_lengths",
            Self::SequenceSpace => "sequence_space",
            Self::NotObserved => "not_observed",
        }
    }
}

/// Statement of what a flow's numbers mean, carried with them instead of
/// being assumed by the reader (§14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatisticsBasis {
    /// Definition the frame byte totals use.
    pub bytes: ByteMeasure,
    /// Definition the original length totals use, `None` when no frame
    /// carried one.
    pub original_bytes: Option<ByteMeasure>,
    /// Definition the payload totals use.
    pub payload: PayloadMeasure,
    /// True when at least one frame number was missing, so the packet span
    /// covers fewer frames than the counters report.
    pub packet_span_complete: bool,
    /// Version of the rules that computed these numbers.
    pub rules: &'static str,
}

impl Default for StatisticsBasis {
    fn default() -> Self {
        Self {
            bytes: ByteMeasure::CapturedBytes,
            original_bytes: None,
            payload: PayloadMeasure::NotObserved,
            packet_span_complete: true,
            rules: FLOW_STATISTICS_RULES,
        }
    }
}

/// Frame number span the flow's counters cover, kept apart from the packet
/// count so a gapped observation shows the gap (§14.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketRange {
    first: Option<u64>,
    last: Option<u64>,
}

impl PacketRange {
    /// Widens the span to include one frame number.
    pub fn note(&mut self, packet_number: u64) {
        self.first = Some(
            self.first
                .map_or(packet_number, |first| first.min(packet_number)),
        );
        self.last = Some(
            self.last
                .map_or(packet_number, |last| last.max(packet_number)),
        );
    }

    /// Records that a packet had no usable frame number: the span stays open
    /// rather than being narrowed to the numbers that were known.
    pub fn note_missing(&mut self) {
        self.first = None;
        self.last = None;
    }

    pub const fn first(&self) -> Option<u64> {
        self.first
    }

    pub const fn last(&self) -> Option<u64> {
        self.last
    }

    /// True when the span covers a single frame.
    pub const fn is_single(&self) -> bool {
        match (self.first, self.last) {
            (Some(first), Some(last)) => first == last,
            _ => false,
        }
    }

    pub const fn is_observed(&self) -> bool {
        self.first.is_some()
    }
}

/// Distinct protocols seen on a flow, counted rather than listed exhaustively.
///
/// The set is bounded so a flow cannot accumulate protocol names forever; the
/// names that did not fit are counted in `overflow()`, never dropped silently.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtocolDistribution {
    entries: Vec<(String, u64)>,
    overflow: u64,
}

/// Most distinct protocol names a single flow remembers.
pub const MAX_PROTOCOL_ENTRIES: usize = 16;

impl ProtocolDistribution {
    /// Counts one observed protocol name, keeping the entries sorted by name
    /// so the distribution renders in the same order every run.
    pub fn note(&mut self, protocol: &str) {
        if protocol.is_empty() {
            return;
        }
        if let Some((_, count)) = self.entries.iter_mut().find(|(name, _)| name == protocol) {
            *count = count.saturating_add(1);
            return;
        }
        if self.entries.len() >= MAX_PROTOCOL_ENTRIES {
            self.overflow = self.overflow.saturating_add(1);
            return;
        }
        let position = self
            .entries
            .binary_search_by(|(name, _)| name.as_str().cmp(protocol))
            .unwrap_or_else(|position| position);
        self.entries.insert(position, (protocol.to_owned(), 1));
    }

    pub fn entries(&self) -> &[(String, u64)] {
        &self.entries
    }

    pub fn count(&self, protocol: &str) -> Option<u64> {
        self.entries
            .iter()
            .find(|(name, _)| name == protocol)
            .map(|(_, count)| *count)
    }

    /// Distinct names that exceeded the bound.
    pub const fn overflow(&self) -> u64 {
        self.overflow
    }

    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// TCP control bits counted on a flow, in the vocabulary §14.4 lists.
///
/// A segment whose bits the capture did not show is counted in `unobserved`
/// instead of being read as a segment with no bits set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpFlagStatistics {
    pub syn: u64,
    pub ack: u64,
    pub fin: u64,
    pub rst: u64,
    /// Segments carrying no control bits this model counts and no payload.
    pub other: u64,
    /// Segments whose control bits were missing from the stored frame.
    pub unobserved: u64,
}

impl TcpFlagStatistics {
    /// Counts one segment's control bits.
    pub fn note(&mut self, bits: Option<u16>, has_payload: bool) {
        let Some(bits) = bits else {
            self.unobserved = self.unobserved.saturating_add(1);
            return;
        };
        let mut counted = false;
        for (flag, total) in [
            (flags::SYN, &mut self.syn),
            (flags::ACK, &mut self.ack),
            (flags::FIN, &mut self.fin),
            (flags::RST, &mut self.rst),
        ] {
            if bits & flag != 0 {
                *total = total.saturating_add(1);
                counted = true;
            }
        }
        if !counted && !has_payload {
            self.other = self.other.saturating_add(1);
        }
    }

    /// True when no TCP segment was counted at all.
    pub const fn is_empty(&self) -> bool {
        self.syn == 0
            && self.ack == 0
            && self.fin == 0
            && self.rst == 0
            && self.other == 0
            && self.unobserved == 0
    }
}

/// What a flow reconstruction measured, in the shape §14.1 gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowStatistics {
    /// Frame byte total of both directions, the same definition as the
    /// directional components use.
    pub captured_bytes: ByteCount,
    /// Wire lengths as reported, `None` while no frame stated one.
    pub original_bytes: Option<ByteCount>,
    /// Truncated frames: why the captured total is below the original one.
    pub truncated_packets: u64,
    pub protocols: ProtocolDistribution,
    /// TCP control bits, `None` for a flow that never showed a TCP segment.
    pub flags: Option<TcpFlagStatistics>,
    pub packet_range: PacketRange,
    pub basis: StatisticsBasis,
}

impl FlowStatistics {
    /// Fold target of one observation, stated in the definitions §14.2 keeps
    /// apart: `payload` is what the transport carried, `bits` the TCP control
    /// bits when the segment had them.
    pub fn note(
        &mut self,
        packet_number: Option<u64>,
        captured: u64,
        original: Option<u64>,
        protocol: Option<&str>,
        bits: TcpBits,
        has_payload: bool,
    ) {
        self.captured_bytes = self.captured_bytes.saturating_add(ByteCount(captured));
        if let Some(original) = original {
            self.original_bytes = Some(
                self.original_bytes
                    .unwrap_or(ByteCount::zero())
                    .saturating_add(ByteCount(original)),
            );
            if self.basis.original_bytes.is_none() {
                self.basis.original_bytes = Some(ByteMeasure::OriginalBytes);
            }
            if original > captured {
                self.truncated_packets = self.truncated_packets.saturating_add(1);
            }
        }
        match packet_number {
            Some(number) => self.packet_range.note(number),
            None => {
                self.packet_range.note_missing();
                self.basis.packet_span_complete = false;
            }
        }
        if let Some(protocol) = protocol {
            self.protocols.note(protocol);
        }
        if bits.is_tcp() {
            // A flow that showed TCP somewhere counts a segment whose bits
            // were missing as unobserved, never as a segment without bits.
            self.flags
                .get_or_insert_with(TcpFlagStatistics::default)
                .note(bits.observed(), has_payload);
        }
    }
}

/// What an observation said about the TCP control bits of a segment.
///
/// Three states because two would lie: a segment that was not TCP at all
/// must not be counted as a TCP segment whose bits went missing (§14.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpBits {
    /// The segment carried no TCP, so the flag statistics skip it.
    NotTcp,
    /// A TCP segment whose control bits the stored frame did not reach.
    Unobserved,
    /// A TCP segment together with its raw control bits.
    Observed(u16),
}

impl TcpBits {
    pub const fn observed(self) -> Option<u16> {
        match self {
            Self::Observed(bits) => Some(bits),
            _ => None,
        }
    }

    pub const fn is_tcp(self) -> bool {
        !matches!(self, Self::NotTcp)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidirectionalFlow {
    /// Canonical endpoint pair; the stored order defines which side is `a`.
    pub key: FlowKey,
    pub a_to_b: DirectionalComponent,
    pub b_to_a: DirectionalComponent,
    /// Statistics the reconstruction folded in, carried with the statement of
    /// what their numbers mean (§14.1~§14.4).
    pub statistics: FlowStatistics,
}

impl BidirectionalFlow {
    /// Starts an empty flow from any key belonging to the pair.
    pub fn new(key: &FlowKey) -> Self {
        Self {
            key: key.canonical(),
            a_to_b: DirectionalComponent::empty(),
            b_to_a: DirectionalComponent::empty(),
            statistics: FlowStatistics::default(),
        }
    }

    /// Records one observation, routing it to the component it belongs to.
    pub fn observe(&mut self, direction: FlowDirection, at: Timestamp, bytes: ByteCount) {
        match direction {
            FlowDirection::Forward => self.a_to_b.observe(at, bytes),
            FlowDirection::Reverse => self.b_to_a.observe(at, bytes),
        }
    }

    pub fn observe_key(&mut self, key: &FlowKey, at: Timestamp, bytes: ByteCount) {
        self.observe(key.direction, at, bytes);
    }

    /// Folds one standardized observation in: the directional totals keep the
    /// packet and byte counts, the statistics keep the definitions §14
    /// separates from them.
    pub fn fold(&mut self, observation: &FlowObservation) {
        let has_payload = observation.payload_bytes.unwrap_or(0) > 0;
        {
            let component = match observation.direction {
                FlowDirection::Forward => &mut self.a_to_b,
                FlowDirection::Reverse => &mut self.b_to_a,
            };
            match observation.payload_bytes {
                Some(payload) => component.observe_payload(
                    observation.at,
                    ByteCount(observation.captured_bytes),
                    ByteCount(payload),
                ),
                None => component.observe(observation.at, ByteCount(observation.captured_bytes)),
            }
        }
        if has_payload {
            self.statistics.basis.payload = PayloadMeasure::SegmentLengths;
        }
        self.statistics.note(
            observation.packet_number,
            observation.captured_bytes,
            observation.original_bytes,
            observation.protocol.as_deref(),
            observation.tcp_bits(),
            has_payload,
        );
    }

    /// Records the payload one direction sent counted once, from the sequence
    /// space. It is kept beside the segment-length total instead of replacing
    /// it: the two answer different questions (§14.2).
    pub fn note_unique_payload(&mut self, direction: FlowDirection, bytes: u64) {
        let component = match direction {
            FlowDirection::Forward => &mut self.a_to_b,
            FlowDirection::Reverse => &mut self.b_to_a,
        };
        component.unique_payload_bytes = Some(ByteCount(bytes));
        if self.statistics.basis.payload == PayloadMeasure::SegmentLengths {
            self.statistics.basis.payload = PayloadMeasure::SequenceSpace;
        }
    }

    /// True when the observation showed traffic in only one direction (§14.1),
    /// a fact a reader needs before interpreting the totals.
    pub fn observed_one_way(&self) -> bool {
        let total = self.a_to_b.packets.get() + self.b_to_a.packets.get();
        total > 0 && self.a_to_b.packets.get() * self.b_to_a.packets.get() == 0
    }

    /// Total over both directions, never losing a component's contribution.
    pub fn aggregate(&self) -> DirectionalComponent {
        self.a_to_b.merge(&self.b_to_a)
    }

    pub fn is_bidirectional(&self) -> bool {
        !self.a_to_b.is_empty() && !self.b_to_a.is_empty()
    }
}

/// One standardized observation expressed in the definitions a flow counts in
/// (§14.1~§14.2). Every quantity that the observation did not state is `None`,
/// so folding it cannot invent a measurement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowObservation {
    pub direction: FlowDirection,
    pub at: Timestamp,
    /// Frame number, absent when the engine reported none.
    pub packet_number: Option<u64>,
    pub captured_bytes: u64,
    pub original_bytes: Option<u64>,
    pub payload_bytes: Option<u64>,
    /// Deepest protocol name the engine dissected.
    pub protocol: Option<String>,
    bits: TcpBits,
}

impl FlowObservation {
    /// Reads one observation of a flow whose canonical pair has already
    /// decided which side `direction` is.
    pub fn of(observation: &PacketObservation, direction: FlowDirection) -> Self {
        let payload = match observation.transport.as_ref() {
            // A segment whose payload length the frame did not show has no
            // payload total; reading it as zero would fake a measurement.
            Some(TransportObservation::Tcp(tcp)) => tcp.payload_length.map(u64::from),
            Some(TransportObservation::Udp(udp)) => udp.payload_length(),
            Some(TransportObservation::Other { .. }) | None => None,
        };
        let bits = match observation.transport.as_ref() {
            Some(TransportObservation::Tcp(tcp)) => {
                tcp.flags.map_or(TcpBits::Unobserved, TcpBits::Observed)
            }
            _ => TcpBits::NotTcp,
        };
        Self {
            direction,
            at: observation
                .timestamp
                .map_or(Timestamp::Unknown, |stamp| stamp.to_timestamp()),
            packet_number: (observation.packet_number > 0).then_some(observation.packet_number),
            captured_bytes: u64::from(observation.frame.captured_length),
            original_bytes: observation.frame.original_length.map(u64::from),
            payload_bytes: payload,
            protocol: observation.top_protocol().map(str::to_owned),
            bits,
        }
    }

    pub const fn tcp_bits(&self) -> TcpBits {
        self.bits
    }
}

/// Where a flow's own observation had reached (§5.1).
///
/// This is not the transport session's state: a flow can outlive the
/// connection it carried, and being released from memory says nothing about
/// the network having closed anything (§5.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FlowLifecycleState {
    /// Still receiving packets belonging to the flow.
    #[default]
    Active,
    /// No new packet inside the observed window.
    Idle,
    /// Ended by the lifecycle rules of §5.3.
    Closed,
    /// Released because the registry reached its bound.
    Evicted,
    /// The capture ended or the data was too sparse to confirm a lifecycle.
    Incomplete,
}

impl FlowLifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Idle => "idle",
            Self::Closed => "closed",
            Self::Evicted => "evicted",
            Self::Incomplete => "incomplete",
        }
    }

    /// Order a registry releases state in: closed and archived flows go first,
    /// a flow still receiving last (§15.8).
    pub const fn eviction_rank(self) -> u8 {
        match self {
            Self::Closed => 0,
            Self::Idle => 1,
            Self::Incomplete => 2,
            Self::Active => 3,
            Self::Evicted => 4,
        }
    }

    /// True once the flow will not be updated again for the observed capture.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Evicted)
    }
}

impl fmt::Display for FlowLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a flow stopped being updated, recorded separately from its last
/// statistics (§5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowTerminationReason {
    /// Every transport session on the pair had ended.
    AllSessionsClosed,
    /// The idle threshold of the offline analysis passed.
    IdleTimeout,
    /// The capture ended; this is never a normal connection close (§5.3).
    CaptureEof,
    /// The registry released the flow to stay within its bound.
    ResourceEviction,
    /// An analysis limit stopped the flow from being updated further.
    AnalysisLimit,
    /// The flow stopped being updated for a reason the observation did not show.
    Unknown,
}

impl FlowTerminationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllSessionsClosed => "all_sessions_closed",
            Self::IdleTimeout => "idle_timeout",
            Self::CaptureEof => "capture_eof",
            Self::ResourceEviction => "resource_eviction",
            Self::AnalysisLimit => "analysis_limit",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for FlowTerminationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::observation::{
        FrameObservation, NetworkObservation, PacketObservation, PacketTimestamp, TcpObservation,
        TransportObservation,
    };
    use std::net::IpAddr;

    const SYN: u16 = flags::SYN;
    const ACK: u16 = flags::ACK;
    const CLIENT: &str = "10.0.0.1";
    const SERVER: &str = "10.0.0.2";

    fn a() -> Endpoint {
        Endpoint::network("10.0.0.1", Some(1234))
    }

    fn b() -> Endpoint {
        Endpoint::network("10.0.0.2", Some(443))
    }

    #[test]
    fn keys_normalize_the_endpoint_pair() {
        let forward = FlowKey::observed(a(), b(), "tcp").expect("distinct endpoints");
        let backward = FlowKey::observed(b(), a(), "tcp").expect("distinct endpoints");
        assert_eq!(forward.direction, FlowDirection::Forward);
        assert_eq!(backward.direction, FlowDirection::Reverse);
        assert_eq!(forward.canonical(), backward.canonical());
        assert!(forward.same_pair(&backward));
        assert!(forward.is_canonical());
        assert!(!backward.is_canonical());
    }

    #[test]
    fn identical_endpoints_are_not_a_flow() {
        assert!(matches!(
            FlowKey::observed(a(), a(), "tcp"),
            Err(DomainError::IdenticalFlowEndpoints)
        ));
    }

    #[test]
    fn protocol_keeps_a_flow_apart() {
        let tcp = FlowKey::observed(a(), b(), "tcp").expect("valid");
        let udp = FlowKey::observed(a(), b(), "udp").expect("valid");
        assert!(!tcp.same_pair(&udp));
    }

    #[test]
    fn directional_components_keep_their_own_totals() {
        let mut flow = BidirectionalFlow::new(&FlowKey::observed(b(), a(), "tcp").expect("valid"));
        flow.observe(
            FlowDirection::Forward,
            Timestamp::micros(20),
            ByteCount(100),
        );
        flow.observe(FlowDirection::Reverse, Timestamp::micros(10), ByteCount(50));
        flow.observe(FlowDirection::Reverse, Timestamp::micros(30), ByteCount(25));

        assert_eq!(flow.a_to_b.packets, PacketCount(1));
        assert_eq!(flow.a_to_b.bytes, ByteCount(100));
        assert_eq!(flow.b_to_a.packets, PacketCount(2));
        assert_eq!(flow.b_to_a.bytes, ByteCount(75));
        assert!(flow.is_bidirectional());

        let total = flow.aggregate();
        assert_eq!(total.packets, PacketCount(3));
        assert_eq!(total.bytes, ByteCount(175));
        assert_eq!(total.first_seen, Timestamp::micros(10));
        assert_eq!(total.last_seen, Timestamp::micros(30));
    }

    #[test]
    fn unknown_timestamps_do_not_destroy_the_bounds() {
        let mut component = DirectionalComponent::empty();
        component.observe(Timestamp::Unknown, ByteCount(10));
        assert_eq!(component.first_seen, Timestamp::Unknown);
        component.observe(Timestamp::micros(5), ByteCount(10));
        assert_eq!(component.first_seen, Timestamp::micros(5));
        assert_eq!(component.last_seen, Timestamp::micros(5));
        component.observe(Timestamp::Unknown, ByteCount(10));
        assert_eq!(component.last_seen, Timestamp::micros(5));
        assert_eq!(component.packets, PacketCount(3));
    }

    #[test]
    fn counters_saturate_on_absurd_totals() {
        let mut component = DirectionalComponent {
            packets: PacketCount(u64::MAX),
            bytes: ByteCount(u64::MAX),
            first_seen: Timestamp::micros(1),
            last_seen: Timestamp::micros(2),
            ..DirectionalComponent::empty()
        };
        component.observe(Timestamp::micros(3), ByteCount(9));
        assert_eq!(component.packets, PacketCount(u64::MAX));
        assert_eq!(component.bytes, ByteCount(u64::MAX));
        assert_eq!(component.last_seen, Timestamp::micros(3));
    }

    #[test]
    fn flow_keys_render_readable_labels() {
        let key = FlowKey::observed(a(), b(), "tcp").expect("valid");
        assert_eq!(key.to_string(), "10.0.0.1:1234 > 10.0.0.2:443 / tcp");
        assert_eq!(FlowDirection::Reverse.as_str(), "b_to_a");
    }

    fn segment(
        number: u64,
        at_micros: i64,
        forward: bool,
        flags: Option<u16>,
        payload: Option<u32>,
        captured: u32,
        original: Option<u32>,
    ) -> PacketObservation {
        let (source, destination) = if forward {
            (CLIENT, SERVER)
        } else {
            (SERVER, CLIENT)
        };
        PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds: at_micros.div_euclid(1_000_000),
                nanoseconds: (at_micros.rem_euclid(1_000_000) * 1_000) as u32,
            }),
            frame: FrameObservation {
                captured_length: captured,
                original_length: original,
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: source.parse::<IpAddr>().expect("a literal address"),
                destination: destination.parse::<IpAddr>().expect("a literal address"),
                protocol_number: Some(6),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: if forward { 1234 } else { 443 },
                destination_port: if forward { 443 } else { 1234 },
                sequence_number: Some(100),
                acknowledgement_number: Some(500),
                flags,
                window_size: Some(64_000),
                payload_length: payload,
            })),
            application: Vec::new(),
            raw_protocols: vec!["frame".into(), "eth".into(), "ip".into(), "tcp".into()],
        }
    }

    fn fold_segment(flow: &mut BidirectionalFlow, observation: &PacketObservation) {
        let direction = if forward_side(observation) {
            FlowDirection::Forward
        } else {
            FlowDirection::Reverse
        };
        flow.fold(&FlowObservation::of(observation, direction));
    }

    /// The canonical pair of the test flow is `10.0.0.1:1234 > 10.0.0.2:443`,
    /// so a segment from the client is the forward side of it.
    fn forward_side(observation: &PacketObservation) -> bool {
        observation
            .network
            .as_ref()
            .is_some_and(|network| network.source == CLIENT.parse::<IpAddr>().expect("literal"))
    }

    fn flow() -> BidirectionalFlow {
        BidirectionalFlow::new(&FlowKey::observed(a(), b(), "tcp").expect("valid"))
    }

    #[test]
    fn folding_a_segment_states_which_bytes_it_counted() {
        let mut observed = flow();
        fold_segment(
            &mut observed,
            &segment(4, 20, true, Some(ACK), Some(10), 70, Some(70)),
        );
        assert_eq!(observed.a_to_b.packets, PacketCount(1));
        assert_eq!(observed.a_to_b.bytes, ByteCount(70));
        assert_eq!(observed.a_to_b.payload_bytes, Some(ByteCount(10)));
        assert_eq!(observed.statistics.captured_bytes, ByteCount(70));
        assert_eq!(observed.statistics.original_bytes, Some(ByteCount(70)));
        assert_eq!(observed.statistics.basis.bytes, ByteMeasure::CapturedBytes);
        assert_eq!(
            observed.statistics.basis.payload,
            PayloadMeasure::SegmentLengths,
            "the payload total came from the segment length, not the sequence space"
        );
        assert_eq!(observed.statistics.packet_range.first(), Some(4));
        assert_eq!(observed.statistics.protocols.count("tcp"), Some(1));
    }

    #[test]
    fn a_truncated_frame_keeps_its_two_byte_totals_apart() {
        let mut observed = flow();
        fold_segment(
            &mut observed,
            &segment(1, 10, true, Some(SYN), Some(0), 60, Some(1_460)),
        );
        assert_eq!(observed.statistics.captured_bytes, ByteCount(60));
        assert_eq!(observed.statistics.original_bytes, Some(ByteCount(1_460)));
        assert_eq!(observed.statistics.truncated_packets, 1);
        assert_eq!(
            observed.statistics.basis.original_bytes,
            Some(ByteMeasure::OriginalBytes)
        );
        assert_eq!(observed.a_to_b.payload_bytes, Some(ByteCount(0)));
    }

    #[test]
    fn a_missing_payload_statement_stays_unmeasured() {
        let mut observed = flow();
        // A frame truncated inside the transport header reports no length.
        fold_segment(
            &mut observed,
            &segment(1, 10, true, Some(SYN), None, 40, None),
        );
        assert_eq!(
            observed.a_to_b.payload_bytes, None,
            "zero would be an invented measurement"
        );
        assert_eq!(
            observed.statistics.basis.payload,
            PayloadMeasure::NotObserved
        );
    }

    #[test]
    fn flag_statistics_count_the_bits_and_the_bits_that_are_missing() {
        let mut observed = flow();
        for (number, bits) in [(1u64, Some(SYN)), (2, Some(SYN | ACK)), (3, Some(ACK))] {
            fold_segment(
                &mut observed,
                &segment(
                    number,
                    10 * i64::try_from(number).expect("a small frame number"),
                    true,
                    bits,
                    Some(0),
                    60,
                    Some(60),
                ),
            );
        }
        fold_segment(&mut observed, &segment(4, 40, false, None, None, 40, None));
        let flags = observed.statistics.flags.expect("the flow showed TCP");
        assert_eq!(flags.syn, 2);
        assert_eq!(flags.ack, 2);
        assert_eq!(flags.fin, 0);
        assert_eq!(flags.rst, 0);
        assert_eq!(
            flags.unobserved, 1,
            "a truncated TCP segment is not a segment without bits"
        );
    }

    #[test]
    fn unique_payload_is_reported_beside_the_segment_total() {
        let mut observed = flow();
        fold_segment(
            &mut observed,
            &segment(1, 10, true, Some(ACK), Some(10), 70, Some(70)),
        );
        observed.note_unique_payload(FlowDirection::Forward, 4);
        assert_eq!(observed.a_to_b.payload_bytes, Some(ByteCount(10)));
        assert_eq!(observed.a_to_b.unique_payload_bytes, Some(ByteCount(4)));
        assert_eq!(
            observed.statistics.basis.payload,
            PayloadMeasure::SequenceSpace
        );
        let total = observed.aggregate();
        assert_eq!(
            total.payload_bytes,
            Some(ByteCount(10)),
            "an empty direction contributes nothing rather than hiding the total"
        );
        assert_eq!(total.unique_payload_bytes, Some(ByteCount(4)));
        // The peer answers, but its frame never stated a payload length.
        fold_segment(
            &mut observed,
            &segment(3, 30, false, Some(ACK), None, 60, None),
        );
        let partial = observed.aggregate();
        assert_eq!(
            partial.payload_bytes, None,
            "a direction that carried traffic without stating a payload leaves the total unstated"
        );
    }

    #[test]
    fn one_way_traffic_is_named_as_such() {
        let mut observed = flow();
        fold_segment(
            &mut observed,
            &segment(1, 10, true, Some(ACK), Some(10), 70, Some(70)),
        );
        assert!(observed.observed_one_way());
        assert!(!observed.is_bidirectional());
        fold_segment(
            &mut observed,
            &segment(2, 20, false, Some(ACK), Some(0), 60, Some(60)),
        );
        assert!(!observed.observed_one_way());
    }

    #[test]
    fn the_protocol_distribution_stays_bounded_and_ordered() {
        let mut distribution = ProtocolDistribution::default();
        for index in 0..(MAX_PROTOCOL_ENTRIES + 4) {
            distribution.note(&format!("proto{index:02}"));
        }
        assert_eq!(
            distribution.entries().len(),
            MAX_PROTOCOL_ENTRIES,
            "the bound holds no matter how many names arrive"
        );
        assert_eq!(distribution.overflow(), 4);
        let mut names: Vec<&str> = distribution
            .entries()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(
            distribution
                .entries()
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            names,
            "entries are stored in name order so the output is deterministic"
        );
        distribution.note("proto00");
        assert_eq!(distribution.count("proto00"), Some(2));
    }

    #[test]
    fn a_packet_span_with_a_missing_number_is_declared_not_narrowed() {
        let mut observed = flow();
        fold_segment(
            &mut observed,
            &segment(7, 10, true, Some(ACK), Some(1), 61, Some(61)),
        );
        let mut anonymous = segment(8, 20, true, Some(ACK), Some(1), 61, Some(61));
        anonymous.packet_number = 0;
        fold_segment(&mut observed, &anonymous);
        assert!(
            !observed.statistics.packet_range.is_observed(),
            "the span cannot claim a range it does not fully cover"
        );
        assert!(!observed.statistics.basis.packet_span_complete);
        assert_eq!(observed.a_to_b.packets, PacketCount(2));
    }

    #[test]
    fn lifecycle_states_rank_their_release_order() {
        assert!(
            FlowLifecycleState::Closed.eviction_rank() < FlowLifecycleState::Idle.eviction_rank()
        );
        assert!(
            FlowLifecycleState::Idle.eviction_rank() < FlowLifecycleState::Active.eviction_rank()
        );
        assert!(!FlowLifecycleState::Active.is_terminal());
        assert!(FlowLifecycleState::Closed.is_terminal());
        assert_eq!(FlowLifecycleState::default(), FlowLifecycleState::Active);
        assert_eq!(FlowTerminationReason::CaptureEof.as_str(), "capture_eof");
        assert_eq!(
            FlowTerminationReason::ResourceEviction.to_string(),
            "resource_eviction"
        );
    }
}
