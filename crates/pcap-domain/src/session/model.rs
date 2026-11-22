//! Transport session observations: TCP connections and the UDP pseudo
//! sessions an analysis can only infer from datagram activity. Every label
//! describes recorded evidence only; absent evidence is reported as not
//! observed rather than inferred.
use crate::flow::model::FlowDirection;
use crate::packet::model::{Endpoint, PacketRecord};
use crate::shared::value_objects::{ByteCount, PacketCount, Timestamp};
use crate::DomainError;
use std::collections::BTreeMap;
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HandshakeStatus {
    /// No SYN was seen in either direction.
    #[default]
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

/// Endpoint pair of a UDP pseudo session, stored in canonical order (§12.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UdpSessionKey {
    pub a: Endpoint,
    pub b: Endpoint,
}

impl UdpSessionKey {
    /// Orders the observed endpoints and reports which side the datagram came
    /// from, so both directions collapse onto the same session.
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
        format!("udp-{}-{}", self.a.display(), self.b.display())
    }
}

/// The activity window a UDP pseudo session is judged by (§12.3~§12.4).
///
/// The idle threshold is an analysis policy, not a closure the protocol
/// defines: UDP has no concept of a session ending.
pub const DEFAULT_UDP_IDLE_TIMEOUT_MICROS: u64 = 120 * 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpSessionPolicy {
    /// Silence after which the next datagram starts a new session.
    pub idle_timeout_micros: u64,
    /// Longest window followed for one pair, `None` when silence is the only
    /// boundary the analysis applies.
    pub maximum_session_micros: Option<u64>,
}

impl Default for UdpSessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_micros: DEFAULT_UDP_IDLE_TIMEOUT_MICROS,
            maximum_session_micros: None,
        }
    }
}

/// Why a UDP window ends where it does, recorded instead of inferred (§12.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UdpBoundaryReason {
    /// No boundary has been reached: the window is still being followed.
    #[default]
    Open,
    /// The idle threshold passed, so a new window started (§12.4).
    IdleThreshold,
    /// The longest followed window length passed, so a new window started.
    MaximumDuration,
    /// The capture ended with the window still open: not a closure.
    CaptureEnd,
    /// A datagram carried no usable timestamp, so no window could be judged.
    Untimed,
}

impl UdpBoundaryReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::IdleThreshold => "idle_threshold",
            Self::MaximumDuration => "maximum_duration",
            Self::CaptureEnd => "capture_end",
            Self::Untimed => "untimed",
        }
    }
}

impl fmt::Display for UdpBoundaryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one datagram did against the window that was open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpWindowDecision {
    /// The datagram belonged to the open window.
    Same,
    /// The window had passed: the session keeps that boundary and a new
    /// window starts (§12.4: the split basis is recorded, never silent).
    Split(UdpBoundaryReason),
    /// Without a timestamp on both sides the window could not be judged, so
    /// the datagram joined the open window with that stated.
    Untimed,
}

/// A UDP conversation inferred from datagram activity: the only kind of
/// session a connectionless protocol allows (§12.1~§12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpPseudoSession {
    pub key: UdpSessionKey,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub packets: PacketCount,
    pub captured_bytes: ByteCount,
    /// Payload the datagrams carried, `None` while no observation stated one.
    pub payload_bytes: Option<ByteCount>,
    /// Datagrams whose length the stored frame did not reach: the payload
    /// total may be below what was sent, stated instead of guessed (§9.1).
    pub payload_unstated: u64,
    pub packets_a: PacketCount,
    pub packets_b: PacketCount,
    pub boundary: UdpBoundaryReason,
}

impl UdpPseudoSession {
    pub fn new(key: UdpSessionKey) -> Self {
        Self {
            key,
            first_seen: Timestamp::Unknown,
            last_seen: Timestamp::Unknown,
            packets: PacketCount::zero(),
            captured_bytes: ByteCount::zero(),
            payload_bytes: None,
            payload_unstated: 0,
            packets_a: PacketCount::zero(),
            packets_b: PacketCount::zero(),
            boundary: UdpBoundaryReason::Open,
        }
    }

    /// Folds one datagram in, judging it against the policy's window. A split
    /// leaves the counters alone: the caller starts the next window.
    pub fn observe(
        &mut self,
        datagram: &UdpDatagram,
        policy: &UdpSessionPolicy,
    ) -> UdpWindowDecision {
        if self.packets == PacketCount::zero() {
            self.fold(datagram);
            return UdpWindowDecision::Same;
        }
        let decision = self.judge(datagram.at, policy);
        match decision {
            UdpWindowDecision::Split(reason) => {
                self.boundary = reason;
                decision
            }
            UdpWindowDecision::Untimed => {
                if self.boundary == UdpBoundaryReason::Open {
                    self.boundary = UdpBoundaryReason::Untimed;
                }
                self.fold(datagram);
                decision
            }
            UdpWindowDecision::Same => {
                self.fold(datagram);
                decision
            }
        }
    }

    fn judge(&self, at: Timestamp, policy: &UdpSessionPolicy) -> UdpWindowDecision {
        let (Some(last), Some(now)) = (self.last_seen.as_micros(), at.as_micros()) else {
            return UdpWindowDecision::Untimed;
        };
        let silence = now.checked_sub(last);
        match silence {
            // Out of order is not a window that passed: the observation
            // cannot say, so it is folded in and stated as untimed.
            Some(delta) if delta < 0 => UdpWindowDecision::Untimed,
            Some(delta)
                if u64::try_from(delta).unwrap_or(u64::MAX) > policy.idle_timeout_micros =>
            {
                UdpWindowDecision::Split(UdpBoundaryReason::IdleThreshold)
            }
            Some(_) => match (self.first_seen.as_micros(), policy.maximum_session_micros) {
                (Some(first), Some(limit)) => {
                    let span = now
                        .checked_sub(first)
                        .and_then(|span| u64::try_from(span).ok());
                    match span {
                        Some(span) if span > limit => {
                            UdpWindowDecision::Split(UdpBoundaryReason::MaximumDuration)
                        }
                        _ => UdpWindowDecision::Same,
                    }
                }
                _ => UdpWindowDecision::Same,
            },
            None => UdpWindowDecision::Untimed,
        }
    }

    fn fold(&mut self, datagram: &UdpDatagram) {
        let one = PacketCount(1);
        self.packets = self.packets.saturating_add(one);
        self.captured_bytes = self
            .captured_bytes
            .saturating_add(ByteCount(datagram.captured_bytes));
        match datagram.payload_bytes {
            Some(payload) => {
                self.payload_bytes = Some(
                    self.payload_bytes
                        .unwrap_or(ByteCount::zero())
                        .saturating_add(ByteCount(payload)),
                );
            }
            // A datagram whose length the frame did not show is not evidence
            // of zero payload: it is counted as unstated.
            None => self.payload_unstated = self.payload_unstated.saturating_add(1),
        }
        match datagram.direction {
            FlowDirection::Forward => self.packets_a = self.packets_a.saturating_add(one),
            FlowDirection::Reverse => self.packets_b = self.packets_b.saturating_add(one),
        }
        self.first_seen = Timestamp::earliest(Some(self.first_seen), datagram.at);
        self.last_seen = Timestamp::latest(Some(self.last_seen), datagram.at);
    }

    /// Marks the window as ended by the capture, the boundary §12.3 lists
    /// that must never be read as a protocol closure.
    pub fn close_at_capture_end(&mut self) {
        if self.boundary == UdpBoundaryReason::Open {
            self.boundary = UdpBoundaryReason::CaptureEnd;
        }
    }

    pub fn duration_micros(&self) -> Option<u64> {
        match (self.first_seen.as_micros(), self.last_seen.as_micros()) {
            (Some(first), Some(last)) if last >= first => u64::try_from(last - first).ok(),
            _ => None,
        }
    }

    pub fn is_bidirectional(&self) -> bool {
        self.packets_a != PacketCount::zero() && self.packets_b != PacketCount::zero()
    }

    /// True when traffic was only ever seen going one way (§12.3), which the
    /// reader needs before interpreting the totals.
    pub fn observed_one_way(&self) -> bool {
        self.packets != PacketCount::zero() && !self.is_bidirectional()
    }

    pub fn session_id(&self) -> String {
        self.key.session_id()
    }
}

/// One UDP datagram as the session table needs it (§12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpDatagram {
    pub key: UdpSessionKey,
    pub direction: FlowDirection,
    pub at: Timestamp,
    pub captured_bytes: u64,
    /// `None` when the stored frame did not reach the UDP length field.
    pub payload_bytes: Option<u64>,
}

/// Most UDP endpoint pairs a single analysis follows.
pub const MAX_UDP_PAIRS: usize = 4_096;

/// Most windows remembered for one pair before the oldest are released.
pub const MAX_UDP_WINDOWS_PER_PAIR: usize = 64;

/// The UDP pseudo sessions of one analysis, bounded so the state cannot grow
/// with the packet count (§12.2, PCAP-PLAN-001 M1).
#[derive(Clone, Debug)]
pub struct UdpSessionTable {
    policy: UdpSessionPolicy,
    windows: BTreeMap<UdpSessionKey, Vec<UdpPseudoSession>>,
    refused_pairs: u64,
    released_windows: u64,
    folded_datagrams: u64,
}

/// What the table did with one datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpTableOutcome {
    /// The datagram joined the window already open for its pair.
    Folded,
    /// A second window for a known pair started at a recorded boundary.
    Split(UdpBoundaryReason),
    /// The pair was seen for the first time.
    Started,
    /// The table had reached its bound, so the datagram was not attributed:
    /// counted in the statistics, never silently dropped.
    Refused,
}

impl UdpSessionTable {
    pub const fn new(policy: UdpSessionPolicy) -> Self {
        Self {
            policy,
            windows: BTreeMap::new(),
            refused_pairs: 0,
            released_windows: 0,
            folded_datagrams: 0,
        }
    }

    pub const fn policy(&self) -> &UdpSessionPolicy {
        &self.policy
    }

    /// Folds one datagram in, starting a window when the policy says the
    /// previous one had passed.
    pub fn observe(&mut self, datagram: &UdpDatagram) -> UdpTableOutcome {
        if !self.windows.contains_key(&datagram.key) && self.windows.len() >= MAX_UDP_PAIRS {
            self.refused_pairs = self.refused_pairs.saturating_add(1);
            return UdpTableOutcome::Refused;
        }
        let entry = self.windows.entry(datagram.key.clone()).or_default();
        let open = entry.last_mut();
        let outcome = match open {
            None => {
                let mut session = UdpPseudoSession::new(datagram.key.clone());
                session.observe(datagram, &self.policy);
                entry.push(session);
                UdpTableOutcome::Started
            }
            Some(current) => match current.observe(datagram, &self.policy) {
                UdpWindowDecision::Same | UdpWindowDecision::Untimed => UdpTableOutcome::Folded,
                UdpWindowDecision::Split(reason) => {
                    if entry.len() >= MAX_UDP_WINDOWS_PER_PAIR {
                        // The oldest window is released; its datagrams were
                        // already counted when they arrived, so only the
                        // release itself is recorded here (§15.8).
                        entry.remove(0);
                        self.released_windows = self.released_windows.saturating_add(1);
                    }
                    let mut session = UdpPseudoSession::new(datagram.key.clone());
                    session.observe(datagram, &self.policy);
                    entry.push(session);
                    UdpTableOutcome::Split(reason)
                }
            },
        };
        if !matches!(outcome, UdpTableOutcome::Refused) {
            self.folded_datagrams = self.folded_datagrams.saturating_add(1);
        }
        outcome
    }

    /// Ends every open window with the capture, the boundary §12.3 lists that
    /// is never a protocol closure.
    pub fn finish(&mut self) {
        for sessions in self.windows.values_mut() {
            for session in sessions {
                session.close_at_capture_end();
            }
        }
    }

    pub fn pairs(&self) -> usize {
        self.windows.len()
    }

    pub fn windows(&self) -> Vec<&UdpPseudoSession> {
        self.windows
            .values()
            .flat_map(|sessions| sessions.iter())
            .collect()
    }

    pub fn bidirectional_pairs(&self) -> usize {
        self.windows
            .values()
            .map(|sessions| {
                sessions
                    .iter()
                    .filter(|session| session.is_bidirectional())
                    .count()
            })
            .sum()
    }

    /// Pairs that could not be opened because the table was full.
    pub const fn refused_pairs(&self) -> u64 {
        self.refused_pairs
    }

    /// Windows released to stay within the per-pair bound.
    pub const fn released_windows(&self) -> u64 {
        self.released_windows
    }

    /// Datagrams that reached a window, including the one that opened a new
    /// one, so a reader can compare the retained sessions with the traffic
    /// that produced them. Refusals are counted separately.
    pub const fn folded_datagrams(&self) -> u64 {
        self.folded_datagrams
    }
}

/// The transport session an application protocol rode on (§13.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportSessionRef {
    Tcp(TcpSessionKey),
    Udp(UdpSessionKey),
}

impl TransportSessionRef {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "tcp",
            Self::Udp(_) => "udp",
        }
    }

    pub fn session_id(&self) -> String {
        match self {
            Self::Tcp(key) => key.session_id(),
            Self::Udp(key) => key.session_id(),
        }
    }
}

/// Association of one application protocol session with the transport session
/// that carried it (§13.2).
///
/// Only the association is recorded here: naming the transactions inside it is
/// the protocol exchange phase's work, so no request or response is invented by
/// the session model (§13.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationSessionRegistration {
    pub protocol: String,
    pub transport: TransportSessionRef,
    pub started_at: Timestamp,
    /// `Unknown` while no observation of the session was the last one seen.
    pub ended_at: Timestamp,
    pub packets: PacketCount,
}

impl ApplicationSessionRegistration {
    pub fn new(protocol: impl Into<String>, transport: TransportSessionRef, at: Timestamp) -> Self {
        Self {
            protocol: protocol.into(),
            transport,
            started_at: at,
            ended_at: at,
            packets: PacketCount(1),
        }
    }

    /// Records one more observation of the same association.
    pub fn note(&mut self, at: Timestamp) {
        self.packets = PacketCount(self.packets.get().saturating_add(1));
        self.ended_at = Timestamp::latest(Some(self.ended_at), at);
        self.started_at = Timestamp::earliest(Some(self.started_at), at);
    }

    /// The window the association was observed over, `None` when either end
    /// had no timestamp (§13.2 keeps `started_at`/`ended_at` optional in
    /// effect rather than filled with a placeholder).
    pub fn duration_micros(&self) -> Option<u64> {
        match (self.started_at.as_micros(), self.ended_at.as_micros()) {
            (Some(start), Some(end)) if end >= start => u64::try_from(end - start).ok(),
            _ => None,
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

    fn udp_key() -> UdpSessionKey {
        UdpSessionKey::from_observation(a(), b())
            .expect("distinct endpoints")
            .0
    }

    fn datagram(at: i64, direction: FlowDirection, payload: Option<u64>) -> UdpDatagram {
        UdpDatagram {
            key: udp_key(),
            direction,
            at: Timestamp::micros(at),
            captured_bytes: 60 + payload.unwrap_or(0),
            payload_bytes: payload,
        }
    }

    #[test]
    fn a_udp_pair_keeps_one_canonical_identity() {
        let (forward, direction) = UdpSessionKey::from_observation(a(), b()).expect("valid");
        let (backward, reverse) = UdpSessionKey::from_observation(b(), a()).expect("valid");
        assert_eq!(forward, backward);
        assert_eq!(direction, FlowDirection::Forward);
        assert_eq!(reverse, FlowDirection::Reverse);
        assert_eq!(forward.session_id(), "udp-10.0.0.1:1234-10.0.0.2:443");
        assert!(matches!(
            UdpSessionKey::from_observation(a(), a()),
            Err(DomainError::IdenticalFlowEndpoints)
        ));
    }

    #[test]
    fn silence_beyond_the_threshold_starts_a_new_window() {
        let policy = UdpSessionPolicy {
            idle_timeout_micros: 1_000,
            ..Default::default()
        };
        let mut session = UdpPseudoSession::new(udp_key());
        assert_eq!(
            session.observe(&datagram(0, FlowDirection::Forward, Some(10)), &policy),
            UdpWindowDecision::Same,
            "the first datagram opens the window"
        );
        assert_eq!(
            session.observe(&datagram(500, FlowDirection::Reverse, Some(10)), &policy),
            UdpWindowDecision::Same
        );
        assert_eq!(
            session.observe(&datagram(5_000, FlowDirection::Forward, Some(10)), &policy),
            UdpWindowDecision::Split(UdpBoundaryReason::IdleThreshold)
        );
        // A split is a boundary, not more traffic: the counts stay where the
        // window ended and the caller starts the next one.
        assert_eq!(session.packets, PacketCount(2));
        assert_eq!(session.boundary, UdpBoundaryReason::IdleThreshold);
        assert_eq!(session.last_seen, Timestamp::micros(500));
        assert!(session.is_bidirectional());
        assert_eq!(session.duration_micros(), Some(500));
    }

    #[test]
    fn an_untimed_datagram_is_folded_in_and_stated() {
        let mut session = UdpPseudoSession::new(udp_key());
        let policy = UdpSessionPolicy::default();
        assert_eq!(
            session.observe(&datagram(100, FlowDirection::Forward, Some(4)), &policy),
            UdpWindowDecision::Same
        );
        let undated = UdpDatagram {
            at: Timestamp::Unknown,
            ..datagram(10, FlowDirection::Forward, Some(4))
        };
        assert_eq!(
            session.observe(&undated, &policy),
            UdpWindowDecision::Untimed,
            "no window can be judged without both timestamps"
        );
        assert_eq!(session.packets, PacketCount(2), "it still counts");
        assert_eq!(session.boundary, UdpBoundaryReason::Untimed);
        assert_eq!(session.last_seen, Timestamp::micros(100));
        // A datagram older than the window is not silence that passed: the
        // observation cannot say, so it is stated as untimed.
        assert_eq!(
            session.observe(&datagram(50, FlowDirection::Reverse, Some(4)), &policy),
            UdpWindowDecision::Untimed
        );
        assert_eq!(session.last_seen, Timestamp::micros(100));
        assert_eq!(session.packets, PacketCount(3));
    }

    #[test]
    fn a_longer_window_than_the_policy_follows_also_splits() {
        let policy = UdpSessionPolicy {
            idle_timeout_micros: 10_000,
            maximum_session_micros: Some(1_000),
        };
        let mut session = UdpPseudoSession::new(udp_key());
        session.observe(&datagram(0, FlowDirection::Forward, Some(4)), &policy);
        assert_eq!(
            session.observe(&datagram(800, FlowDirection::Forward, Some(4)), &policy),
            UdpWindowDecision::Same
        );
        assert_eq!(
            session.observe(&datagram(2_000, FlowDirection::Forward, Some(4)), &policy),
            UdpWindowDecision::Split(UdpBoundaryReason::MaximumDuration)
        );
    }

    #[test]
    fn unstated_payload_is_counted_instead_of_assumed_zero() {
        let policy = UdpSessionPolicy::default();
        let mut session = UdpPseudoSession::new(udp_key());
        session.observe(&datagram(0, FlowDirection::Forward, None), &policy);
        assert_eq!(session.payload_bytes, None, "nothing was measured yet");
        assert_eq!(session.payload_unstated, 1);
        assert_eq!(session.captured_bytes, ByteCount(60));
        assert!(session.observed_one_way());
        session.observe(&datagram(10, FlowDirection::Forward, Some(12)), &policy);
        assert_eq!(session.payload_bytes, Some(ByteCount(12)));
        assert_eq!(session.payload_unstated, 1);
        assert_eq!(
            session.packets_a,
            PacketCount(2),
            "the forward side is the canonical endpoint a"
        );
    }

    #[test]
    fn the_capture_end_boundary_is_never_read_as_a_closure() {
        let mut session = UdpPseudoSession::new(udp_key());
        session.observe(
            &datagram(0, FlowDirection::Forward, Some(4)),
            &UdpSessionPolicy::default(),
        );
        assert_eq!(session.boundary, UdpBoundaryReason::Open);
        session.close_at_capture_end();
        assert_eq!(session.boundary, UdpBoundaryReason::CaptureEnd);
        assert_eq!(session.boundary.as_str(), "capture_end");
    }

    #[test]
    fn the_table_follows_each_window_of_a_pair() {
        let policy = UdpSessionPolicy {
            idle_timeout_micros: 100,
            ..Default::default()
        };
        let mut table = UdpSessionTable::new(policy);
        let key = udp_key();
        assert_eq!(
            table.observe(&datagram(0, FlowDirection::Forward, Some(4))),
            UdpTableOutcome::Started
        );
        assert_eq!(
            table.observe(&datagram(10, FlowDirection::Reverse, Some(4))),
            UdpTableOutcome::Folded
        );
        assert_eq!(
            table.observe(&datagram(10_000, FlowDirection::Forward, Some(4))),
            UdpTableOutcome::Split(UdpBoundaryReason::IdleThreshold)
        );
        assert_eq!(table.pairs(), 1);
        assert_eq!(table.windows().len(), 2);
        assert_eq!(table.bidirectional_pairs(), 1);
        assert_eq!(table.folded_datagrams(), 3);
        assert_eq!(table.windows()[0].packets, PacketCount(2));
        assert_eq!(table.windows()[1].packets, PacketCount(1));
        table.finish();
        assert_eq!(table.windows()[1].boundary, UdpBoundaryReason::CaptureEnd);
        assert_eq!(key, table.windows()[0].key);
    }

    #[test]
    fn the_table_releases_oldest_windows_to_stay_bounded() {
        let policy = UdpSessionPolicy {
            idle_timeout_micros: 10,
            ..Default::default()
        };
        let mut table = UdpSessionTable::new(policy);
        let datagrams = MAX_UDP_WINDOWS_PER_PAIR as i64 + 20;
        for step in 0..datagrams {
            table.observe(&datagram(step * 1_000, FlowDirection::Forward, Some(4)));
        }
        assert_eq!(
            table.windows().len(),
            MAX_UDP_WINDOWS_PER_PAIR,
            "retained windows stop growing with the packet count"
        );
        assert_eq!(
            table.released_windows(),
            (datagrams - MAX_UDP_WINDOWS_PER_PAIR as i64) as u64,
            "every release is counted, none is silently dropped"
        );
        assert_eq!(table.folded_datagrams(), datagrams as u64);
    }

    #[test]
    fn the_table_refuses_new_pairs_once_it_is_full() {
        let mut table = UdpSessionTable::new(UdpSessionPolicy::default());
        for index in 0..(MAX_UDP_PAIRS + 8) {
            let datagram = UdpDatagram {
                key: UdpSessionKey {
                    a: Endpoint::network(format!("10.{}.{}", index / 250, index % 250), Some(53)),
                    b: Endpoint::network(format!("10.{}.{}", index / 250, index % 250), Some(443)),
                },
                direction: FlowDirection::Forward,
                at: Timestamp::micros(0),
                captured_bytes: 60,
                payload_bytes: Some(4),
            };
            let outcome = table.observe(&datagram);
            assert_eq!(
                outcome == UdpTableOutcome::Refused,
                index >= MAX_UDP_PAIRS,
                "pair {index} was refused too early"
            );
        }
        assert_eq!(table.pairs(), MAX_UDP_PAIRS);
        assert_eq!(table.refused_pairs(), 8);
    }
}
