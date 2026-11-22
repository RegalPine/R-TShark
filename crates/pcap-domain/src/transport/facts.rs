//! Observed TCP behaviour facts (PCAP-SD-003 §9~§11, PCAP-PLAN-001 A1.8).
//!
//! [`TransportFlowState`] is the reducer the reconstruction phase feeds with
//! standardized observations. It owns one rule above all others: the sequence
//! space it computes for itself decides what a retransmission is, and the
//! engine's own `tcp.analysis.*` annotations are kept beside it as
//! corroboration only, never as a second verdict on the same event
//! (PCAP-PLAN-001 R-01, R-02). Facts are emitted in observation order, so the
//! same observation sequence always produces the same facts.
//!
//! SYN and FIN each occupy one sequence position, which is what lets a repeated
//! SYN read as a retransmission of that position instead of a new connection.

use crate::flow::model::FlowDirection;
use crate::packet::model::Endpoint;
use crate::packet::observation::{PacketObservation, TransportObservation};
use crate::session::model::{flags, HandshakeStatus};
use crate::transport::acknowledgment::{
    AckFact, AcknowledgementObservation, AcknowledgementTracker,
};
use crate::transport::rtt::{RttEstimator, RttMeasurement, RttStatistics};
use crate::transport::sequence::{PayloadRanges, SequenceAnchor};
use crate::transport::state::{
    ConnectOutcome, ConnectionEvent, ConnectionFact, ConnectionPhase, ConnectionStateMachine,
};
use crate::transport::window::{elapsed_micros, WindowAdvertisement, WindowFact, WindowObserver};

/// One behaviour the observation stream showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpBehaviourFact {
    /// Bytes were sent that this direction had already sent before (§9.1).
    /// `index` numbers the retransmissions of this flow from one.
    Retransmitted {
        packet_number: u64,
        sequence: u64,
        bytes: u64,
        index: u64,
    },
    /// A pure acknowledgement repeated while data was unacknowledged (§10.1).
    /// `duplicates` is the length of the run so far, so the conventional
    /// trigger point is
    /// [`crate::transport::acknowledgment::DUPLICATE_ACK_THRESHOLD`].
    DuplicateAckRun {
        packet_number: u64,
        acknowledgement: u32,
        duplicates: u64,
    },
    /// A segment reached sequence space while an earlier hole was still open
    /// (§9.2). `missing_bytes` is the hole it jumped over.
    OutOfOrder {
        packet_number: u64,
        sequence: u64,
        missing_bytes: u64,
    },
    /// The receiver advertised no space (§11.1). `consecutive` and
    /// `duration_micros` describe the run, because a single zero window and a
    /// persistent one are different observations. `duration_micros` is present
    /// only when the run ended, and `packet_number` only when a segment ended
    /// it.
    ZeroWindow {
        packet_number: Option<u64>,
        consecutive: u64,
        duration_micros: Option<u64>,
    },
    /// The sender had as much data outstanding as the receiver had room for
    /// (§11.2), so progress needed an update.
    WindowFull {
        packet_number: u64,
        granted: u32,
        outstanding_bytes: u64,
    },
    /// A reset was observed, together with the phase it ended.
    ResetObserved {
        packet_number: u64,
        from: FlowDirection,
        during: ConnectionPhase,
    },
    /// The handshake completed, with the measured time from the observed SYN.
    ConnectionEstablished {
        packet_number: u64,
        duration_micros: Option<u64>,
        syn_packet: Option<u64>,
    },
}

/// The engine's own annotations, recorded beside the computed facts.
///
/// They are evidence of what the dissecting engine believed, not a second
/// conclusion: nothing reported here ever enters the fact list (§9.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineEvidence {
    /// Annotations offered at all, so a zero count is distinguishable from a
    /// stream that never carried the fields.
    pub annotated_packets: u64,
    pub retransmission_annotations: u64,
    pub out_of_order_annotations: u64,
}

impl EngineEvidence {
    /// Records one engine annotation pair.
    pub fn note(&mut self, retransmission: bool, out_of_order: bool) {
        self.annotated_packets = self.annotated_packets.saturating_add(1);
        if retransmission {
            self.retransmission_annotations = self.retransmission_annotations.saturating_add(1);
        }
        if out_of_order {
            self.out_of_order_annotations = self.out_of_order_annotations.saturating_add(1);
        }
    }

    /// True when no annotation was ever offered.
    pub const fn is_empty(&self) -> bool {
        self.annotated_packets == 0
    }
}

/// The oldest unacknowledged transmission of one direction: the reference a
/// round trip sample is measured against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    packet_number: u64,
    /// Sequence position just past the last byte of this transmission.
    end: u64,
    at_micros: Option<i64>,
    /// True once a repeat of these bytes was observed, because an
    /// acknowledgement can then no longer be attributed to one transmission.
    ambiguous: bool,
}

/// Everything tracked for one direction of the flow.
#[derive(Clone, Debug, Default)]
struct DirectionTrack {
    anchor: SequenceAnchor,
    ranges: PayloadRanges,
    /// Payload bytes sent and not yet acknowledged.
    outstanding: u64,
    pending: Option<Pending>,
    /// Payload bytes that had not been seen before, the sent-data total.
    payload_bytes: u64,
    packets: u64,
}

/// Reduces a flow's observations into behaviour facts.
#[derive(Clone, Debug)]
pub struct TransportFlowState {
    tracks: [DirectionTrack; 2],
    windows: [WindowObserver; 2],
    acknowledgements: [AcknowledgementTracker; 2],
    connection: ConnectionStateMachine,
    rtt: RttEstimator,
    evidence: EngineEvidence,
    retransmissions: u64,
    out_of_order_packets: u64,
    observations: u64,
    tcp_observations: u64,
    non_tcp_observations: u64,
    last_at_micros: Option<i64>,
    /// The first stamped observation, the start of the flow's own measured
    /// span (§11.3 throughput needs an elapsed time, not a packet count).
    first_at_micros: Option<i64>,
    /// Longest gap between two consecutive stamped observations, the basis of
    /// PCAP-SD-005 §11.4; it stays unknown until two stamps make a gap.
    max_idle_micros: Option<i64>,
    /// The first and last stamped observations. They are the frames the two
    /// durations above were measured across, kept so a derived metric can still
    /// cite the packets it came from (PCAP-SD-005 §16.4's chain).
    first_packet: Option<u64>,
    last_packet: Option<u64>,
    /// The pair of consecutive stamped observations the longest silence fell
    /// between, kept beside `max_idle_micros` so §11.4's observation names the
    /// two frames the silence separates.
    max_idle_bounds: Option<(u64, u64)>,
    /// Segments that carried payload, the denominator of §11.1's rate.
    data_segments: u64,
    /// Retransmissions of payload-carrying segments, the numerator of §11.1.
    /// SYN and FIN repeats are counted separately by `retransmissions`, because
    /// they occupy a sequence position without sending data.
    payload_retransmissions: u64,
}

/// Index of a direction in the per-direction arrays.
const fn index(direction: FlowDirection) -> usize {
    match direction {
        FlowDirection::Forward => 0,
        FlowDirection::Reverse => 1,
    }
}

/// Which side of the canonical pair sent an observation, `None` when it carries
/// no transport addresses to order.
///
/// The ordering is the one [`crate::flow::model::FlowKey`] uses, so a flow and
/// its transport state never disagree about which side they call forward.
pub fn observation_direction(observation: &PacketObservation) -> Option<FlowDirection> {
    let network = observation.network.as_ref()?;
    let (source_port, destination_port) = observation.transport.as_ref()?.ports()?;
    let source = Endpoint::network(network.source.to_string(), Some(source_port));
    let destination = Endpoint::network(network.destination.to_string(), Some(destination_port));
    if source == destination {
        return None;
    }
    Some(if source <= destination {
        FlowDirection::Forward
    } else {
        FlowDirection::Reverse
    })
}

impl TransportFlowState {
    pub fn new() -> Self {
        Self {
            tracks: [DirectionTrack::default(), DirectionTrack::default()],
            windows: [WindowObserver::new(), WindowObserver::new()],
            acknowledgements: [AcknowledgementTracker::new(), AcknowledgementTracker::new()],
            connection: ConnectionStateMachine::new(),
            rtt: RttEstimator::new(),
            evidence: EngineEvidence::default(),
            retransmissions: 0,
            out_of_order_packets: 0,
            observations: 0,
            tcp_observations: 0,
            non_tcp_observations: 0,
            last_at_micros: None,
            first_at_micros: None,
            max_idle_micros: None,
            first_packet: None,
            last_packet: None,
            max_idle_bounds: None,
            data_segments: 0,
            payload_retransmissions: 0,
        }
    }

    /// Folds one observation in and returns the facts it produced.
    pub fn observe(&mut self, observation: &PacketObservation) -> Vec<TcpBehaviourFact> {
        self.observations = self.observations.saturating_add(1);
        let at_micros = observation
            .timestamp
            .and_then(|timestamp| timestamp.to_timestamp().as_micros());
        // The span and the longest silence are measured over whatever the
        // capture stamped; a flow without a single stamp keeps both unknown
        // rather than reporting a zero duration (§11.3, §11.4).
        if let Some(at) = at_micros {
            match self.last_at_micros {
                Some(previous) => {
                    let gap = at.saturating_sub(previous);
                    if gap > self.max_idle_micros.unwrap_or(0) {
                        self.max_idle_micros = Some(gap);
                        // The silence is only citable if both ends are named:
                        // the previous stamped frame and this one.
                        if let Some(previous_packet) = self.last_packet {
                            self.max_idle_bounds =
                                Some((previous_packet, observation.packet_number));
                        }
                    }
                }
                None => {
                    self.first_at_micros = Some(at);
                    self.first_packet = Some(observation.packet_number);
                }
            }
            self.last_at_micros = Some(at);
            self.last_packet = Some(observation.packet_number);
        }
        let Some(transport) = observation.transport.as_ref() else {
            return Vec::new();
        };
        let TransportObservation::Tcp(tcp) = transport else {
            // A non-TCP transport has no TCP behaviour to reduce (§8.5).
            self.non_tcp_observations = self.non_tcp_observations.saturating_add(1);
            return Vec::new();
        };
        let Some(direction) = observation_direction(observation) else {
            return Vec::new();
        };
        self.tcp_observations = self.tcp_observations.saturating_add(1);
        let sender = index(direction);
        let peer = index(direction.reversed());
        let mut facts = Vec::new();

        // 1. Lifecycle first: it also decides whether a SYN anchors the space.
        for fact in self.connection.observe(ConnectionEvent {
            packet_number: observation.packet_number,
            at_micros,
            from: direction,
            flags: tcp.flags,
        }) {
            if let Some(fact) = self.describe_connection_fact(fact) {
                facts.push(fact);
            }
        }

        let bits = tcp.flags.unwrap_or(0);
        let syn = bits & flags::SYN != 0;
        let fin = bits & flags::FIN != 0;
        let payload = u64::from(tcp.payload_length.unwrap_or(0));

        // 2. The sequence anchor of a side is its own first observed number,
        // the SYN when the capture shows one (§8.1).
        if let Some(sequence) = tcp.sequence_number {
            if syn {
                self.tracks[sender].anchor.anchor_syn(sequence);
            } else {
                self.tracks[sender].anchor.observe(sequence);
            }
        }

        // 3. Place the segment in this direction's own sequence space.
        let footprint = payload.saturating_add(u64::from(syn || fin));
        if tcp.sequence_number.is_some() && footprint > 0 {
            let position = self.tracks[sender].anchor.position();
            let previous_edge = self.tracks[sender].ranges.right_edge();
            let end = position.saturating_add(footprint);
            let placement = self.tracks[sender].ranges.observe(position, end);
            self.tracks[sender].packets = self.tracks[sender].packets.saturating_add(1);
            if placement.is_retransmission() {
                self.retransmissions = self.retransmissions.saturating_add(1);
                if payload > 0 {
                    self.payload_retransmissions = self.payload_retransmissions.saturating_add(1);
                }
                if let Some(pending) = self.tracks[sender].pending.as_mut() {
                    pending.ambiguous = true;
                }
                facts.push(TcpBehaviourFact::Retransmitted {
                    packet_number: observation.packet_number,
                    sequence: position,
                    bytes: placement.total(),
                    index: self.retransmissions,
                });
            } else {
                if payload > 0 {
                    self.data_segments = self.data_segments.saturating_add(1);
                }
                // SYN and FIN occupy a sequence position without carrying
                // payload: only the bytes beyond that position were sent.
                let new_payload = if payload == 0 {
                    0
                } else {
                    placement.new_bytes.saturating_sub(u64::from(syn || fin))
                };
                self.tracks[sender].payload_bytes = self.tracks[sender]
                    .payload_bytes
                    .saturating_add(new_payload);
                self.tracks[sender].outstanding = self.tracks[sender]
                    .outstanding
                    .saturating_add(placement.new_bytes);
                if self.tracks[sender].pending.is_none() {
                    self.tracks[sender].pending = Some(Pending {
                        packet_number: observation.packet_number,
                        end,
                        at_micros,
                        ambiguous: false,
                    });
                }
                let missing = position.saturating_sub(previous_edge);
                if placement.beyond_edge
                    && missing > 0
                    && self.tracks[sender].ranges.uncovered_bytes() > 0
                {
                    self.out_of_order_packets = self.out_of_order_packets.saturating_add(1);
                    facts.push(TcpBehaviourFact::OutOfOrder {
                        packet_number: observation.packet_number,
                        sequence: position,
                        missing_bytes: missing,
                    });
                }
            }
        }

        // 4. The window advertised here governs what the peer may still send.
        if tcp.window_size.is_some() {
            for fact in self.windows[sender].observe(
                at_micros,
                WindowAdvertisement {
                    packet_number: observation.packet_number,
                    granted: tcp.window_size.unwrap_or(0),
                    outstanding_bytes: self.tracks[peer].outstanding,
                },
            ) {
                if let Some(fact) = describe_window_fact(fact) {
                    facts.push(fact);
                }
            }
        }

        // 5. Acknowledgements move the peer's sequence space forward and may
        // complete a round trip measurement.
        if let Some(acknowledgement) = tcp.acknowledgement_number {
            let observed = AcknowledgementObservation {
                packet_number: observation.packet_number,
                acknowledgement: Some(acknowledgement),
                payload_bytes: payload,
                outstanding_bytes: self.tracks[peer].outstanding,
                peer_right_edge: self.tracks[peer].ranges.right_edge(),
            };
            if let Some(position) = self.tracks[peer].anchor.relative(acknowledgement) {
                let before = self.tracks[peer].ranges.acknowledged_bytes();
                self.tracks[peer].ranges.acknowledge(position);
                let acknowledged = self.tracks[peer].ranges.acknowledged_bytes() - before;
                if acknowledged > 0 {
                    self.acknowledgements[sender].note_acknowledged_bytes(acknowledged);
                    self.tracks[peer].outstanding =
                        self.tracks[peer].outstanding.saturating_sub(acknowledged);
                }
                self.measure_round_trip(
                    peer,
                    sender,
                    observation.packet_number,
                    position,
                    at_micros,
                );
            }
            let ack_facts = self.acknowledgements[sender].observe(observed);
            for fact in ack_facts {
                if let Some(fact) = describe_ack_fact(fact) {
                    facts.push(fact);
                }
            }
        }
        facts
    }

    /// Records what the engine itself believed about a frame. Callers that also
    /// read the record stream supply this; it never changes the fact list.
    pub fn note_engine_evidence(&mut self, retransmission: bool, out_of_order: bool) {
        self.evidence.note(retransmission, out_of_order);
    }

    /// Completes the oldest unacknowledged transmission's round trip, if this
    /// acknowledgement answers it. Karn's rule is applied inside the estimator
    /// (R-02), and no behaviour fact comes out of a measurement.
    fn measure_round_trip(
        &mut self,
        data_side: usize,
        advertiser: usize,
        acknowledge_packet: u64,
        position: u64,
        at: Option<i64>,
    ) {
        let Some(pending) = self.tracks[data_side].pending else {
            return;
        };
        if position < pending.end {
            return;
        }
        let elapsed = match (pending.at_micros, at) {
            (Some(start), Some(end)) => elapsed_micros(start, end),
            _ => None,
        };
        self.rtt.observe(RttMeasurement {
            acknowledge_packet,
            measured_packet: pending.packet_number,
            elapsed_micros: elapsed,
            ambiguous: pending.ambiguous,
            during_zero_window: self.windows[advertiser].in_zero_window(),
        });
        self.tracks[data_side].pending = None;
    }

    fn describe_connection_fact(&mut self, fact: ConnectionFact) -> Option<TcpBehaviourFact> {
        match fact {
            ConnectionFact::Established {
                packet_number,
                duration_micros,
                syn_packet,
            } => Some(TcpBehaviourFact::ConnectionEstablished {
                packet_number,
                duration_micros,
                syn_packet: Some(syn_packet),
            }),
            ConnectionFact::Reset {
                packet_number,
                from,
                during,
            } => Some(TcpBehaviourFact::ResetObserved {
                packet_number,
                from,
                during,
            }),
            // A SYN, its answer, a FIN and a completed close are lifecycle
            // steps reported through the phase, not behaviour facts (§7.1).
            ConnectionFact::SynObserved { .. }
            | ConnectionFact::SynAckObserved { .. }
            | ConnectionFact::Finished { .. }
            | ConnectionFact::Closed { .. } => None,
        }
    }

    /// Closes the observation so open runs reach their counts and the
    /// connection attempt reaches its measured outcome.
    pub fn finish(&mut self) -> TransportFlowSummary {
        // Open runs are closed by the trackers themselves; asking them for the
        // totals afterwards keeps a run from being counted twice.
        for side in 0..2 {
            self.windows[side].finish(self.last_at_micros);
            self.acknowledgements[side].finish();
        }
        let mut zero_window_micros = 0u64;
        let mut zero_window_runs = 0u64;
        let mut window_full_packets = 0u64;
        let mut duplicate_ack_runs = 0u64;
        let mut duplicate_acknowledgements = 0u64;
        let mut duplicate_runs_at_threshold = 0u64;
        for side in 0..2 {
            zero_window_micros =
                zero_window_micros.saturating_add(self.windows[side].zero_window_micros());
            zero_window_runs = zero_window_runs.saturating_add(self.windows[side].zero_runs());
            window_full_packets =
                window_full_packets.saturating_add(self.windows[side].window_full_packets());
            duplicate_ack_runs =
                duplicate_ack_runs.saturating_add(self.acknowledgements[side].runs());
            duplicate_acknowledgements = duplicate_acknowledgements
                .saturating_add(self.acknowledgements[side].duplicates_total());
            duplicate_runs_at_threshold = duplicate_runs_at_threshold
                .saturating_add(self.acknowledgements[side].threshold_runs());
        }
        TransportFlowSummary {
            observations: self.observations,
            tcp_observations: self.tcp_observations,
            non_tcp_observations: self.non_tcp_observations,
            phase: self.connection.phase(),
            outcome: self.connection.finish(),
            handshake_status: self.connection.handshake_status(),
            syn_ack_duration_micros: self.connection.syn_ack_duration_micros(),
            retransmissions: self.retransmissions,
            out_of_order_packets: self.out_of_order_packets,
            zero_window_runs,
            zero_window_micros,
            window_full_packets,
            duplicate_ack_runs,
            duplicate_acknowledgements,
            duplicate_runs_at_threshold,
            rtt: self.rtt.statistics(),
            evidence: self.evidence,
            forward_payload_bytes: self.tracks[0].payload_bytes,
            reverse_payload_bytes: self.tracks[1].payload_bytes,
            initial_sequence_unknown: self
                .tracks
                .iter()
                .filter(|track| track.packets > 0 || track.anchor.anchored())
                .any(|track| track.anchor.initial_sequence_unknown()),
            sequence_below_anchor: self.tracks[0]
                .anchor
                .below_anchor()
                .saturating_add(self.tracks[1].anchor.below_anchor()),
            ranges_dropped: self.tracks[0]
                .ranges
                .dropped_intervals()
                .saturating_add(self.tracks[1].ranges.dropped_intervals()),
            started_at_micros: self.first_at_micros,
            ended_at_micros: self.last_at_micros,
            max_idle_micros: self.max_idle_micros,
            first_packet: self.first_packet,
            last_packet: self.last_packet,
            max_idle_bounds: self.max_idle_bounds,
            data_segments: self.data_segments,
            payload_retransmissions: self.payload_retransmissions,
        }
    }

    pub const fn phase(&self) -> ConnectionPhase {
        self.connection.phase()
    }

    pub const fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Payload sent by one direction and not yet acknowledged.
    pub fn outstanding_bytes(&self, direction: FlowDirection) -> u64 {
        self.tracks[index(direction)].outstanding
    }

    /// Highest sequence position one direction has reached.
    pub fn right_edge(&self, direction: FlowDirection) -> u64 {
        self.tracks[index(direction)].ranges.right_edge()
    }

    /// Holes still open below that direction's right edge.
    pub fn uncovered_bytes(&self, direction: FlowDirection) -> u64 {
        self.tracks[index(direction)].ranges.uncovered_bytes()
    }

    pub fn handshake_status(&self) -> HandshakeStatus {
        self.connection.handshake_status()
    }
}

impl Default for TransportFlowState {
    fn default() -> Self {
        Self::new()
    }
}

/// A window fact worth reporting, or nothing at all: an update of the
/// advertised space is a counter in the summary, not a behaviour fact (§11.2).
fn describe_window_fact(fact: WindowFact) -> Option<TcpBehaviourFact> {
    match fact {
        WindowFact::ZeroWindowStarted { packet_number, .. } => Some(TcpBehaviourFact::ZeroWindow {
            packet_number: Some(packet_number),
            consecutive: 1,
            duration_micros: None,
        }),
        WindowFact::ZeroWindowExtended {
            packet_number,
            consecutive,
        } => Some(TcpBehaviourFact::ZeroWindow {
            packet_number: Some(packet_number),
            consecutive,
            duration_micros: None,
        }),
        WindowFact::ZeroWindowEnded {
            packet_number,
            consecutive,
            duration_micros,
        } => Some(TcpBehaviourFact::ZeroWindow {
            packet_number,
            consecutive,
            duration_micros,
        }),
        WindowFact::Full {
            packet_number,
            granted,
            outstanding_bytes,
        } => Some(TcpBehaviourFact::WindowFull {
            packet_number,
            granted,
            outstanding_bytes,
        }),
        WindowFact::Updated { .. } => None,
    }
}

/// An acknowledgement fact worth reporting. The end of a run is a summary
/// counter, so it is folded into the tracker instead of reported twice.
fn describe_ack_fact(fact: AckFact) -> Option<TcpBehaviourFact> {
    match fact {
        AckFact::Duplicate {
            packet_number,
            acknowledgement,
            consecutive,
        } => Some(TcpBehaviourFact::DuplicateAckRun {
            packet_number,
            acknowledgement,
            duplicates: consecutive,
        }),
        AckFact::RunEnded { .. } => None,
    }
}

/// Everything a finished flow observation measured, without any conclusions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportFlowSummary {
    pub observations: u64,
    pub tcp_observations: u64,
    pub non_tcp_observations: u64,
    pub phase: ConnectionPhase,
    pub outcome: ConnectOutcome,
    pub handshake_status: HandshakeStatus,
    /// Time from the observed SYN to its answer, absent when either was not
    /// observed or a timestamp is missing.
    pub syn_ack_duration_micros: Option<u64>,
    pub retransmissions: u64,
    pub out_of_order_packets: u64,
    pub zero_window_runs: u64,
    pub zero_window_micros: u64,
    pub window_full_packets: u64,
    pub duplicate_ack_runs: u64,
    pub duplicate_acknowledgements: u64,
    pub duplicate_runs_at_threshold: u64,
    pub rtt: RttStatistics,
    pub evidence: EngineEvidence,
    pub forward_payload_bytes: u64,
    pub reverse_payload_bytes: u64,
    pub initial_sequence_unknown: bool,
    pub sequence_below_anchor: u64,
    pub ranges_dropped: u64,
    /// First and last stamped observation of this direction, `None` when the
    /// capture carried no usable timestamp. They bound every duration a
    /// performance rule measures (§11.1, §11.3, §11.4).
    pub started_at_micros: Option<i64>,
    pub ended_at_micros: Option<i64>,
    /// Longest silence between two consecutive stamped observations, `None`
    /// when fewer than two stamps made a gap measurable (§11.4).
    pub max_idle_micros: Option<i64>,
    /// The first and last stamped observations of this direction, `None` when
    /// nothing was stamped. They are the frames the span, the rate and the
    /// throughput of §11 were measured across, so a derived metric names the
    /// packets it came from instead of citing nothing (PCAP-SD-005 §16.4).
    pub first_packet: Option<u64>,
    pub last_packet: Option<u64>,
    /// The two consecutive stamped observations the longest silence fell
    /// between, `None` when no gap was measurable (§11.4).
    pub max_idle_bounds: Option<(u64, u64)>,
    /// Segments that carried payload: the denominator of the retransmission
    /// rate, which §11.1 asks for in data segments and not in all packets.
    pub data_segments: u64,
    /// Retransmissions of payload-carrying segments, the numerator of §11.1.
    pub payload_retransmissions: u64,
}

impl TransportFlowSummary {
    /// Statements about what could not be measured, so a reader of the facts
    /// also reads the limits that applied to them (§8.2, M1 exit criteria).
    pub fn observation_limits(&self) -> Vec<String> {
        let mut limits = Vec::new();
        if self.initial_sequence_unknown {
            limits.push(
                "initial sequence number not observed: positions are relative to the capture"
                    .into(),
            );
        }
        if self.sequence_below_anchor > 0 {
            limits.push(format!(
                "{} segments preceded the capture anchor and were clamped to zero",
                self.sequence_below_anchor
            ));
        }
        if self.ranges_dropped > 0 {
            limits.push(format!(
                "{} sequence holes exceeded the bounded interval set and were dropped",
                self.ranges_dropped
            ));
        }
        if self.observations > 0 && self.ended_at_micros.is_none() {
            limits.push(
                "no observation carried a usable timestamp: durations, gaps and rates over time are unmeasurable"
                    .into(),
            );
        }
        if self.rtt.excluded_ambiguous > 0 {
            limits.push(format!(
                "{} round trip candidates were excluded as ambiguous retransmissions",
                self.rtt.excluded_ambiguous
            ));
        }
        if self.rtt.excluded_zero_window > 0 {
            limits.push(format!(
                "{} round trip candidates were excluded as persist-probe samples",
                self.rtt.excluded_zero_window
            ));
        }
        if self.rtt.excluded_backwards > 0 {
            limits.push(format!(
                "{} round trip candidates had no measurable timestamp pair",
                self.rtt.excluded_backwards
            ));
        }
        limits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::observation::{
        FrameObservation, NetworkObservation, PacketTimestamp, TcpObservation, UdpObservation,
    };
    use std::net::IpAddr;

    const SYN: u16 = flags::SYN;
    const SYN_ACK: u16 = flags::SYN | flags::ACK;
    const ACK: u16 = flags::ACK;
    const CLIENT: &str = "10.0.0.1";
    const SERVER: &str = "10.0.0.2";

    #[allow(clippy::too_many_arguments)]
    fn packet(
        number: u64,
        at_micros: i64,
        address: &str,
        port: u16,
        peer_address: &str,
        peer_port: u16,
        sequence: Option<u32>,
        acknowledgement: Option<u32>,
        flags: u16,
        window: u32,
        payload: u32,
    ) -> PacketObservation {
        let seconds = at_micros.div_euclid(1_000_000);
        let nanoseconds = at_micros.rem_euclid(1_000_000) * 1_000;
        PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds,
                nanoseconds: nanoseconds as u32,
            }),
            frame: FrameObservation {
                captured_length: 60 + payload,
                original_length: Some(60 + payload),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: address.parse::<IpAddr>().expect("a literal address"),
                destination: peer_address.parse::<IpAddr>().expect("a literal address"),
                protocol_number: Some(6),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: port,
                destination_port: peer_port,
                sequence_number: sequence,
                acknowledgement_number: acknowledgement,
                flags: Some(flags),
                window_size: Some(window),
                payload_length: Some(payload),
            })),
            application: Vec::new(),
            raw_protocols: vec!["frame".into(), "eth".into(), "ip".into(), "tcp".into()],
        }
    }

    fn client(
        number: u64,
        at: i64,
        sequence: u32,
        ack: u32,
        flags: u16,
        window: u32,
        payload: u32,
    ) -> PacketObservation {
        packet(
            number,
            at,
            CLIENT,
            1234,
            SERVER,
            443,
            Some(sequence),
            Some(ack),
            flags,
            window,
            payload,
        )
    }

    fn server(
        number: u64,
        at: i64,
        sequence: u32,
        ack: u32,
        flags: u16,
        window: u32,
        payload: u32,
    ) -> PacketObservation {
        packet(
            number,
            at,
            SERVER,
            443,
            CLIENT,
            1234,
            Some(sequence),
            Some(ack),
            flags,
            window,
            payload,
        )
    }

    /// A client SYN, its answer and the completing acknowledgement.
    fn handshake(state: &mut TransportFlowState) {
        assert!(state
            .observe(&client(1, 1_000, 100, 0, SYN, 64_000, 0))
            .is_empty());
        assert!(state
            .observe(&server(2, 1_030, 500, 101, SYN_ACK, 64_000, 0))
            .is_empty());
        assert_eq!(
            state.observe(&client(3, 1_050, 101, 501, ACK, 64_000, 0)),
            vec![TcpBehaviourFact::ConnectionEstablished {
                packet_number: 3,
                duration_micros: Some(50),
                syn_packet: Some(1),
            }]
        );
    }

    #[test]
    fn a_normal_handshake_produces_only_the_establishment_fact() {
        let mut state = TransportFlowState::new();
        handshake(&mut state);
        assert_eq!(state.phase(), ConnectionPhase::Established);
        assert_eq!(state.handshake_status(), HandshakeStatus::SynSynAckObserved);
        let summary = state.finish();
        assert_eq!(summary.retransmissions, 0);
        assert_eq!(summary.out_of_order_packets, 0);
        assert_eq!(summary.zero_window_runs, 0);
        assert_eq!(summary.non_tcp_observations, 0);
        assert_eq!(summary.tcp_observations, 3);
        assert_eq!(summary.syn_ack_duration_micros, Some(30));
        assert_eq!(
            summary.outcome,
            ConnectOutcome::Established {
                duration_micros: Some(50)
            }
        );
        assert_eq!(
            summary.rtt.samples, 2,
            "SYN to SYN/ACK and SYN/ACK to ACK are both answerable"
        );
        assert!(
            summary.observation_limits().is_empty(),
            "{:?}",
            summary.observation_limits()
        );
        assert_eq!(summary.forward_payload_bytes, 0);
    }

    #[test]
    fn a_repeat_of_seen_bytes_is_a_retransmission() {
        let mut state = TransportFlowState::new();
        handshake(&mut state);
        assert!(state
            .observe(&client(4, 1_100, 101, 501, ACK, 64_000, 10))
            .is_empty());
        assert_eq!(
            state.observe(&client(5, 1_900, 101, 501, ACK, 64_000, 10)),
            vec![TcpBehaviourFact::Retransmitted {
                packet_number: 5,
                sequence: 1,
                bytes: 10,
                index: 1,
            }],
            "the SYN occupies position zero, so the data starts at one"
        );
        assert_eq!(state.right_edge(FlowDirection::Forward), 11);
        assert_eq!(state.outstanding_bytes(FlowDirection::Forward), 10);
        // The answer that finally arrives can no longer be attributed.
        assert!(state
            .observe(&server(6, 2_000, 501, 121, ACK, 64_000, 0))
            .is_empty());
        let summary = state.finish();
        assert_eq!(summary.retransmissions, 1);
        assert_eq!(
            summary.forward_payload_bytes, 10,
            "only new bytes count as sent"
        );
        assert_eq!(
            summary.rtt.excluded_ambiguous, 1,
            "Karn keeps the sample out"
        );
        assert_eq!(summary.rtt.samples, 2, "the handshake samples survive");
        assert!(
            summary
                .observation_limits()
                .iter()
                .any(|limit| limit.contains("ambiguous")),
            "{:?}",
            summary.observation_limits()
        );
    }

    #[test]
    fn duplicate_acknowledgements_are_counted_per_run() {
        let mut state = TransportFlowState::new();
        handshake(&mut state);
        state.observe(&client(4, 1_100, 101, 501, ACK, 64_000, 100));
        // The server acknowledges half of it and then repeats that number.
        assert!(state
            .observe(&server(5, 1_200, 501, 151, ACK, 64_000, 0))
            .is_empty());
        let mut facts = Vec::new();
        for number in 6..9 {
            facts.extend(state.observe(&server(
                number,
                1_200 + i64::try_from(number).expect("a small frame number"),
                501,
                151,
                ACK,
                64_000,
                0,
            )));
        }
        assert_eq!(
            facts,
            vec![
                TcpBehaviourFact::DuplicateAckRun {
                    packet_number: 6,
                    acknowledgement: 151,
                    duplicates: 1
                },
                TcpBehaviourFact::DuplicateAckRun {
                    packet_number: 7,
                    acknowledgement: 151,
                    duplicates: 2
                },
                TcpBehaviourFact::DuplicateAckRun {
                    packet_number: 8,
                    acknowledgement: 151,
                    duplicates: 3
                },
            ]
        );
        assert_eq!(state.outstanding_bytes(FlowDirection::Forward), 50);
        let summary = state.finish();
        assert_eq!(summary.duplicate_acknowledgements, 3);
        assert_eq!(summary.duplicate_ack_runs, 1);
        assert_eq!(
            summary.duplicate_runs_at_threshold, 1,
            "three repeats reach the conventional trigger"
        );
    }

    #[test]
    fn a_zero_window_run_is_reported_as_a_persistent_observation() {
        let mut state = TransportFlowState::new();
        state.observe(&client(1, 0, 100, 0, SYN, 64_000, 0));
        state.observe(&server(2, 10, 500, 101, SYN_ACK, 0, 0));
        state.observe(&server(3, 20, 501, 101, ACK, 0, 0));
        let facts = state.observe(&server(4, 30, 501, 101, ACK, 0, 0));
        assert_eq!(
            facts,
            vec![TcpBehaviourFact::ZeroWindow {
                packet_number: Some(4),
                consecutive: 3,
                duration_micros: None,
            }]
        );
        let summary = state.finish();
        assert_eq!(summary.zero_window_runs, 1);
        assert_eq!(
            summary.zero_window_micros, 20,
            "measured to the last segment"
        );
        assert_eq!(
            summary.rtt.excluded_zero_window, 1,
            "the SYN/ACK answered while the server already advertised no room"
        );
        assert_eq!(
            summary.rtt.samples, 0,
            "and that is the only answer this capture showed"
        );
    }

    #[test]
    fn a_persist_probe_sample_is_kept_out_of_the_statistics() {
        let mut state = TransportFlowState::new();
        handshake(&mut state);
        state.observe(&client(4, 1_100, 101, 501, ACK, 64_000, 10));
        // The server answers its own zero window, so this answer cannot be
        // told apart from a persist probe.
        let opened = state.observe(&server(5, 1_700, 501, 111, ACK, 0, 0));
        assert_eq!(
            opened,
            vec![TcpBehaviourFact::ZeroWindow {
                packet_number: Some(5),
                consecutive: 1,
                duration_micros: None,
            }],
            "{opened:?}"
        );
        // The same segment size, now answered with room available again.
        let closed = state.observe(&server(6, 2_600, 501, 111, ACK, 64_000, 0));
        assert_eq!(
            closed,
            vec![TcpBehaviourFact::ZeroWindow {
                packet_number: Some(6),
                consecutive: 1,
                duration_micros: Some(900),
            }],
            "the run ends where the room came back: {closed:?}"
        );
        let summary = state.finish();
        assert_eq!(summary.rtt.excluded_zero_window, 1);
        assert_eq!(summary.rtt.samples, 2, "the handshake samples survive");
        assert!(summary
            .observation_limits()
            .iter()
            .any(|limit| limit.contains("persist")));
    }

    #[test]
    fn a_full_window_names_the_room_and_the_data() {
        let mut state = TransportFlowState::new();
        state.observe(&client(1, 0, 100, 0, SYN, 10, 0));
        let facts = state.observe(&server(2, 10, 500, 101, SYN_ACK, 1, 0));
        assert!(
            facts.iter().any(|fact| matches!(
                fact,
                TcpBehaviourFact::WindowFull {
                    packet_number: 2,
                    granted: 1,
                    outstanding_bytes: 1
                }
            )),
            "one byte of SYN is outstanding against one advertised: {facts:?}"
        );
        let summary = state.finish();
        assert_eq!(summary.window_full_packets, 1);
    }

    #[test]
    fn out_of_order_data_reports_the_hole_it_jumped() {
        let mut state = TransportFlowState::new();
        handshake(&mut state);
        state.observe(&client(4, 1_100, 101, 501, ACK, 64_000, 10));
        // Sequence space 11..21 is skipped, then data arrives beyond it.
        let jumped = state.observe(&client(5, 1_200, 121, 501, ACK, 64_000, 10));
        assert_eq!(
            jumped,
            vec![TcpBehaviourFact::OutOfOrder {
                packet_number: 5,
                sequence: 21,
                missing_bytes: 10,
            }]
        );
        assert_eq!(state.uncovered_bytes(FlowDirection::Forward), 10);
        // The late segment fills the hole instead of being out of order.
        let filled = state.observe(&client(6, 1_300, 111, 501, ACK, 64_000, 10));
        assert!(filled.is_empty(), "{filled:?}");
        assert_eq!(state.uncovered_bytes(FlowDirection::Forward), 0);
        let summary = state.finish();
        assert_eq!(summary.out_of_order_packets, 1);
        assert_eq!(summary.forward_payload_bytes, 30);
    }

    #[test]
    fn a_reset_is_reported_once_with_the_phase_it_ended() {
        let mut state = TransportFlowState::new();
        state.observe(&client(1, 0, 100, 0, SYN, 64_000, 0));
        let facts = state.observe(&server(2, 10, 500, 101, flags::RST, 64_000, 0));
        assert_eq!(
            facts,
            vec![TcpBehaviourFact::ResetObserved {
                packet_number: 2,
                from: FlowDirection::Reverse,
                during: ConnectionPhase::SynObserved,
            }]
        );
        let summary = state.finish();
        assert_eq!(
            summary.outcome,
            ConnectOutcome::Refused {
                reset_packet: 2,
                elapsed_micros: Some(10)
            }
        );
        assert_eq!(summary.phase, ConnectionPhase::Reset);
    }

    #[test]
    fn a_repeated_syn_is_a_retransmission_not_a_second_connection() {
        let mut state = TransportFlowState::new();
        state.observe(&client(1, 0, 100, 0, SYN, 64_000, 0));
        let facts = state.observe(&client(2, 1_000_000, 100, 0, SYN, 64_000, 0));
        assert_eq!(
            facts,
            vec![TcpBehaviourFact::Retransmitted {
                packet_number: 2,
                sequence: 0,
                bytes: 1,
                index: 1,
            }],
            "the SYN occupies its own sequence position"
        );
        assert_eq!(state.phase(), ConnectionPhase::SynObserved);
    }

    #[test]
    fn non_tcp_and_unaddressed_observations_move_nothing() {
        let mut state = TransportFlowState::new();
        let udp = PacketObservation {
            transport: Some(TransportObservation::Udp(UdpObservation {
                source_port: 1234,
                destination_port: 443,
                length: Some(28),
            })),
            ..client(1, 0, 1, 1, ACK, 1, 0)
        };
        assert!(state.observe(&udp).is_empty());
        let headless = PacketObservation {
            network: None,
            ..client(2, 10, 1, 1, ACK, 1, 0)
        };
        assert!(state.observe(&headless).is_empty());
        let untyped = PacketObservation {
            transport: Some(TransportObservation::Other {
                protocol_number: Some(1),
            }),
            ..client(3, 20, 1, 1, ACK, 1, 0)
        };
        assert!(state.observe(&untyped).is_empty());
        let summary = state.finish();
        assert_eq!(summary.non_tcp_observations, 2, "udp and icmp alike");
        assert_eq!(summary.tcp_observations, 0);
        assert_eq!(summary.observations, 3);
    }

    #[test]
    fn a_capture_joined_mid_connection_only_knows_deltas() {
        let mut state = TransportFlowState::new();
        // No SYN: the first observed number becomes a capture-relative anchor.
        assert!(state
            .observe(&client(1, 0, 4_000_000_000, 1, ACK, 64_000, 10))
            .is_empty());
        let summary = state.finish();
        assert!(
            summary.initial_sequence_unknown,
            "the connection's own initial number was never seen"
        );
        assert_eq!(summary.forward_payload_bytes, 10);
        assert!(summary
            .observation_limits()
            .iter()
            .any(|limit| limit.contains("relative to the capture")));
    }

    #[test]
    fn the_engine_annotations_are_kept_beside_the_computed_facts() {
        let mut state = TransportFlowState::new();
        assert!(state.finish().evidence.is_empty());
        state.note_engine_evidence(true, false);
        state.note_engine_evidence(true, true);
        let summary = state.finish();
        assert_eq!(
            summary.evidence,
            EngineEvidence {
                annotated_packets: 2,
                retransmission_annotations: 2,
                out_of_order_annotations: 1,
            },
            "corroboration is recorded, never merged into a fact"
        );
    }

    #[test]
    fn the_same_observations_produce_the_same_facts() {
        fn run() -> (Vec<TcpBehaviourFact>, TransportFlowSummary) {
            let mut state = TransportFlowState::new();
            handshake(&mut state);
            let mut facts = state.observe(&client(4, 1_100, 101, 501, ACK, 64_000, 40));
            facts.extend(state.observe(&client(5, 1_200, 101, 501, ACK, 64_000, 40)));
            facts.extend(state.observe(&server(6, 1_300, 501, 141, ACK, 64_000, 0)));
            (facts, state.finish())
        }
        let (first_facts, first) = run();
        let (second_facts, second) = run();
        assert_eq!(first_facts, second_facts, "facts are deterministic");
        assert_eq!(first, second, "summaries are deterministic");
        assert_eq!(first.retransmissions, 1);
        assert_eq!(first.rtt.samples, 2);
        assert_eq!(first.rtt.excluded_ambiguous, 1);
    }

    #[test]
    fn direction_follows_the_canonical_endpoint_order() {
        use crate::flow::model::FlowKey;
        assert_eq!(
            observation_direction(&client(1, 0, 1, 1, ACK, 1, 0)),
            Some(FlowDirection::Forward)
        );
        assert_eq!(
            observation_direction(&server(2, 10, 1, 1, ACK, 1, 0)),
            Some(FlowDirection::Reverse)
        );
        // The same pair, addressed the other way round, keeps its labels.
        assert_eq!(
            observation_direction(&packet(
                3,
                20,
                SERVER,
                443,
                CLIENT,
                1234,
                Some(1),
                Some(1),
                ACK,
                1,
                0
            )),
            Some(FlowDirection::Reverse)
        );
        // The order is the endpoints' own, so `10.0.0.10` precedes `10.0.0.2`
        // the way the flow keys compare them, and both models label the same
        // side forward.
        let textual = packet(
            5,
            40,
            "10.0.0.10",
            1,
            "10.0.0.2",
            2,
            Some(1),
            Some(1),
            ACK,
            1,
            0,
        );
        let key = FlowKey::observed(
            Endpoint::network("10.0.0.10", Some(1)),
            Endpoint::network("10.0.0.2", Some(2)),
            "tcp",
        )
        .expect("distinct endpoints");
        assert_eq!(
            observation_direction(&textual),
            Some(key.direction),
            "the same pair gets the same label from both models"
        );
        let no_ports = PacketObservation {
            transport: Some(TransportObservation::Other {
                protocol_number: Some(6),
            }),
            ..client(4, 30, 1, 1, ACK, 1, 0)
        };
        assert_eq!(observation_direction(&no_ports), None);
    }
}
