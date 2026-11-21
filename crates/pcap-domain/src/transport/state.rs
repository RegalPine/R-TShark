//! TCP connection lifecycle as observed (PCAP-SD-003 §7, PCAP-PLAN-001 A1.7).
//!
//! The phases are read from the control bits the capture actually shows, so a
//! connection that was already established when the capture started stays
//! `NotObserved` for its handshake instead of being assumed. The outcome of a
//! connection attempt separates the two failures a reader has to tell apart:
//! a refused attempt, answered by a reset, and an unanswered SYN, of which
//! only the elapsed time up to the last observed segment is a measured fact.

use crate::session::model::flags;
use crate::session::model::HandshakeStatus;

/// Where the observed part of a connection had reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ConnectionPhase {
    /// Nothing attributable to a connection was observed.
    #[default]
    NotObserved,
    /// A SYN was observed, so the attempt started within this capture.
    SynObserved,
    /// The SYN/ACK answering that SYN was observed; the third ACK is missing.
    Handshaking,
    /// The handshake completed.
    Established,
    /// One side finished; the other still has data or an acknowledgement to do.
    HalfClosed,
    /// Both sides finished, the closing acknowledgement is outstanding.
    FinExchanging,
    /// Both FINs and the acknowledgement that followed them were observed.
    Closed,
    /// A reset ended the connection.
    Reset,
}

impl ConnectionPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not_observed",
            Self::SynObserved => "syn_observed",
            Self::Handshaking => "handshaking",
            Self::Established => "established",
            Self::HalfClosed => "half_closed",
            Self::FinExchanging => "fin_exchanging",
            Self::Closed => "closed",
            Self::Reset => "reset",
        }
    }

    /// True once a reset or a full close ended the connection.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Reset)
    }
}

impl std::fmt::Display for ConnectionPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the observed connection attempt ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectOutcome {
    /// No SYN was observed, so the attempt is outside this capture.
    #[default]
    NotObserved,
    /// The handshake completed; `duration_micros` is absent when a timestamp
    /// was missing.
    Established { duration_micros: Option<u64> },
    /// A reset answered the attempt (§7.3 refused connection).
    Refused {
        reset_packet: u64,
        elapsed_micros: Option<u64>,
    },
    /// A SYN that never received an answer, measured up to the last segment
    /// observed for the pair. The elapsed time is not a timeout value: it is
    /// how long the capture watched for an answer.
    SynUnanswered {
        elapsed_micros: Option<u64>,
        last_packet: Option<u64>,
    },
    /// The attempt was still in progress at the end of the observation.
    InProgress { phase: ConnectionPhase },
}

/// One control-bit observation of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionEvent {
    pub packet_number: u64,
    pub at_micros: Option<i64>,
    /// Side of the canonical endpoint pair that sent the segment.
    pub from: crate::flow::model::FlowDirection,
    /// Raw TCP control bits, absent when the frame was truncated.
    pub flags: Option<u16>,
}

/// A lifecycle change worth reporting on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionFact {
    /// The SYN that started the observed attempt.
    SynObserved {
        packet_number: u64,
        at_micros: Option<i64>,
    },
    /// The SYN/ACK that answered it.
    SynAckObserved {
        packet_number: u64,
        syn_ack_micros: Option<u64>,
    },
    /// The handshake completed, with the time measured from the SYN.
    Established {
        packet_number: u64,
        duration_micros: Option<u64>,
        syn_packet: u64,
    },
    /// A reset was observed, in either direction.
    Reset {
        packet_number: u64,
        from: crate::flow::model::FlowDirection,
        during: ConnectionPhase,
    },
    /// A first FIN, naming which side finished.
    Finished {
        packet_number: u64,
        from: crate::flow::model::FlowDirection,
    },
    /// The close completed.
    Closed { packet_number: u64 },
}

/// Tracks one connection pair through its observed lifecycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionStateMachine {
    phase: ConnectionPhase,
    /// Side that sent the first SYN; `None` when no SYN was observed.
    initiator: Option<crate::flow::model::FlowDirection>,
    syn_packet: Option<u64>,
    syn_at: Option<i64>,
    syn_ack_packet: Option<u64>,
    syn_ack_at: Option<i64>,
    established_at: Option<i64>,
    fin_from_a: Option<u64>,
    fin_from_b: Option<u64>,
    reset_packet: Option<u64>,
    last_packet: Option<u64>,
    last_at: Option<i64>,
    synack_count: u64,
}

impl ConnectionStateMachine {
    pub const fn new() -> Self {
        Self {
            phase: ConnectionPhase::NotObserved,
            initiator: None,
            syn_packet: None,
            syn_at: None,
            syn_ack_packet: None,
            syn_ack_at: None,
            established_at: None,
            fin_from_a: None,
            fin_from_b: None,
            reset_packet: None,
            last_packet: None,
            last_at: None,
            synack_count: 0,
        }
    }

    /// Folds one observation in and reports the lifecycle changes it caused.
    pub fn observe(&mut self, event: ConnectionEvent) -> Vec<ConnectionFact> {
        self.last_packet = Some(event.packet_number);
        self.last_at = event.at_micros;
        let Some(bits) = event.flags else {
            return Vec::new();
        };
        // A reset ends everything, whatever came before it (§7.4).
        if bits & flags::RST != 0 {
            let during = self.phase;
            if self.reset_packet.is_none() {
                self.reset_packet = Some(event.packet_number);
            }
            self.phase = ConnectionPhase::Reset;
            return vec![ConnectionFact::Reset {
                packet_number: event.packet_number,
                from: event.from,
                during,
            }];
        }

        let syn = bits & flags::SYN != 0;
        let ack = bits & flags::ACK != 0;
        let mut facts = Vec::new();

        if syn && !ack {
            if self.initiator.is_none() {
                self.initiator = Some(event.from);
                self.syn_packet = Some(event.packet_number);
                self.syn_at = event.at_micros;
                self.phase = ConnectionPhase::SynObserved;
                facts.push(ConnectionFact::SynObserved {
                    packet_number: event.packet_number,
                    at_micros: event.at_micros,
                });
            } else {
                // A further SYN is repeated connection state, not a new
                // attempt: it is recorded as a count so the phase stays stable.
                self.synack_count = self.synack_count.saturating_add(1);
            }
            return facts;
        }

        if syn && ack {
            let duration = match (self.syn_at, event.at_micros) {
                (Some(start), Some(end)) => super::window::elapsed_micros(start, end),
                _ => None,
            };
            if self.syn_ack_packet.is_none() {
                self.syn_ack_packet = Some(event.packet_number);
                self.syn_ack_at = event.at_micros;
                if matches!(
                    self.phase,
                    ConnectionPhase::SynObserved | ConnectionPhase::NotObserved
                ) {
                    self.phase = ConnectionPhase::Handshaking;
                }
                facts.push(ConnectionFact::SynAckObserved {
                    packet_number: event.packet_number,
                    syn_ack_micros: duration,
                });
            }
            return facts;
        }

        if !syn && !ack && bits & flags::FIN == 0 {
            // Nothing this model tracks moved: a segment of data only, or a
            // control bit outside the lifecycle vocabulary.
            return facts;
        }

        // The acknowledgement is judged against the phase the segment entered
        // with, otherwise a FIN/ACK that finishes the exchange would also be
        // read as the acknowledgement closing it.
        let before = self.phase;
        if bits & flags::FIN != 0 {
            facts.extend(self.observe_fin(event));
        }

        if ack {
            if before == ConnectionPhase::Handshaking && Some(event.from) == self.initiator {
                let duration = match (self.syn_at, event.at_micros) {
                    (Some(start), Some(end)) => super::window::elapsed_micros(start, end),
                    _ => None,
                };
                self.established_at = event.at_micros;
                self.phase = ConnectionPhase::Established;
                if let Some(syn_packet) = self.syn_packet {
                    facts.push(ConnectionFact::Established {
                        packet_number: event.packet_number,
                        duration_micros: duration,
                        syn_packet,
                    });
                }
            } else if before == ConnectionPhase::FinExchanging {
                self.phase = ConnectionPhase::Closed;
                facts.push(ConnectionFact::Closed {
                    packet_number: event.packet_number,
                });
            }
        }
        facts
    }

    fn observe_fin(&mut self, event: ConnectionEvent) -> Vec<ConnectionFact> {
        let stored = match event.from {
            crate::flow::model::FlowDirection::Forward => &mut self.fin_from_a,
            crate::flow::model::FlowDirection::Reverse => &mut self.fin_from_b,
        };
        if stored.is_some() {
            return Vec::new();
        }
        *stored = Some(event.packet_number);
        self.phase = match (&self.fin_from_a, &self.fin_from_b) {
            (Some(_), Some(_)) => ConnectionPhase::FinExchanging,
            _ => ConnectionPhase::HalfClosed,
        };
        vec![ConnectionFact::Finished {
            packet_number: event.packet_number,
            from: event.from,
        }]
    }

    /// Closes the observation: the attempt outcome is then a measured fact
    /// rather than an open question.
    pub fn finish(&mut self) -> ConnectOutcome {
        if let Some(reset_packet) = self.reset_packet {
            let elapsed = match (self.syn_at, self.last_at) {
                (Some(start), Some(end)) => super::window::elapsed_micros(start, end),
                _ => None,
            };
            return ConnectOutcome::Refused {
                reset_packet,
                elapsed_micros: elapsed,
            };
        }
        if self.syn_packet.is_some() && self.syn_ack_packet.is_none() {
            return ConnectOutcome::SynUnanswered {
                elapsed_micros: match (self.syn_at, self.last_at) {
                    (Some(start), Some(end)) => super::window::elapsed_micros(start, end),
                    _ => None,
                },
                last_packet: self.last_packet,
            };
        }
        // A connection that reached any later phase was answered; its
        // establishment time is only unknown when a timestamp is missing.
        if self.syn_ack_packet.is_some()
            && matches!(
                self.phase,
                ConnectionPhase::Established
                    | ConnectionPhase::HalfClosed
                    | ConnectionPhase::FinExchanging
                    | ConnectionPhase::Closed
            )
        {
            return ConnectOutcome::Established {
                duration_micros: self.establishment_duration_micros(),
            };
        }
        if matches!(
            self.phase,
            ConnectionPhase::SynObserved | ConnectionPhase::Handshaking
        ) {
            return ConnectOutcome::InProgress { phase: self.phase };
        }
        ConnectOutcome::NotObserved
    }

    pub const fn phase(&self) -> ConnectionPhase {
        self.phase
    }

    /// Packet that carried the first observed SYN.
    pub const fn syn_packet(&self) -> Option<u64> {
        self.syn_packet
    }

    pub const fn syn_ack_packet(&self) -> Option<u64> {
        self.syn_ack_packet
    }

    /// True when a reset was observed for this pair.
    pub const fn reset(&self) -> bool {
        self.reset_packet.is_some()
    }

    /// Segments that repeated the connection state after the first SYN was
    /// observed: counted, because a second SYN is not a second attempt.
    pub const fn repeated_syn_packets(&self) -> u64 {
        self.synack_count
    }

    /// Time from the observed SYN to the SYN/ACK, `None` when either end is
    /// missing a timestamp.
    pub fn syn_ack_duration_micros(&self) -> Option<u64> {
        match (self.syn_at, self.syn_ack_at) {
            (Some(start), Some(end)) => super::window::elapsed_micros(start, end),
            _ => None,
        }
    }

    /// Time from the observed SYN to the acknowledgement that completed the
    /// handshake. Absent for a connection the capture joined already open.
    pub fn establishment_duration_micros(&self) -> Option<u64> {
        match (self.syn_at, self.established_at) {
            (Some(start), Some(end)) => super::window::elapsed_micros(start, end),
            _ => None,
        }
    }

    /// The same question the session model already answers, so the two never
    /// state different handshake labels for one pair.
    pub fn handshake_status(&self) -> HandshakeStatus {
        if self.syn_packet.is_none() {
            HandshakeStatus::NotObserved
        } else if self.syn_ack_packet.is_some() {
            HandshakeStatus::SynSynAckObserved
        } else {
            HandshakeStatus::Incomplete
        }
    }
}

impl Default for ConnectionStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::model::FlowDirection;

    fn event(
        packet_number: u64,
        at_micros: Option<i64>,
        from: FlowDirection,
        flags: u16,
    ) -> ConnectionEvent {
        ConnectionEvent {
            packet_number,
            at_micros,
            from,
            flags: Some(flags),
        }
    }

    const SYN: u16 = flags::SYN;
    const SYN_ACK: u16 = flags::SYN | flags::ACK;
    const ACK: u16 = flags::ACK;
    const FIN_ACK: u16 = flags::FIN | flags::ACK;

    #[test]
    fn a_full_handshake_walks_through_the_phases() {
        let mut machine = ConnectionStateMachine::new();
        assert_eq!(machine.phase(), ConnectionPhase::NotObserved);
        assert_eq!(
            machine.observe(event(1, Some(1_000), FlowDirection::Forward, SYN)),
            vec![ConnectionFact::SynObserved {
                packet_number: 1,
                at_micros: Some(1_000)
            }]
        );
        assert_eq!(machine.phase(), ConnectionPhase::SynObserved);
        assert_eq!(
            machine.observe(event(2, Some(1_030), FlowDirection::Reverse, SYN_ACK)),
            vec![ConnectionFact::SynAckObserved {
                packet_number: 2,
                syn_ack_micros: Some(30)
            }]
        );
        assert_eq!(machine.phase(), ConnectionPhase::Handshaking);
        assert_eq!(
            machine.observe(event(3, Some(1_050), FlowDirection::Forward, ACK)),
            vec![ConnectionFact::Established {
                packet_number: 3,
                duration_micros: Some(50),
                syn_packet: 1
            }]
        );
        assert_eq!(machine.phase(), ConnectionPhase::Established);
        assert_eq!(
            machine.handshake_status(),
            HandshakeStatus::SynSynAckObserved
        );
        assert_eq!(
            machine.establishment_duration_micros(),
            Some(50),
            "the connection took fifty microseconds to establish"
        );
        assert_eq!(
            machine.finish(),
            ConnectOutcome::Established {
                duration_micros: Some(50)
            }
        );
    }

    #[test]
    fn an_unanswered_syn_is_measured_to_the_last_observed_segment() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, Some(0), FlowDirection::Forward, SYN));
        machine.observe(event(9, Some(3_000), FlowDirection::Forward, ACK));
        assert_eq!(machine.handshake_status(), HandshakeStatus::Incomplete);
        assert_eq!(
            machine.finish(),
            ConnectOutcome::SynUnanswered {
                elapsed_micros: Some(3_000),
                last_packet: Some(9),
            }
        );
    }

    #[test]
    fn a_refused_connection_is_separated_from_a_timeout() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, Some(10), FlowDirection::Forward, SYN));
        let facts = machine.observe(event(2, Some(40), FlowDirection::Reverse, flags::RST));
        assert_eq!(
            facts,
            vec![ConnectionFact::Reset {
                packet_number: 2,
                from: FlowDirection::Reverse,
                during: ConnectionPhase::SynObserved
            }]
        );
        assert_eq!(machine.phase(), ConnectionPhase::Reset);
        assert!(machine.phase().is_terminal());
        assert_eq!(
            machine.finish(),
            ConnectOutcome::Refused {
                reset_packet: 2,
                elapsed_micros: Some(30)
            }
        );
    }

    #[test]
    fn a_reset_after_data_keeps_the_phase_it_ended() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, Some(0), FlowDirection::Forward, SYN));
        machine.observe(event(2, Some(10), FlowDirection::Reverse, SYN_ACK));
        machine.observe(event(3, Some(20), FlowDirection::Forward, ACK));
        let facts = machine.observe(event(4, Some(30), FlowDirection::Forward, flags::RST));
        assert_eq!(
            facts[0],
            ConnectionFact::Reset {
                packet_number: 4,
                from: FlowDirection::Forward,
                during: ConnectionPhase::Established
            }
        );
        assert!(
            matches!(machine.finish(), ConnectOutcome::Refused { .. }),
            "a reset is reported as a reset even after a completed handshake"
        );
    }

    #[test]
    fn closing_needs_both_fin_and_the_acknowledgement_after_them() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, Some(0), FlowDirection::Forward, SYN));
        machine.observe(event(2, Some(10), FlowDirection::Reverse, SYN_ACK));
        machine.observe(event(3, Some(20), FlowDirection::Forward, ACK));
        assert_eq!(
            machine.observe(event(4, Some(30), FlowDirection::Forward, FIN_ACK)),
            vec![ConnectionFact::Finished {
                packet_number: 4,
                from: FlowDirection::Forward
            }]
        );
        assert_eq!(machine.phase(), ConnectionPhase::HalfClosed);
        machine.observe(event(5, Some(40), FlowDirection::Reverse, FIN_ACK));
        assert_eq!(machine.phase(), ConnectionPhase::FinExchanging);
        let facts = machine.observe(event(6, Some(50), FlowDirection::Forward, ACK));
        assert_eq!(facts, vec![ConnectionFact::Closed { packet_number: 6 }]);
        assert_eq!(machine.phase(), ConnectionPhase::Closed);
        assert!(machine.phase().is_terminal());
        // A repeated FIN from the same side changes nothing.
        assert!(machine
            .observe(event(7, Some(60), FlowDirection::Forward, FIN_ACK))
            .is_empty());
    }

    #[test]
    fn a_capture_joined_mid_connection_reports_no_handshake() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, Some(0), FlowDirection::Forward, ACK));
        machine.observe(event(2, Some(10), FlowDirection::Reverse, ACK));
        assert_eq!(machine.phase(), ConnectionPhase::NotObserved);
        assert_eq!(machine.handshake_status(), HandshakeStatus::NotObserved);
        assert_eq!(machine.establishment_duration_micros(), None);
        assert_eq!(machine.finish(), ConnectOutcome::NotObserved);
    }

    #[test]
    fn a_truncated_header_moves_nothing() {
        let mut machine = ConnectionStateMachine::new();
        assert!(machine
            .observe(ConnectionEvent {
                packet_number: 1,
                at_micros: Some(0),
                from: FlowDirection::Forward,
                flags: None,
            })
            .is_empty());
        assert_eq!(machine.phase(), ConnectionPhase::NotObserved);
    }

    #[test]
    fn a_missing_timestamp_leaves_the_duration_unknown() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, None, FlowDirection::Forward, SYN));
        machine.observe(event(2, Some(10), FlowDirection::Reverse, SYN_ACK));
        machine.observe(event(3, Some(20), FlowDirection::Forward, ACK));
        assert_eq!(machine.establishment_duration_micros(), None);
        assert_eq!(
            machine.finish(),
            ConnectOutcome::Established {
                duration_micros: None
            }
        );
    }

    #[test]
    fn a_still_open_attempt_is_reported_as_in_progress() {
        let mut machine = ConnectionStateMachine::new();
        machine.observe(event(1, Some(0), FlowDirection::Forward, SYN));
        machine.observe(event(2, Some(10), FlowDirection::Reverse, SYN_ACK));
        assert_eq!(
            machine.finish(),
            ConnectOutcome::InProgress {
                phase: ConnectionPhase::Handshaking
            }
        );
    }

    #[test]
    fn phases_render_the_stable_labels() {
        assert_eq!(ConnectionPhase::FinExchanging.as_str(), "fin_exchanging");
        assert_eq!(ConnectionPhase::HalfClosed.to_string(), "half_closed");
        assert_eq!(ConnectionPhase::NotObserved.to_string(), "not_observed");
    }
}
