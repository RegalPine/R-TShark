//! Capture-quality facts measured while records are observed
//! (PCAP-SD-002 §3, PCAP-REQ-001 SRC-007/010/011).
//!
//! The assessor is a bounded incremental collector: it keeps counters only, so
//! peak state does not grow with the number of records reviewed. Facts the
//! source never reported stay absent instead of being inferred
//! (PCAP-PLAN-001 R-03).
use crate::capture::model::ContentHash;
use crate::packet::observation::{PacketObservation, PacketQuality, TransportObservation};
use crate::session::model::flags;
use std::fmt;

/// How many handshake directions the capture of TCP traffic actually shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ObservationDirectionality {
    /// No TCP handshake evidence was recorded either way.
    #[default]
    NotAssessable,
    /// SYN and SYN/ACK were both recorded: requests and answers are visible.
    Bidirectional,
    /// One side of the handshake never appears: only one direction was kept.
    Unidirectional,
}

impl ObservationDirectionality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAssessable => "not_assessable",
            Self::Bidirectional => "bidirectional",
            Self::Unidirectional => "unidirectional",
        }
    }
}

impl fmt::Display for ObservationDirectionality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Counters the assessor accumulates per observation, nothing more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Counters {
    packets: u64,
    truncated: u64,
    partial: u64,
    failed: u64,
    tcp: u64,
    syn: u64,
    syn_ack: u64,
    /// TCP packets carrying an acknowledgement without a SYN: traffic that
    /// reads as an already-running conversation.
    established: u64,
}

/// Bounded incremental collector for capture-quality assessment. Feed every
/// observation and every isolated issue, then [`finish`](Self::finish) once.
#[derive(Clone, Debug, Default)]
pub struct CaptureQualityAssessor {
    counters: Counters,
    /// Drops the capture source reported for the interface. The engine output
    /// MVP reads carries no such statistic, so it stays absent until a source
    /// actually reports it; it is never guessed (SRC-011).
    interface_drops: Option<u64>,
    content_hash: Option<ContentHash>,
}

impl CaptureQualityAssessor {
    /// Records one standardized observation.
    pub fn observe(&mut self, observation: &PacketObservation) {
        self.counters.packets = self.counters.packets.saturating_add(1);
        if observation.frame.is_truncated() {
            self.counters.truncated = self.counters.truncated.saturating_add(1);
        }
        let Some(TransportObservation::Tcp(tcp)) = &observation.transport else {
            return;
        };
        self.counters.tcp = self.counters.tcp.saturating_add(1);
        let Some(bits) = tcp.flags else {
            return;
        };
        let syn = bits & flags::SYN != 0;
        let ack = bits & flags::ACK != 0;
        match (syn, ack) {
            (true, false) => self.counters.syn = self.counters.syn.saturating_add(1),
            (true, true) => self.counters.syn_ack = self.counters.syn_ack.saturating_add(1),
            (false, true) => {
                self.counters.established = self.counters.established.saturating_add(1)
            }
            (false, false) => {}
        }
    }

    /// Records one isolated record-, mapping- or validation-grade issue for a
    /// record that did not (fully) survive standardization (§9.3). A malformed
    /// record counts as failed; a partial observation was delivered and only
    /// counts as partial.
    pub fn observe_issue(&mut self, quality: PacketQuality) {
        match quality {
            PacketQuality::Valid => {}
            PacketQuality::Partial => {
                self.counters.partial = self.counters.partial.saturating_add(1)
            }
            PacketQuality::Malformed => {
                self.counters.failed = self.counters.failed.saturating_add(1)
            }
        }
    }

    /// Attaches the interface drop statistic a source measured (SRC-011).
    pub fn with_interface_drops(mut self, drops: u64) -> Self {
        self.interface_drops = Some(drops);
        self
    }

    /// Attaches the digest of the capture file the observations came from.
    pub fn with_content_hash(mut self, hash: ContentHash) -> Self {
        self.content_hash = Some(hash);
        self
    }

    /// Produces the assessment. Consumes the assessor so feeding continues
    /// after a report is impossible by construction.
    pub fn finish(self) -> CaptureQualityAssessment {
        let counters = self.counters;
        let directionality = if counters.syn > 0 && counters.syn_ack > 0 {
            ObservationDirectionality::Bidirectional
        } else if counters.syn > 0 || counters.syn_ack > 0 {
            ObservationDirectionality::Unidirectional
        } else {
            ObservationDirectionality::NotAssessable
        };
        let mid_capture_start = (counters.tcp > 0)
            .then_some(counters.established > 0 && counters.syn == 0 && counters.syn_ack == 0);
        CaptureQualityAssessment {
            packet_count: counters.packets,
            truncated_packets: counters.truncated,
            partial_packets: counters.partial,
            failed_packets: counters.failed,
            tcp_packets: counters.tcp,
            syn_packets: counters.syn,
            syn_ack_packets: counters.syn_ack,
            directionality,
            mid_capture_start,
            interface_drops: self.interface_drops,
            content_hash: self.content_hash,
        }
    }
}

/// The measured capture-quality facts (SRC-007 truncation, SRC-010 completeness
/// signals, SRC-011 drop statistics when a source reported them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureQualityAssessment {
    pub packet_count: u64,
    /// Records stored shorter than they were on the wire (SRC-007).
    pub truncated_packets: u64,
    /// Records delivered but graded partial by validation.
    pub partial_packets: u64,
    /// Records the pipeline could not deliver: malformed or undecodable.
    pub failed_packets: u64,
    pub tcp_packets: u64,
    pub syn_packets: u64,
    pub syn_ack_packets: u64,
    /// Whether both handshake directions were recorded (SRC-010 one-way).
    pub directionality: ObservationDirectionality,
    /// Traffic of an apparently running conversation without any recorded
    /// handshake: the capture started mid-stream (SRC-010). Absent when no TCP
    /// was observed at all, because the question was never answerable.
    pub mid_capture_start: Option<bool>,
    /// Drops the capture source measured, absent when it reported none.
    pub interface_drops: Option<u64>,
    pub content_hash: Option<ContentHash>,
}

impl CaptureQualityAssessment {
    /// True when anything in the capture failed to survive standardization.
    pub fn has_defects(&self) -> bool {
        self.truncated_packets > 0 || self.partial_packets > 0 || self.failed_packets > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::observation::{FrameObservation, TcpObservation, TransportObservation};

    fn tcp_packet(bits: u16) -> PacketObservation {
        PacketObservation {
            packet_number: 1,
            timestamp: None,
            frame: FrameObservation {
                captured_length: 60,
                original_length: Some(60),
                interface_id: None,
            },
            link: None,
            network: None,
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: 1234,
                destination_port: 443,
                sequence_number: Some(1),
                acknowledgement_number: Some(1),
                flags: Some(bits),
                window_size: Some(64_240),
                payload_length: Some(0),
            })),
            application: Vec::new(),
            raw_protocols: Vec::new(),
        }
    }

    #[test]
    fn a_syn_only_stream_reads_as_unidirectional() {
        let mut assessor = CaptureQualityAssessor::default();
        for _ in 0..3 {
            assessor.observe(&tcp_packet(flags::SYN));
        }
        let assessment = assessor.finish();
        assert_eq!(
            assessment.directionality,
            ObservationDirectionality::Unidirectional
        );
        assert_eq!(assessment.syn_packets, 3);
        assert_eq!(assessment.syn_ack_packets, 0);
        assert_eq!(assessment.mid_capture_start, Some(false));
    }

    #[test]
    fn a_full_handshake_pair_reads_as_bidirectional() {
        let mut assessor = CaptureQualityAssessor::default();
        assessor.observe(&tcp_packet(flags::SYN));
        assessor.observe(&tcp_packet(flags::SYN | flags::ACK));
        assessor.observe(&tcp_packet(flags::ACK));
        let assessment = assessor.finish();
        assert_eq!(
            assessment.directionality,
            ObservationDirectionality::Bidirectional
        );
        assert_eq!(assessment.packet_count, 3);
        assert_eq!(assessment.tcp_packets, 3);
    }

    #[test]
    fn traffic_without_any_syn_marks_a_mid_capture_start() {
        let mut assessor = CaptureQualityAssessor::default();
        assessor.observe(&tcp_packet(flags::ACK));
        let assessment = assessor.finish();
        assert_eq!(assessment.mid_capture_start, Some(true));
        assert_eq!(
            assessment.directionality,
            ObservationDirectionality::NotAssessable
        );
    }

    #[test]
    fn captures_without_tcp_leave_the_handshake_questions_unanswerable() {
        let mut assessor = CaptureQualityAssessor::default();
        let mut udp_like = tcp_packet(0);
        udp_like.transport = Some(TransportObservation::Other {
            protocol_number: Some(17),
        });
        assessor.observe(&udp_like);
        let assessment = assessor.finish();
        assert_eq!(assessment.mid_capture_start, None);
        assert_eq!(
            assessment.directionality,
            ObservationDirectionality::NotAssessable
        );
        assert_eq!(assessment.tcp_packets, 0);
    }

    #[test]
    fn truncation_and_failures_are_counted_separately() {
        let mut assessor = CaptureQualityAssessor::default();
        let mut short = tcp_packet(flags::SYN);
        short.frame = FrameObservation {
            captured_length: 40,
            original_length: Some(60),
            interface_id: None,
        };
        assessor.observe(&short);
        assessor.observe_issue(PacketQuality::Partial);
        assessor.observe_issue(PacketQuality::Malformed);
        assessor.observe_issue(PacketQuality::Valid);
        let assessment = assessor.finish();
        assert_eq!(assessment.truncated_packets, 1);
        assert_eq!(assessment.partial_packets, 1);
        assert_eq!(assessment.failed_packets, 1);
        assert!(assessment.has_defects());
    }

    #[test]
    fn drops_stay_absent_unless_a_source_reported_them() {
        let assessment = CaptureQualityAssessor::default().finish();
        assert_eq!(assessment.interface_drops, None);
        assert_eq!(assessment.content_hash, None);
        assert!(!assessment.has_defects());
        let with_drops = CaptureQualityAssessor::default()
            .with_interface_drops(17)
            .finish();
        assert_eq!(with_drops.interface_drops, Some(17));
    }

    #[test]
    fn feeding_stays_bounded_as_records_stream_past() {
        let mut assessor = CaptureQualityAssessor::default();
        for _ in 0..10_000 {
            assessor.observe(&tcp_packet(flags::ACK));
        }
        let assessment = assessor.finish();
        assert_eq!(assessment.packet_count, 10_000);
        assert_eq!(assessment.mid_capture_start, Some(true));
    }
}
