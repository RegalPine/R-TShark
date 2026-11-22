//! What a timeline event came from and which entity it belongs to
//! (PCAP-SD-007 §4.4, §4.5).
//!
//! The timeline orders facts; it does not infer causality from proximity, and
//! an inferred event must never be dressed up as a raw packet event.
use crate::{
    AnomalyEntityReference, ConfidenceLevel, DomainError, EvidenceRef, PacketTimestamp, Severity,
};
use std::fmt;

/// Identifier of one timeline event.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimelineEventId(String);

impl TimelineEventId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("timeline event id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TimelineEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Event sources of PCAP-SD-007 §4.4, kept distinct so provenance survives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventSource {
    /// Taken directly from an original packet.
    #[default]
    Packet,
    /// Produced by reconstructing protocol behaviour.
    ProtocolReconstruction,
    /// Produced by a detection rule.
    AnomalyDetection,
    /// Produced by the diagnosis layer.
    Diagnostic,
    /// A derived statistic or computed result.
    Derived,
}

impl EventSource {
    pub const ALL: &'static [Self] = &[
        Self::Packet,
        Self::ProtocolReconstruction,
        Self::AnomalyDetection,
        Self::Diagnostic,
        Self::Derived,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Packet => "PACKET",
            Self::ProtocolReconstruction => "PROTOCOL_RECONSTRUCTION",
            Self::AnomalyDetection => "ANOMALY_DETECTION",
            Self::Diagnostic => "DIAGNOSTIC",
            Self::Derived => "DERIVED",
        }
    }

    /// Only the packet source is a raw observation; the rest are analysis
    /// output and are rendered as such (PCAP-SD-007 §4.4).
    pub const fn is_raw(self) -> bool {
        matches!(self, Self::Packet)
    }
}

impl fmt::Display for EventSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Entity scope a timeline covers (PCAP-SD-007 §4.5). Events from different
/// scopes must name their entity so two sessions never merge into one story.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TimelineScope {
    #[default]
    Capture,
    Flow,
    TransportSession,
    ApplicationSession,
    ProtocolExchange,
    Diagnostic,
}

impl TimelineScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Capture => "CAPTURE",
            Self::Flow => "FLOW",
            Self::TransportSession => "TRANSPORT_SESSION",
            Self::ApplicationSession => "APPLICATION_SESSION",
            Self::ProtocolExchange => "PROTOCOL_EXCHANGE",
            Self::Diagnostic => "DIAGNOSTIC",
        }
    }
}

impl fmt::Display for TimelineScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The four groups §4.3 sorts its event types into. The group is part of the
/// meaning: a report presents them side by side, and a packet-sourced event
/// carries only a communication or a protocol type (§4.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventGroup {
    /// Handshake, transfer and teardown facts.
    #[default]
    Communication,
    /// Protocol transactions the reconstruction layer observed.
    Protocol,
    /// Transport-level deviations.
    NetworkAnomaly,
    /// What the analysis layers concluded.
    Analysis,
}

impl EventGroup {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Communication => "COMMUNICATION",
            Self::Protocol => "PROTOCOL",
            Self::NetworkAnomaly => "NETWORK_ANOMALY",
            Self::Analysis => "ANALYSIS",
        }
    }
}

impl fmt::Display for EventGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The event types of PCAP-SD-007 §4.3, four groups of seven, eight, eight and
/// six — twenty-nine in all. A type names the observed fact, never the rule
/// that reported it, so one timeline stays comparable across rule versions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventType {
    // Communication events (§4.3).
    #[default]
    ConnectionAttempt,
    ConnectionEstablished,
    ConnectionTerminated,
    ConnectionReset,
    DataTransferStarted,
    DataTransferCompleted,
    DataTransferInterrupted,
    // Protocol events (§4.3).
    DnsQuery,
    DnsResponse,
    TlsHandshakeStarted,
    TlsHandshakeCompleted,
    TlsHandshakeFailed,
    HttpRequest,
    HttpResponse,
    HttpErrorResponse,
    // Network anomaly events (§4.3).
    TcpRetransmission,
    TcpDuplicateAck,
    TcpOutOfOrder,
    TcpZeroWindow,
    TcpWindowUpdate,
    TcpRst,
    DnsTimeout,
    ProtocolTimeout,
    // Analysis events (§4.3).
    AnomalyDetected,
    AnomalyCorrelated,
    HypothesisGenerated,
    HypothesisEvaluated,
    FaultFindingCreated,
    DiagnosticCompleted,
}

impl EventType {
    /// Every type, grouped in §4.3's order.
    pub const ALL: &'static [Self] = &[
        Self::ConnectionAttempt,
        Self::ConnectionEstablished,
        Self::ConnectionTerminated,
        Self::ConnectionReset,
        Self::DataTransferStarted,
        Self::DataTransferCompleted,
        Self::DataTransferInterrupted,
        Self::DnsQuery,
        Self::DnsResponse,
        Self::TlsHandshakeStarted,
        Self::TlsHandshakeCompleted,
        Self::TlsHandshakeFailed,
        Self::HttpRequest,
        Self::HttpResponse,
        Self::HttpErrorResponse,
        Self::TcpRetransmission,
        Self::TcpDuplicateAck,
        Self::TcpOutOfOrder,
        Self::TcpZeroWindow,
        Self::TcpWindowUpdate,
        Self::TcpRst,
        Self::DnsTimeout,
        Self::ProtocolTimeout,
        Self::AnomalyDetected,
        Self::AnomalyCorrelated,
        Self::HypothesisGenerated,
        Self::HypothesisEvaluated,
        Self::FaultFindingCreated,
        Self::DiagnosticCompleted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionAttempt => "CONNECTION_ATTEMPT",
            Self::ConnectionEstablished => "CONNECTION_ESTABLISHED",
            Self::ConnectionTerminated => "CONNECTION_TERMINATED",
            Self::ConnectionReset => "CONNECTION_RESET",
            Self::DataTransferStarted => "DATA_TRANSFER_STARTED",
            Self::DataTransferCompleted => "DATA_TRANSFER_COMPLETED",
            Self::DataTransferInterrupted => "DATA_TRANSFER_INTERRUPTED",
            Self::DnsQuery => "DNS_QUERY",
            Self::DnsResponse => "DNS_RESPONSE",
            Self::TlsHandshakeStarted => "TLS_HANDSHAKE_STARTED",
            Self::TlsHandshakeCompleted => "TLS_HANDSHAKE_COMPLETED",
            Self::TlsHandshakeFailed => "TLS_HANDSHAKE_FAILED",
            Self::HttpRequest => "HTTP_REQUEST",
            Self::HttpResponse => "HTTP_RESPONSE",
            Self::HttpErrorResponse => "HTTP_ERROR_RESPONSE",
            Self::TcpRetransmission => "TCP_RETRANSMISSION",
            Self::TcpDuplicateAck => "TCP_DUPLICATE_ACK",
            Self::TcpOutOfOrder => "TCP_OUT_OF_ORDER",
            Self::TcpZeroWindow => "TCP_ZERO_WINDOW",
            Self::TcpWindowUpdate => "TCP_WINDOW_UPDATE",
            Self::TcpRst => "TCP_RST",
            Self::DnsTimeout => "DNS_TIMEOUT",
            Self::ProtocolTimeout => "PROTOCOL_TIMEOUT",
            Self::AnomalyDetected => "ANOMALY_DETECTED",
            Self::AnomalyCorrelated => "ANOMALY_CORRELATED",
            Self::HypothesisGenerated => "HYPOTHESIS_GENERATED",
            Self::HypothesisEvaluated => "HYPOTHESIS_EVALUATED",
            Self::FaultFindingCreated => "FAULT_FINDING_CREATED",
            Self::DiagnosticCompleted => "DIAGNOSTIC_COMPLETED",
        }
    }

    /// The §4.3 group the type belongs to.
    pub const fn group(self) -> EventGroup {
        match self {
            Self::ConnectionAttempt
            | Self::ConnectionEstablished
            | Self::ConnectionTerminated
            | Self::ConnectionReset
            | Self::DataTransferStarted
            | Self::DataTransferCompleted
            | Self::DataTransferInterrupted => EventGroup::Communication,
            Self::DnsQuery
            | Self::DnsResponse
            | Self::TlsHandshakeStarted
            | Self::TlsHandshakeCompleted
            | Self::TlsHandshakeFailed
            | Self::HttpRequest
            | Self::HttpResponse
            | Self::HttpErrorResponse => EventGroup::Protocol,
            Self::TcpRetransmission
            | Self::TcpDuplicateAck
            | Self::TcpOutOfOrder
            | Self::TcpZeroWindow
            | Self::TcpWindowUpdate
            | Self::TcpRst
            | Self::DnsTimeout
            | Self::ProtocolTimeout => EventGroup::NetworkAnomaly,
            Self::AnomalyDetected
            | Self::AnomalyCorrelated
            | Self::HypothesisGenerated
            | Self::HypothesisEvaluated
            | Self::FaultFindingCreated
            | Self::DiagnosticCompleted => EventGroup::Analysis,
        }
    }

    /// The event a detection-layer anomaly reads as. The eight §4.3 network
    /// anomaly events have direct counterparts; the rest enter the timeline
    /// as the analysis event that honestly names their source (§4.4: an
    /// inferred event never poses as a raw packet fact).
    pub const fn from_anomaly_type(kind: crate::AnomalyType) -> Self {
        match kind {
            crate::AnomalyType::TcpRetransmission | crate::AnomalyType::TcpFastRetransmission => {
                Self::TcpRetransmission
            }
            crate::AnomalyType::TcpDuplicateAck => Self::TcpDuplicateAck,
            crate::AnomalyType::TcpOutOfOrder => Self::TcpOutOfOrder,
            crate::AnomalyType::TcpZeroWindow | crate::AnomalyType::TcpWindowFull => {
                Self::TcpZeroWindow
            }
            crate::AnomalyType::TcpReset => Self::TcpRst,
            crate::AnomalyType::DnsTimeout => Self::DnsTimeout,
            crate::AnomalyType::HttpRequestTimeout | crate::AnomalyType::TlsHandshakeTimeout => {
                Self::ProtocolTimeout
            }
            _ => Self::AnomalyDetected,
        }
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One fact, observation or analysis event on a timeline (PCAP-SD-007 §4.2).
/// Every attribute the specification lists is present: a timeline event
/// without provenance or evidence is a claim, not a fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineEvent {
    pub event_id: TimelineEventId,
    /// The event time, `None` when the source record carried none — an absent
    /// time is never invented, and the ordering engine puts such events where
    /// their remaining keys place them (§5.3: precision kept, never raised).
    pub timestamp: Option<PacketTimestamp>,
    pub event_type: EventType,
    pub event_source: EventSource,
    pub entity_reference: AnomalyEntityReference,
    pub description: String,
    pub evidence_references: Vec<EvidenceRef>,
    pub severity: Severity,
    pub confidence: ConfidenceLevel,
    /// Presentation order on its timeline, assigned by the builder.
    pub sequence: u64,
}

impl TimelineEvent {
    /// Builds one event. The description must say something: a blank line on
    /// a timeline reads as silence where a reader expects a fact (§7.3's
    /// no-empty-summaries stance, applied to every event).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_id: TimelineEventId,
        timestamp: Option<PacketTimestamp>,
        event_type: EventType,
        event_source: EventSource,
        entity_reference: AnomalyEntityReference,
        description: impl Into<String>,
        evidence_references: Vec<EvidenceRef>,
        severity: Severity,
        confidence: ConfidenceLevel,
        sequence: u64,
    ) -> Result<Self, DomainError> {
        let description = description.into();
        if description.trim().is_empty() {
            return Err(DomainError::empty("timeline event description"));
        }
        Ok(Self {
            event_id,
            timestamp,
            event_type,
            event_source,
            entity_reference,
            description,
            evidence_references,
            severity,
            confidence,
            sequence,
        })
    }

    /// The frame the event anchors to, when it names one (§5.2's ordering
    /// key two: equal timestamps break by packet number).
    pub fn packet_number(&self) -> Option<u64> {
        match &self.entity_reference {
            AnomalyEntityReference::Packet { packet_number, .. } => Some(*packet_number),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_reject_blank_values() {
        assert!(matches!(
            TimelineEventId::new(""),
            Err(DomainError::Empty { .. })
        ));
        assert_eq!(
            TimelineEventId::new("evt-0001")
                .expect("valid id")
                .to_string(),
            "evt-0001"
        );
    }

    #[test]
    fn only_the_packet_source_is_raw() {
        assert!(EventSource::Packet.is_raw());
        for source in EventSource::ALL.iter().copied() {
            if source != EventSource::Packet {
                assert!(!source.is_raw(), "{source} is an inferred source");
            }
        }
        assert_eq!(EventSource::ALL.len(), 5);
    }

    #[test]
    fn source_and_scope_labels_are_the_specification_names() {
        assert_eq!(
            EventSource::ProtocolReconstruction.as_str(),
            "PROTOCOL_RECONSTRUCTION"
        );
        assert_eq!(EventSource::Derived.as_str(), "DERIVED");
        assert_eq!(TimelineScope::default(), TimelineScope::Capture);
        assert_eq!(
            TimelineScope::TransportSession.as_str(),
            "TRANSPORT_SESSION"
        );
        assert_eq!(TimelineScope::Diagnostic.to_string(), "DIAGNOSTIC");
    }

    #[test]
    fn the_event_type_vocabulary_is_the_specification_table() {
        // §4.3: seven, eight, eight and six — twenty-nine types in four groups.
        assert_eq!(EventType::ALL.len(), 29);
        assert_eq!(EventType::default(), EventType::ConnectionAttempt);
        assert_eq!(EventType::ConnectionReset.as_str(), "CONNECTION_RESET");
        assert_eq!(EventType::HttpErrorResponse.as_str(), "HTTP_ERROR_RESPONSE");
        assert_eq!(EventType::TcpWindowUpdate.as_str(), "TCP_WINDOW_UPDATE");
        assert_eq!(
            EventType::DiagnosticCompleted.as_str(),
            "DIAGNOSTIC_COMPLETED"
        );
        let communication = EventType::ALL
            .iter()
            .filter(|kind| kind.group() == EventGroup::Communication)
            .count();
        let protocol = EventType::ALL
            .iter()
            .filter(|kind| kind.group() == EventGroup::Protocol)
            .count();
        let anomalies = EventType::ALL
            .iter()
            .filter(|kind| kind.group() == EventGroup::NetworkAnomaly)
            .count();
        let analysis = EventType::ALL
            .iter()
            .filter(|kind| kind.group() == EventGroup::Analysis)
            .count();
        assert_eq!((communication, protocol, anomalies, analysis), (7, 8, 8, 6));
        for kind in EventType::ALL {
            assert_eq!(
                kind.as_str().to_ascii_uppercase(),
                kind.as_str(),
                "{kind} labels are upper snake case"
            );
        }
    }

    #[test]
    fn anomaly_types_map_onto_their_timeline_events() {
        use crate::AnomalyType;
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::TcpRetransmission),
            EventType::TcpRetransmission
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::TcpFastRetransmission),
            EventType::TcpRetransmission,
            "fast retransmission is the same §4.3 fact"
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::TcpReset),
            EventType::TcpRst
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::DnsTimeout),
            EventType::DnsTimeout
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::TcpWindowFull),
            EventType::TcpZeroWindow
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::HttpRequestTimeout),
            EventType::ProtocolTimeout
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::DnsNxDomain),
            EventType::AnomalyDetected,
            "no §4.3 event names an NXDOMAIN; it stays an honest analysis event"
        );
        assert_eq!(
            EventType::from_anomaly_type(AnomalyType::CaptureIncomplete),
            EventType::AnomalyDetected
        );
    }

    #[test]
    fn a_timeline_event_rejects_a_blank_description() {
        let anchor = AnomalyEntityReference::Packet {
            capture_id: "a.pcap".into(),
            packet_number: 7,
        };
        let error = TimelineEvent::new(
            TimelineEventId::new("evt-0001").expect("valid id"),
            None,
            EventType::TcpRetransmission,
            EventSource::AnomalyDetection,
            anchor.clone(),
            "   ",
            Vec::new(),
            Severity::Medium,
            ConfidenceLevel::Low,
            1,
        )
        .expect_err("a blank description states nothing");
        assert!(matches!(error, DomainError::Empty { .. }));
        let event = TimelineEvent::new(
            TimelineEventId::new("evt-0002").expect("valid id"),
            Some(PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            EventType::TcpRetransmission,
            EventSource::AnomalyDetection,
            anchor,
            "segment 7 retransmitted",
            vec![EvidenceRef::new("a.pcap", 7).expect("citable")],
            Severity::Medium,
            ConfidenceLevel::Low,
            2,
        )
        .expect("a stated fact");
        assert_eq!(event.packet_number(), Some(7));
    }

    #[test]
    fn only_a_packet_anchored_event_names_a_frame() {
        let event = TimelineEvent::new(
            TimelineEventId::new("evt-0003").expect("valid id"),
            None,
            EventType::DiagnosticCompleted,
            EventSource::Diagnostic,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            "diagnosis finished",
            Vec::new(),
            Severity::Info,
            ConfidenceLevel::Unassessable,
            3,
        )
        .expect("a stated fact");
        assert_eq!(event.packet_number(), None);
    }
}
