//! The reference half of the evidence model: what a piece of evidence is
//! called, what kind of thing it is, where it came from and how trustworthy it
//! is (PCAP-SD-011 §3.1~§3.4).
//!
//! Nothing here stores packet bytes. Reading the content of a cited frame is an
//! on-demand operation of the evidence repository (PCAP-SD-011 §10.3).
use crate::exchange::model::ExchangeId;
use crate::packet::observation::PacketTimestamp;
use crate::DomainError;
use std::fmt;

/// Stable identifier of one piece of evidence inside a capture and task
/// context.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvidenceId(String);

impl EvidenceId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("evidence id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EvidenceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Evidence kinds of PCAP-SD-011 §3.2. The first two are raw; the rest are
/// produced by analysis and must never be presented as raw packet evidence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvidenceType {
    /// A reference to an original packet.
    #[default]
    PacketReference,
    /// A protocol field fact read from a packet.
    ProtocolObservation,
    /// A behaviour fact observed across a flow.
    FlowObservation,
    /// A behaviour fact observed inside a session.
    SessionObservation,
    /// A request/response interaction observation.
    ProtocolExchange,
    /// The output of a detection rule.
    AnomalyFinding,
    /// A computed statistic.
    DerivedMetric,
    /// A timeline event.
    TimelineEvent,
    /// An observation made while diagnosing.
    DiagnosticObservation,
}

impl EvidenceType {
    pub const ALL: &'static [Self] = &[
        Self::PacketReference,
        Self::ProtocolObservation,
        Self::FlowObservation,
        Self::SessionObservation,
        Self::ProtocolExchange,
        Self::AnomalyFinding,
        Self::DerivedMetric,
        Self::TimelineEvent,
        Self::DiagnosticObservation,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PacketReference => "PACKET_REFERENCE",
            Self::ProtocolObservation => "PROTOCOL_OBSERVATION",
            Self::FlowObservation => "FLOW_OBSERVATION",
            Self::SessionObservation => "SESSION_OBSERVATION",
            Self::ProtocolExchange => "PROTOCOL_EXCHANGE",
            Self::AnomalyFinding => "ANOMALY_FINDING",
            Self::DerivedMetric => "DERIVED_METRIC",
            Self::TimelineEvent => "TIMELINE_EVENT",
            Self::DiagnosticObservation => "DIAGNOSTIC_OBSERVATION",
        }
    }

    /// Only a reference to an original packet may stand on its own as a direct
    /// observation; everything else is one step removed from the capture
    /// (PCAP-SD-011 §2.3, PCAP-SD-006 §7 evidence independence).
    pub const fn is_raw(self) -> bool {
        matches!(self, Self::PacketReference)
    }
}

impl fmt::Display for EvidenceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source reference of PCAP-SD-011 §3.3. A reference carries the type of the
/// object it points at so that validity can be checked in the current capture
/// or task context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceSourceRef {
    Packet {
        capture_id: String,
        packet_number: u64,
    },
    Flow {
        flow_id: String,
    },
    TransportSession {
        session_id: String,
    },
    ApplicationSession {
        session_id: String,
    },
    ProtocolExchange {
        exchange_id: ExchangeId,
    },
    Anomaly {
        anomaly_id: String,
    },
    Artifact {
        artifact_id: String,
    },
}

impl EvidenceSourceRef {
    /// The kind of object referenced, using the same labels as `EvidenceType`
    /// so a report and its evidence agree on naming.
    pub const fn source_type(&self) -> EvidenceType {
        match self {
            Self::Packet { .. } => EvidenceType::PacketReference,
            Self::Flow { .. } => EvidenceType::FlowObservation,
            Self::TransportSession { .. } | Self::ApplicationSession { .. } => {
                EvidenceType::SessionObservation
            }
            Self::ProtocolExchange { .. } => EvidenceType::ProtocolExchange,
            Self::Anomaly { .. } => EvidenceType::AnomalyFinding,
            Self::Artifact { .. } => EvidenceType::DerivedMetric,
        }
    }

    /// The referenced object's own identifier, when it has one in this model.
    pub fn referenced_id(&self) -> String {
        match self {
            Self::Packet {
                capture_id,
                packet_number,
            } => format!("{capture_id}#{packet_number}"),
            Self::Flow { flow_id }
            | Self::TransportSession {
                session_id: flow_id,
            }
            | Self::ApplicationSession {
                session_id: flow_id,
            }
            | Self::Anomaly {
                anomaly_id: flow_id,
            }
            | Self::Artifact {
                artifact_id: flow_id,
            } => flow_id.clone(),
            Self::ProtocolExchange { exchange_id } => exchange_id.to_string(),
        }
    }
}

/// The report-facing locator of one piece of evidence
/// (PCAP-REQ-007 §10.1 `EvidenceReference`).
///
/// It states where to look rather than what was found: a frame range is two
/// numbers, and reading the bytes back is the evidence repository's on-demand
/// job (PCAP-SD-011 §10.3). A3.11 turns these into resolved packet content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRef {
    capture_id: String,
    packet_number: u64,
    /// Inclusive span of frames the evidence covers, when more than the one
    /// frame named by `packet_number` is involved.
    frame_range: Option<(u32, u32)>,
}

impl EvidenceRef {
    /// References one frame of one capture; `packet_number` counts from one.
    pub fn new(capture_id: impl Into<String>, packet_number: u64) -> Result<Self, DomainError> {
        let capture_id = capture_id.into();
        if capture_id.trim().is_empty() {
            return Err(DomainError::empty("evidence capture id"));
        }
        Ok(Self {
            capture_id,
            packet_number,
            frame_range: None,
        })
    }

    /// Adds the span the evidence covers. A reversed pair denotes the same
    /// span, so the earlier frame is always stored first.
    pub fn with_frame_range(mut self, first: u32, last: u32) -> Self {
        self.frame_range = Some(if first <= last {
            (first, last)
        } else {
            (last, first)
        });
        self
    }

    pub fn capture_id(&self) -> &str {
        &self.capture_id
    }

    pub const fn packet_number(&self) -> u64 {
        self.packet_number
    }

    pub const fn frame_range(&self) -> Option<(u32, u32)> {
        self.frame_range
    }

    /// How many frames the evidence spans: one while no range is stated.
    pub const fn frame_count(&self) -> u64 {
        match self.frame_range {
            Some((first, last)) => last as u64 - first as u64 + 1,
            None => 1,
        }
    }

    /// The same locator as a typed source reference, so what a rule cites
    /// (PCAP-SD-011 §3.3) and what a report prints (PCAP-REQ-007 §10.1) cannot
    /// drift apart.
    pub fn source_ref(&self) -> EvidenceSourceRef {
        EvidenceSourceRef::Packet {
            capture_id: self.capture_id.clone(),
            packet_number: self.packet_number,
        }
    }
}

impl fmt::Display for EvidenceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.frame_range {
            Some((first, last)) => {
                write!(
                    f,
                    "{}#{}[{first}-{last}]",
                    self.capture_id, self.packet_number
                )
            }
            None => write!(f, "{}#{}", self.capture_id, self.packet_number),
        }
    }
}

/// Evidence quality of PCAP-SD-011 §3.4.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvidenceQuality {
    /// The source and every field the evidence needs are present.
    #[default]
    Complete,
    /// Some source or field is missing.
    Partial,
    /// The evidence is limited by how the capture was taken.
    Limited,
    /// The source cannot be verified; such evidence may not support a finding.
    Invalid,
}

impl EvidenceQuality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Partial => "PARTIAL",
            Self::Limited => "LIMITED",
            Self::Invalid => "INVALID",
        }
    }

    /// Invalid evidence never takes part in forming a fault conclusion.
    pub const fn is_admissible(self) -> bool {
        !matches!(self, Self::Invalid)
    }
}

impl fmt::Display for EvidenceQuality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SD-004 §11.1 exchange-level evidence reference.
/// The A3 rule engine will consume this to link findings to exchanges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeEvidence {
    pub exchange_id: ExchangeId,
    pub packet_references: Vec<u64>,
    pub evidence_type: ProtocolEvidenceType,
    pub timestamp: Option<PacketTimestamp>,
}

/// What protocol event an exchange evidence entry captures (SD-004 §11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolEvidenceType {
    QueryObserved,
    DnsResponseObserved,
    ClientHelloObserved,
    ServerHelloObserved,
    TlsAlertObserved,
    HttpRequestObserved,
    HttpResponseObserved,
    ProtocolTimeoutObserved,
    IncompleteCaptureObserved,
}

impl ProtocolEvidenceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueryObserved => "query_observed",
            Self::DnsResponseObserved => "dns_response_observed",
            Self::ClientHelloObserved => "client_hello_observed",
            Self::ServerHelloObserved => "server_hello_observed",
            Self::TlsAlertObserved => "tls_alert_observed",
            Self::HttpRequestObserved => "http_request_observed",
            Self::HttpResponseObserved => "http_response_observed",
            Self::ProtocolTimeoutObserved => "protocol_timeout_observed",
            Self::IncompleteCaptureObserved => "incomplete_capture_observed",
        }
    }
}

impl fmt::Display for ProtocolEvidenceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single frame locator: one capture and one one-based packet number
/// (PCAP-SD-005 §4.5, SD-011 §3.3). The typed atom an anomaly entity, an
/// evidence reference and a source reference all agree on, so "frame 12 of
/// a.pcap" is one value rather than three ad-hoc pairs. It names a frame, never
/// its bytes: reading them back is the repository's on-demand job (§10.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PacketReference {
    pub capture_id: String,
    pub packet_number: u64,
}

impl PacketReference {
    pub fn new(capture_id: impl Into<String>, packet_number: u64) -> Result<Self, DomainError> {
        let capture_id = capture_id.into();
        if capture_id.trim().is_empty() {
            return Err(DomainError::empty("packet reference capture id"));
        }
        if packet_number == 0 {
            return Err(DomainError::field_out_of_range("packet number", 1));
        }
        Ok(Self {
            capture_id,
            packet_number,
        })
    }

    /// The same locator as a typed evidence source reference.
    pub fn as_source_ref(&self) -> EvidenceSourceRef {
        EvidenceSourceRef::Packet {
            capture_id: self.capture_id.clone(),
            packet_number: self.packet_number,
        }
    }
}

impl fmt::Display for PacketReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.capture_id, self.packet_number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(value: u64) -> ExchangeId {
        ExchangeId::new(value).expect("valid exchange id")
    }

    #[test]
    fn evidence_ids_reject_blank_values() {
        assert!(matches!(
            EvidenceId::new("  "),
            Err(DomainError::Empty { .. })
        ));
        assert_eq!(
            EvidenceId::new("ev-0001").expect("valid id").as_str(),
            "ev-0001"
        );
    }

    #[test]
    fn only_packet_references_are_raw() {
        assert!(EvidenceType::PacketReference.is_raw());
        for kind in EvidenceType::ALL.iter().copied() {
            if kind != EvidenceType::PacketReference {
                assert!(!kind.is_raw(), "{kind} is derived evidence");
            }
        }
        assert_eq!(EvidenceType::ALL.len(), 9);
    }

    #[test]
    fn source_references_name_their_object() {
        let packet = EvidenceSourceRef::Packet {
            capture_id: "captures/a.pcap".into(),
            packet_number: 12,
        };
        assert_eq!(packet.source_type(), EvidenceType::PacketReference);
        assert_eq!(packet.referenced_id(), "captures/a.pcap#12");

        let exchange = EvidenceSourceRef::ProtocolExchange {
            exchange_id: exchange(3),
        };
        assert_eq!(exchange.source_type(), EvidenceType::ProtocolExchange);
        assert_eq!(exchange.referenced_id(), "3");

        let session = EvidenceSourceRef::TransportSession {
            session_id: "sess-1".into(),
        };
        assert_eq!(session.source_type(), EvidenceType::SessionObservation);
        assert_eq!(session.referenced_id(), "sess-1");
    }

    #[test]
    fn evidence_references_name_frames_not_bytes() {
        let single = EvidenceRef::new("captures/a.pcap", 12).expect("valid capture id");
        assert_eq!(single.frame_range(), None);
        assert_eq!(single.frame_count(), 1);
        assert_eq!(single.to_string(), "captures/a.pcap#12");
        assert_eq!(
            single.source_ref(),
            EvidenceSourceRef::Packet {
                capture_id: "captures/a.pcap".into(),
                packet_number: 12,
            }
        );

        assert!(matches!(
            EvidenceRef::new("  ", 1),
            Err(DomainError::Empty { .. })
        ));

        let span = single.clone().with_frame_range(30, 27);
        assert_eq!(span.frame_range(), Some((27, 30)));
        assert_eq!(span.frame_count(), 4);
        assert_eq!(span.to_string(), "captures/a.pcap#12[27-30]");
    }

    #[test]
    fn invalid_evidence_is_never_admissible() {
        assert!(!EvidenceQuality::Invalid.is_admissible());
        for quality in [
            EvidenceQuality::Complete,
            EvidenceQuality::Partial,
            EvidenceQuality::Limited,
        ] {
            assert!(quality.is_admissible(), "{quality} may still be used");
        }
        assert_eq!(EvidenceQuality::default(), EvidenceQuality::Complete);
        assert_eq!(EvidenceQuality::Limited.to_string(), "LIMITED");
    }

    #[test]
    fn a_packet_reference_names_one_frame_and_stays_valid() {
        let frame = PacketReference::new("a.pcap", 12).expect("valid reference");
        assert_eq!(frame.to_string(), "a.pcap#12");
        assert_eq!(
            frame.as_source_ref(),
            EvidenceSourceRef::Packet {
                capture_id: "a.pcap".into(),
                packet_number: 12,
            }
        );
        assert!(matches!(
            PacketReference::new("a.pcap", 0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
        assert!(matches!(
            PacketReference::new("  ", 1),
            Err(DomainError::Empty { .. })
        ));
    }
}
