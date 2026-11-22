//! Fault events: anomalies and behaviour observations grouped into one
//! diagnosable incident (PCAP-REQ-006 §4, PCAP-SD-006 §4.2).
//!
//! A fault event is a diagnosis classification, never a proof of real-world
//! infrastructure: `SERVER` does not assert that a server process failed and
//! `NETWORK_PATH` does not assert that a router was identified
//! (PCAP-SD-006 §4.2). The correlation that formed the event names its rule so
//! time proximity alone never becomes causality (PCAP-REQ-006 §4.3).
use crate::{
    AnomalyId, ConfidenceLevel, DomainError, EvidenceId, FlowKey, TimelineEventId, Timestamp,
};
use std::fmt;

/// Identifier of one fault event.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FaultEventId(String);

impl FaultEventId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("fault event id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FaultEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Logical boundaries a fault may live in (PCAP-SD-006 §4.2). The REQ-006
/// §3.1.2 names (FIREWALL, LOAD_BALANCER, NETWORK, TLS_INFRASTRUCTURE) are a
/// presentation mapping of these values, not additional states (PCAP-PLAN-001
/// DR-018).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FaultDomain {
    /// Client protocol stack and connection-initiating behaviour.
    Client,
    /// The path and transport behaviour between the two ends.
    NetworkPath,
    /// Name resolution and DNS transactions.
    Dns,
    /// TLS handshake, certificates and security negotiation.
    TlsSecurity,
    /// Server-side TCP and response behaviour.
    Server,
    /// Application protocol interaction such as HTTP.
    Application,
    /// Capture gaps, truncation or one-directional observation.
    CaptureQuality,
    /// The evidence cannot localize the fault yet.
    #[default]
    Unknown,
}

impl FaultDomain {
    pub const ALL: &'static [Self] = &[
        Self::Client,
        Self::NetworkPath,
        Self::Dns,
        Self::TlsSecurity,
        Self::Server,
        Self::Application,
        Self::CaptureQuality,
        Self::Unknown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "CLIENT",
            Self::NetworkPath => "NETWORK_PATH",
            Self::Dns => "DNS",
            Self::TlsSecurity => "TLS_SECURITY",
            Self::Server => "SERVER",
            Self::Application => "APPLICATION",
            Self::CaptureQuality => "CAPTURE_QUALITY",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for FaultDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a fault presents (PCAP-REQ-006 §3.1.1). Presentation, domain and cause
/// are separate dimensions and are never merged into one classification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FaultSymptomType {
    /// A connection could not be established.
    #[default]
    ConnFailure,
    /// A connection was reset.
    ConnReset,
    /// A request did not finish within its expected time.
    RequestTimeout,
    /// No corresponding response was observed.
    ResponseTimeout,
    /// Name resolution failed.
    DnsFailure,
    /// The TLS handshake failed.
    TlsFailure,
    /// The HTTP interaction failed.
    HttpFailure,
    /// Interaction time is abnormally high.
    HighLatency,
    /// Effective transfer rate is too low.
    LowThroughput,
    /// Retransmission, window or latency degraded the connection.
    ConnectionDegradation,
}

impl FaultSymptomType {
    pub const ALL: &'static [Self] = &[
        Self::ConnFailure,
        Self::ConnReset,
        Self::RequestTimeout,
        Self::ResponseTimeout,
        Self::DnsFailure,
        Self::TlsFailure,
        Self::HttpFailure,
        Self::HighLatency,
        Self::LowThroughput,
        Self::ConnectionDegradation,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnFailure => "CONN_FAILURE",
            Self::ConnReset => "CONN_RESET",
            Self::RequestTimeout => "REQUEST_TIMEOUT",
            Self::ResponseTimeout => "RESPONSE_TIMEOUT",
            Self::DnsFailure => "DNS_FAILURE",
            Self::TlsFailure => "TLS_FAILURE",
            Self::HttpFailure => "HTTP_FAILURE",
            Self::HighLatency => "HIGH_LATENCY",
            Self::LowThroughput => "LOW_THROUGHPUT",
            Self::ConnectionDegradation => "CONNECTION_DEGRADATION",
        }
    }
}

impl fmt::Display for FaultSymptomType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The entity range a fault event spans (PCAP-REQ-006 §4.2 `event_scope`).
/// The vocabulary mirrors the association targets of §4.1; an event names the
/// narrowest scope its anomalies actually share.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EventScope {
    #[default]
    Capture,
    Flow,
    TransportSession,
    ApplicationSession,
    ProtocolExchange,
}

impl EventScope {
    pub const ALL: &'static [Self] = &[
        Self::Capture,
        Self::Flow,
        Self::TransportSession,
        Self::ApplicationSession,
        Self::ProtocolExchange,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Capture => "CAPTURE",
            Self::Flow => "FLOW",
            Self::TransportSession => "TRANSPORT_SESSION",
            Self::ApplicationSession => "APPLICATION_SESSION",
            Self::ProtocolExchange => "PROTOCOL_EXCHANGE",
        }
    }
}

impl fmt::Display for EventScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The seven allowed correlation rules (PCAP-REQ-006 §4.3). The rule that
/// formed a fault event is always recorded alongside it, and time proximity by
/// itself never yields a deterministic causal claim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CorrelationMethod {
    /// Same five-tuple with nearby timestamps. Proximity is a hint recorded
    /// with its distance, not a cause.
    #[default]
    SameFlowAndProximity,
    /// The anomalies share one TCP session.
    SameTcpSession,
    /// A DNS answer names the address a later connection targets.
    DnsToConnectionAddress,
    /// A TLS handshake is tied to the application session it carried.
    TlsHandshakeToApplicationSession,
    /// An HTTP request is tied to its observed response.
    HttpRequestResponsePair,
    /// The same anomaly repeats across separate time windows.
    RepeatedAnomalyAcrossWindows,
    /// Different connections share target address, port and anomaly pattern.
    SameTargetAndPattern,
}

impl CorrelationMethod {
    pub const ALL: &'static [Self] = &[
        Self::SameFlowAndProximity,
        Self::SameTcpSession,
        Self::DnsToConnectionAddress,
        Self::TlsHandshakeToApplicationSession,
        Self::HttpRequestResponsePair,
        Self::RepeatedAnomalyAcrossWindows,
        Self::SameTargetAndPattern,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameFlowAndProximity => "SAME_FLOW_AND_PROXIMITY",
            Self::SameTcpSession => "SAME_TCP_SESSION",
            Self::DnsToConnectionAddress => "DNS_TO_CONNECTION_ADDRESS",
            Self::TlsHandshakeToApplicationSession => "TLS_HANDSHAKE_TO_APPLICATION_SESSION",
            Self::HttpRequestResponsePair => "HTTP_REQUEST_RESPONSE_PAIR",
            Self::RepeatedAnomalyAcrossWindows => "REPEATED_ANOMALY_ACROSS_WINDOWS",
            Self::SameTargetAndPattern => "SAME_TARGET_AND_PATTERN",
        }
    }
}

impl fmt::Display for CorrelationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The thirteen attributes of a fault event (PCAP-REQ-006 §4.2).
///
/// Construction refuses an event without anomalies or without evidence
/// references: a "fault" nothing observed and nothing cited is not an event,
/// it is an assertion (PCAP-PLAN-001 A4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultEvent {
    pub fault_event_id: FaultEventId,
    pub capture_id: String,
    pub title: String,
    pub symptom_type: FaultSymptomType,
    pub event_scope: EventScope,
    pub first_observed_at: Timestamp,
    pub last_observed_at: Timestamp,
    pub affected_flows: Vec<FlowKey>,
    pub anomalies: Vec<AnomalyId>,
    pub timeline_events: Vec<TimelineEventId>,
    pub evidence_refs: Vec<EvidenceId>,
    pub correlation_method: CorrelationMethod,
    pub correlation_confidence: ConfidenceLevel,
}

/// The input `FaultEvent::new` validates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultEventDraft {
    pub capture_id: String,
    pub title: String,
    pub symptom_type: FaultSymptomType,
    pub event_scope: EventScope,
    pub first_observed_at: Timestamp,
    pub last_observed_at: Timestamp,
    pub affected_flows: Vec<FlowKey>,
    pub anomalies: Vec<AnomalyId>,
    pub timeline_events: Vec<TimelineEventId>,
    pub evidence_refs: Vec<EvidenceId>,
    pub correlation_method: CorrelationMethod,
    pub correlation_confidence: ConfidenceLevel,
}

impl FaultEvent {
    /// Builds a fault event. The observation window must be ordered, and both
    /// the anomalies and the evidence citations must be present.
    pub fn new(fault_event_id: FaultEventId, draft: FaultEventDraft) -> Result<Self, DomainError> {
        if draft.capture_id.trim().is_empty() {
            return Err(DomainError::empty("fault event capture id"));
        }
        if draft.title.trim().is_empty() {
            return Err(DomainError::empty("fault event title"));
        }
        if draft.anomalies.is_empty() {
            return Err(DomainError::empty("fault event anomalies"));
        }
        if draft.evidence_refs.is_empty() {
            return Err(DomainError::empty("fault event evidence refs"));
        }
        if draft.last_observed_at < draft.first_observed_at {
            return Err(DomainError::invalid_timestamp(format!(
                "last observed {} before first observed {}",
                draft.last_observed_at, draft.first_observed_at
            )));
        }
        Ok(Self {
            fault_event_id,
            capture_id: draft.capture_id,
            title: draft.title,
            symptom_type: draft.symptom_type,
            event_scope: draft.event_scope,
            first_observed_at: draft.first_observed_at,
            last_observed_at: draft.last_observed_at,
            affected_flows: draft.affected_flows,
            anomalies: draft.anomalies,
            timeline_events: draft.timeline_events,
            evidence_refs: draft.evidence_refs,
            correlation_method: draft.correlation_method,
            correlation_confidence: draft.correlation_confidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfidenceLevel;

    fn evidence(value: &str) -> crate::EvidenceId {
        crate::EvidenceId::new(value).expect("valid evidence id")
    }

    fn draft() -> FaultEventDraft {
        FaultEventDraft {
            capture_id: "captures/a.pcap".into(),
            title: "connection establishment fails".into(),
            symptom_type: FaultSymptomType::ConnFailure,
            event_scope: EventScope::Flow,
            first_observed_at: Timestamp::micros(1_000),
            last_observed_at: Timestamp::micros(2_000),
            affected_flows: Vec::new(),
            anomalies: vec![AnomalyId::new(1).expect("valid anomaly id")],
            timeline_events: Vec::new(),
            evidence_refs: vec![evidence("evd-00001")],
            correlation_method: CorrelationMethod::SameFlowAndProximity,
            correlation_confidence: ConfidenceLevel::Medium,
        }
    }

    #[test]
    fn domain_symptom_and_correlation_labels_are_the_specification_names() {
        assert_eq!(FaultDomain::ALL.len(), 8);
        assert_eq!(FaultDomain::NetworkPath.as_str(), "NETWORK_PATH");
        assert_eq!(FaultDomain::default(), FaultDomain::Unknown);
        assert_eq!(FaultSymptomType::ALL.len(), 10);
        assert_eq!(
            FaultSymptomType::ConnectionDegradation.as_str(),
            "CONNECTION_DEGRADATION"
        );
        assert_eq!(CorrelationMethod::ALL.len(), 7);
        assert_eq!(
            CorrelationMethod::DnsToConnectionAddress.as_str(),
            "DNS_TO_CONNECTION_ADDRESS"
        );
        assert_eq!(EventScope::ALL.len(), 5);
    }

    #[test]
    fn a_fault_event_cannot_exist_without_observed_source() {
        let id = FaultEventId::new("fe-0001").expect("valid id");
        let mut bare = draft();
        bare.anomalies.clear();
        assert!(matches!(
            FaultEvent::new(id.clone(), bare),
            Err(DomainError::Empty { .. })
        ));

        let mut uncited = draft();
        uncited.evidence_refs.clear();
        assert!(matches!(
            FaultEvent::new(id.clone(), uncited),
            Err(DomainError::Empty { .. })
        ));

        let built = FaultEvent::new(id, draft()).expect("valid fault event");
        assert_eq!(built.anomalies.len(), 1);
        assert_eq!(built.evidence_refs.len(), 1);
        assert_eq!(
            built.correlation_method.to_string(),
            "SAME_FLOW_AND_PROXIMITY"
        );
    }

    #[test]
    fn the_observation_window_must_be_ordered() {
        let mut reversed = draft();
        reversed.first_observed_at = Timestamp::micros(3_000);
        reversed.last_observed_at = Timestamp::micros(2_000);
        assert!(matches!(
            FaultEvent::new(FaultEventId::new("fe-0002").expect("valid id"), reversed),
            Err(DomainError::InvalidTimestamp(_))
        ));
    }

    #[test]
    fn blank_titles_and_capture_ids_are_rejected() {
        let mut untitled = draft();
        untitled.title = "  ".into();
        assert!(matches!(
            FaultEvent::new(FaultEventId::new("fe-0003").expect("valid id"), untitled),
            Err(DomainError::Empty { .. })
        ));
    }
}
