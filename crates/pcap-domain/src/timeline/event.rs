//! What a timeline event came from and which entity it belongs to
//! (PCAP-SD-007 §4.4, §4.5).
//!
//! The timeline orders facts; it does not infer causality from proximity, and
//! an inferred event must never be dressed up as a raw packet event.
use crate::DomainError;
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
}
