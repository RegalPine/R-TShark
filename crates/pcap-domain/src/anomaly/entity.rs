//! The anomaly as an event, not a single rule output (PCAP-SD-005 §4.1, §4.5).
//! An `Anomaly` gathers the `AnomalyFinding`s that describe one underlying
//! phenomenon, so several rules observing the same retransmission storm report
//! one anomaly backed by many findings (§4.2). The entity reference names what
//! was affected, using the same typed identifiers the rest of the domain
//! carries, so an anomaly can be traced to a flow, session, exchange or frame.
use super::category::{AnomalyCategory, AnomalyType};
use super::confidence::Confidence;
use super::counter_evidence::CounterEvidence;
use super::finding::FindingId;
use super::lifecycle::AnomalyLifecycleState;
use super::severity::Severity;
use crate::evidence::reference::EvidenceId;
use crate::exchange::model::ExchangeId;
use crate::flow::model::FlowKey;
use crate::packet::observation::PacketTimestamp;
use crate::session::model::TransportSessionRef;
use crate::DomainError;
use std::fmt;

/// Identifier of one aggregated anomaly inside a task, assigned from one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnomalyId(u64);

impl AnomalyId {
    /// Anomalies are numbered from one, so zero is never a valid identifier.
    pub fn new(value: u64) -> Result<Self, DomainError> {
        if value == 0 {
            Err(DomainError::field_out_of_range("anomaly id", 1))
        } else {
            Ok(Self(value))
        }
    }

    /// Builds an identifier without the range check, for a counter the caller
    /// has already kept at one or above.
    pub const fn from_count(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for AnomalyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// What an anomaly affects (PCAP-SD-005 §4.5). The variants carry the typed
/// identifiers already defined for those objects, so a reference resolves
/// against the capture or task context rather than a free-form string.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AnomalyEntityReference {
    /// The capture as a whole, for capture-quality findings.
    Capture { capture_id: String },
    /// One directional flow.
    Flow(FlowKey),
    /// One transport session, TCP or UDP.
    TransportSession(TransportSessionRef),
    /// One reconstructed request/response exchange.
    ProtocolExchange(ExchangeId),
    /// A single frame.
    Packet {
        capture_id: String,
        packet_number: u64,
    },
}

impl AnomalyEntityReference {
    /// The entity's stable key, used as the type-safe part of the deduplication
    /// key (PCAP-SD-005 §15.2). It is derived, never hand-assigned, so two
    /// findings about the same object always collapse together.
    pub fn entity_key(&self) -> String {
        match self {
            Self::Capture { capture_id } => format!("capture:{capture_id}"),
            Self::Flow(key) => format!("flow:{key}"),
            Self::TransportSession(session) => format!("session:{}", session.session_id()),
            Self::ProtocolExchange(exchange) => format!("exchange:{exchange}"),
            Self::Packet {
                capture_id,
                packet_number,
            } => format!("packet:{capture_id}#{packet_number}"),
        }
    }

    /// A short human label naming the kind of object, for a description line.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Capture { .. } => "capture",
            Self::Flow(_) => "flow",
            Self::TransportSession(_) => "session",
            Self::ProtocolExchange(_) => "exchange",
            Self::Packet { .. } => "packet",
        }
    }
}

impl fmt::Display for AnomalyEntityReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.entity_key())
    }
}

/// The aggregated anomaly of PCAP-SD-005 §4.1. It reports the severity and
/// confidence the gathered findings support together, the lifecycle standing
/// the evidence has reached, and cites its findings and evidence rather than
/// restating them.
#[derive(Clone, Debug, PartialEq)]
pub struct Anomaly {
    pub anomaly_id: AnomalyId,
    pub anomaly_type: AnomalyType,
    pub category: AnomalyCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub lifecycle_state: AnomalyLifecycleState,
    pub first_observed_at: Option<PacketTimestamp>,
    pub last_observed_at: Option<PacketTimestamp>,
    pub affected_entities: Vec<AnomalyEntityReference>,
    pub findings: Vec<FindingId>,
    pub evidence: Vec<EvidenceId>,
    /// What weighs against this conclusion, gathered from the findings that
    /// folded into it (§16.5). The findings stay cited; this is the other side
    /// of the same question, kept so a reader sees both.
    pub counter_evidence: Vec<CounterEvidence>,
}

impl Anomaly {
    /// Starts an anomaly from its first finding's type, at the observation time
    /// that first finding carries (which may be absent).
    pub fn new(
        anomaly_id: AnomalyId,
        anomaly_type: AnomalyType,
        severity: Severity,
        confidence: Confidence,
        first_observed_at: Option<PacketTimestamp>,
        affected_entity: AnomalyEntityReference,
    ) -> Self {
        Self {
            anomaly_id,
            anomaly_type,
            category: anomaly_type.category(),
            severity,
            confidence,
            lifecycle_state: AnomalyLifecycleState::Detected,
            first_observed_at,
            last_observed_at: first_observed_at,
            affected_entities: vec![affected_entity],
            findings: Vec::new(),
            evidence: Vec::new(),
            counter_evidence: Vec::new(),
        }
    }

    /// Whether this anomaly already cites the given entity, so a second
    /// finding on the same object enlarges it instead of duplicating it.
    pub fn affects(&self, entity: &AnomalyEntityReference) -> bool {
        self.affected_entities.contains(entity)
    }

    /// Records another entity this anomaly affects, ignoring a repeat.
    pub fn add_entity(&mut self, entity: AnomalyEntityReference) {
        if !self.affects(&entity) {
            self.affected_entities.push(entity);
        }
    }

    /// Widen the observed window to include `at`, keeping the earliest and
    /// latest stamps regardless of the order findings arrive in.
    pub fn observe_time(&mut self, at: Option<PacketTimestamp>) {
        let Some(at) = at else { return };
        self.first_observed_at = Some(match self.first_observed_at {
            Some(existing) if existing <= at => existing,
            _ => at,
        });
        self.last_observed_at = Some(match self.last_observed_at {
            Some(existing) if existing >= at => existing,
            _ => at,
        });
    }

    /// The identity the deduplication and aggregation key on: the anomaly type
    /// plus the entity that first anchored it, bucketed by its earliest
    /// observation (PCAP-SD-005 §15.2). `None` only for an anomaly with no
    /// entity at all, which the aggregator never produces.
    pub fn dedup_key(
        &self,
        width: super::TimeBucketWidth,
    ) -> Option<super::AnomalyDeduplicationKey> {
        self.affected_entities.first().map(|entity| {
            super::AnomalyDeduplicationKey::bucketed(
                self.anomaly_type,
                entity.clone(),
                self.first_observed_at,
                width,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::confidence::Confidence;
    use crate::packet::model::Endpoint;

    fn id(value: u64) -> AnomalyId {
        AnomalyId::new(value).expect("valid anomaly id")
    }

    fn flow_key() -> FlowKey {
        FlowKey::observed(
            Endpoint::network("10.0.0.1", Some(1234)),
            Endpoint::network("10.0.0.2", Some(443)),
            "tcp",
        )
        .expect("distinct endpoints")
    }

    #[test]
    fn anomaly_ids_start_at_one() {
        assert!(matches!(
            AnomalyId::new(0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
        assert_eq!(id(7).get(), 7);
        assert_eq!(id(7).to_string(), "7");
    }

    #[test]
    fn entity_keys_are_distinct_per_object_kind() {
        let entities = [
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            AnomalyEntityReference::Flow(flow_key()),
            AnomalyEntityReference::Packet {
                capture_id: "a.pcap".into(),
                packet_number: 12,
            },
        ];
        let keys: Vec<String> = entities.iter().map(|e| e.entity_key()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), keys.len(), "each kind keys differently");
        assert!(keys[0].starts_with("capture:"));
        assert!(keys[2].starts_with("packet:a.pcap#12"));
    }

    #[test]
    fn an_anomaly_starts_detected_from_its_first_finding() {
        let anomaly = Anomaly::new(
            id(1),
            AnomalyType::TcpZeroWindow,
            Severity::Medium,
            Confidence::new(0.8, Vec::new()),
            None,
            AnomalyEntityReference::Flow(flow_key()),
        );
        assert_eq!(anomaly.lifecycle_state, AnomalyLifecycleState::Detected);
        assert_eq!(anomaly.category, AnomalyCategory::Transport);
        assert_eq!(anomaly.affected_entities.len(), 1);
    }

    #[test]
    fn adding_an_affecting_entity_ignores_repeats() {
        let mut anomaly = Anomaly::new(
            id(1),
            AnomalyType::TcpRetransmission,
            Severity::Low,
            Confidence::unknown(),
            None,
            AnomalyEntityReference::Flow(flow_key()),
        );
        anomaly.add_entity(AnomalyEntityReference::Flow(flow_key()));
        assert_eq!(
            anomaly.affected_entities.len(),
            1,
            "the same flow is not listed twice"
        );
        anomaly.add_entity(AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        });
        assert_eq!(anomaly.affected_entities.len(), 2);
    }

    #[test]
    fn observed_time_widens_both_ends_from_any_order() {
        let early = PacketTimestamp {
            seconds: 10,
            nanoseconds: 0,
        };
        let late = PacketTimestamp {
            seconds: 20,
            nanoseconds: 500,
        };
        let mut anomaly = Anomaly::new(
            id(1),
            AnomalyType::DnsTimeout,
            Severity::Medium,
            Confidence::unknown(),
            Some(late),
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        );
        anomaly.observe_time(Some(early));
        assert_eq!(anomaly.first_observed_at, Some(early));
        assert_eq!(anomaly.last_observed_at, Some(late));
        anomaly.observe_time(None);
        assert_eq!(
            anomaly.first_observed_at,
            Some(early),
            "None changes nothing"
        );
    }

    #[test]
    fn dedup_key_anchors_on_type_and_first_entity() {
        let anomaly = Anomaly::new(
            id(1),
            AnomalyType::TcpRetransmission,
            Severity::Low,
            Confidence::unknown(),
            None,
            AnomalyEntityReference::Flow(flow_key()),
        );
        let key = anomaly
            .dedup_key(crate::anomaly::dedup::TimeBucketWidth::default())
            .expect("one affected entity");
        assert_eq!(key.anomaly_type, AnomalyType::TcpRetransmission);
        assert_eq!(
            key.entity,
            AnomalyEntityReference::Flow(flow_key()),
            "the key holds the typed reference, not a rendering (§15.2)"
        );
        assert_eq!(key.time_bucket, None, "no observation time, no bucket");
    }
}
