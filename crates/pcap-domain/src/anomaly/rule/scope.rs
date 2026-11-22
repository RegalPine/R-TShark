//! The level of aggregation a rule evaluates over (PCAP-SD-005 §5.4). A rule's
//! scope names the object it is asked about: a single frame, one directional
//! flow, a transport session, an application session, one reconstructed
//! exchange, the whole capture, or a relationship across entities. The
//! orchestrator uses it to decide which facts to hand a rule and how many
//! times to run it, so the same rule never re-scans the entire capture once per
//! packet (§5.4, §6.2).
use super::super::entity::AnomalyEntityReference;

/// What one rule instance is evaluated over. PCAP-SD-005 §5.4 names no
/// default scope: a rule always declares one, so the type has no `Default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleExecutionScope {
    /// One frame, judged on its own fields.
    Packet,
    /// One directional flow.
    Flow,
    /// One transport session (TCP connection or UDP pseudo-session).
    TransportSession,
    /// One application session spanning exchanges.
    ApplicationSession,
    /// One reconstructed request/response exchange.
    ProtocolExchange,
    /// The capture as a whole, for capture-quality rules.
    Capture,
    /// A relationship spanning more than one entity, judged once per run.
    CrossEntity,
}

impl RuleExecutionScope {
    pub const ALL: &'static [Self] = &[
        Self::Packet,
        Self::Flow,
        Self::TransportSession,
        Self::ApplicationSession,
        Self::ProtocolExchange,
        Self::Capture,
        Self::CrossEntity,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Packet => "packet",
            Self::Flow => "flow",
            Self::TransportSession => "transport_session",
            Self::ApplicationSession => "application_session",
            Self::ProtocolExchange => "protocol_exchange",
            Self::Capture => "capture",
            Self::CrossEntity => "cross_entity",
        }
    }

    /// Whether this scope runs once per capture rather than once per object.
    pub const fn is_capture_wide(self) -> bool {
        matches!(self, Self::Capture | Self::CrossEntity)
    }

    /// Whether an entity reference falls inside this scope, so the
    /// orchestrator never feeds a rule an object it was not asked to judge.
    /// `CrossEntity` accepts any object because its findings relate several.
    pub fn covers(self, entity: &AnomalyEntityReference) -> bool {
        match self {
            Self::CrossEntity => true,
            Self::Packet => matches!(entity, AnomalyEntityReference::Packet { .. }),
            Self::Flow => matches!(entity, AnomalyEntityReference::Flow(_)),
            Self::TransportSession => {
                matches!(entity, AnomalyEntityReference::TransportSession(_))
            }
            Self::ProtocolExchange => {
                matches!(entity, AnomalyEntityReference::ProtocolExchange(_))
            }
            Self::Capture => matches!(
                entity,
                AnomalyEntityReference::Capture { .. }
                    | AnomalyEntityReference::ProtocolExchange(_)
            ),
            // An application session is judged through its exchanges.
            Self::ApplicationSession => {
                matches!(entity, AnomalyEntityReference::ProtocolExchange(_))
            }
        }
    }
}

impl std::fmt::Display for RuleExecutionScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::model::FlowKey;
    use crate::packet::model::Endpoint;

    fn flow_entity() -> AnomalyEntityReference {
        AnomalyEntityReference::Flow(
            FlowKey::observed(
                Endpoint::network("10.0.0.1", Some(1234)),
                Endpoint::network("10.0.0.2", Some(443)),
                "tcp",
            )
            .expect("distinct endpoints"),
        )
    }

    #[test]
    fn every_scope_has_a_distinct_label() {
        assert_eq!(RuleExecutionScope::ALL.len(), 7);
        for scope in RuleExecutionScope::ALL {
            assert_eq!(scope.to_string(), scope.as_str());
        }
    }

    #[test]
    fn capture_wide_scopes_run_once() {
        assert!(RuleExecutionScope::Capture.is_capture_wide());
        assert!(RuleExecutionScope::CrossEntity.is_capture_wide());
        assert!(!RuleExecutionScope::Flow.is_capture_wide());
    }

    #[test]
    fn scope_covers_only_matching_entities() {
        assert!(RuleExecutionScope::Flow.covers(&flow_entity()));
        assert!(!RuleExecutionScope::Packet.covers(&flow_entity()));
        assert!(RuleExecutionScope::CrossEntity.covers(&flow_entity()));
        let packet = AnomalyEntityReference::Packet {
            capture_id: "a.pcap".into(),
            packet_number: 3,
        };
        assert!(RuleExecutionScope::Packet.covers(&packet));
        assert!(!RuleExecutionScope::Capture.covers(&packet));
    }
}
