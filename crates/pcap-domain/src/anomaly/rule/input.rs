//! The facts a rule is allowed to read, and what it declares it needs
//! (PCAP-SD-005 §5.5). A rule states its `ObservationRequirement`s; the
//! orchestrator builds a [`RuleInput`] from the A1 and A2 facts it already has
//! and hands it over. When a required observation is simply not in the input,
//! the rule reports insufficient data rather than treating the gap as a
//! normal — the red line of §5.5 and §18.2: a missing field is never read as
//! zero and its absence is never judged as the anomaly being absent.
//!
//! `RuleInput` borrows the facts instead of copying them, so one evaluation
//! over a thousand flows allocates nothing per rule (PCAP-SD-005 §6.2). It also
//! carries the *identity* of what is being judged — the capture, the flow, the
//! exchange — because a hit has to name the object it affects (§4.5) and cite
//! frames of a specific capture (§16.1); facts alone cannot say that.
use super::window::ObservationWindow;
use crate::capture::quality::CaptureQualityAssessment;
use crate::exchange::model::ExchangeId;
use crate::exchange::{dns::DnsExchange, http::HttpExchange, tls::TlsExchange};
use crate::flow::model::{FlowDirection, FlowKey};
use crate::packet::observation::PacketTimestamp;
use crate::session::model::{TcpSessionKey, TransportSessionRef, UdpSessionKey};
use crate::transport::facts::{TcpBehaviourFact, TransportFlowSummary};
use crate::transport::rtt::RttStatistics;
use crate::AnomalyEntityReference;

/// The kinds of fact a rule can declare a dependency on (PCAP-SD-005 §5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObservationType {
    /// A finished flow's transport summary.
    TransportSummary,
    /// The behaviour facts one flow emitted.
    TcpBehaviour,
    /// Round-trip statistics of a flow.
    RttStatistics,
    /// One reconstructed DNS exchange.
    DnsExchange,
    /// One reconstructed TLS handshake.
    TlsExchange,
    /// One reconstructed HTTP exchange.
    HttpExchange,
    /// Capture-level quality facts.
    CaptureQuality,
}

impl ObservationType {
    pub const ALL: &'static [Self] = &[
        Self::TransportSummary,
        Self::TcpBehaviour,
        Self::RttStatistics,
        Self::DnsExchange,
        Self::TlsExchange,
        Self::HttpExchange,
        Self::CaptureQuality,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TransportSummary => "transport_summary",
            Self::TcpBehaviour => "tcp_behaviour",
            Self::RttStatistics => "rtt_statistics",
            Self::DnsExchange => "dns_exchange",
            Self::TlsExchange => "tls_exchange",
            Self::HttpExchange => "http_exchange",
            Self::CaptureQuality => "capture_quality",
        }
    }
}

impl std::fmt::Display for ObservationType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One rule's stated dependency on a kind of observation (§5.5). MVP records
/// the type and whether it is required; the `minimum_quality` the specification
/// mentions is a documented placeholder the orchestrator may tighten later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObservationRequirement {
    pub observation_type: ObservationType,
    pub required: bool,
}

impl ObservationRequirement {
    pub const fn required(observation_type: ObservationType) -> Self {
        Self {
            observation_type,
            required: true,
        }
    }

    pub const fn optional(observation_type: ObservationType) -> Self {
        Self {
            observation_type,
            required: false,
        }
    }
}

/// Which family of objects a rule is routed over. §5.4 names the scopes by the
/// object they judge; the dispatcher only needs to know which input family to
/// build, and the mapping is fixed here so a scope string and a routing
/// decision cannot drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleTarget {
    /// One direction of one conversation: summary plus behaviour facts.
    Transport,
    /// One flow's round-trip statistics.
    Performance,
    /// One reconstructed interaction, whichever protocol it belongs to.
    Exchange,
    /// The capture as a whole.
    Capture,
}

impl RuleTarget {
    /// Routes a declared execution scope onto an input family. A scope always
    /// resolves to the richest input its object carries: a single frame is
    /// judged inside the flow it belongs to, because one packet on its own
    /// states no behaviour, and an application session is judged through the
    /// interactions reconstructed inside it (§5.4 places the TLS handshake in
    /// the application session while the facts that describe it live in the
    /// exchange layer).
    pub const fn of(scope: super::scope::RuleExecutionScope) -> Self {
        use super::scope::RuleExecutionScope as Scope;
        match scope {
            Scope::Packet | Scope::TransportSession => Self::Transport,
            // §11 judges ratios and durations over one direction's statistics.
            Scope::Flow => Self::Performance,
            Scope::ApplicationSession | Scope::ProtocolExchange => Self::Exchange,
            // A capture-wide judgement, whether it is a quality rule (§5.4
            // `Capture`) or a relation across entities (`CrossEntity`), reads
            // the capture's own facts once per run.
            Scope::Capture | Scope::CrossEntity => Self::Capture,
        }
    }

    /// Whether this target's input can state a fact about the given entity.
    pub fn accepts(self, entity: &AnomalyEntityReference) -> bool {
        matches!(
            (self, entity),
            (
                Self::Transport | Self::Performance,
                AnomalyEntityReference::TransportSession(_) | AnomalyEntityReference::Flow(_)
            ) | (Self::Exchange, AnomalyEntityReference::ProtocolExchange(_))
                | (Self::Capture, AnomalyEntityReference::Capture { .. })
        )
    }
}

/// The facts one rule instance is given to judge. Each variant carries exactly
/// the observations a rule of that scope reads, borrowed from the pipeline's
/// results (§6.2), together with the identity those facts belong to.
#[derive(Clone, Copy, Debug)]
pub enum RuleInput<'a> {
    /// A finished flow: its summary and the behaviour facts it emitted.
    Transport {
        capture_id: &'a str,
        flow: &'a FlowKey,
        summary: &'a TransportFlowSummary,
        facts: &'a [TcpBehaviourFact],
        window: ObservationWindow,
    },
    /// One flow's round-trip statistics and payload totals, judged for
    /// performance (§11).
    Rtt {
        capture_id: &'a str,
        flow: &'a FlowKey,
        summary: &'a TransportFlowSummary,
        statistics: &'a RttStatistics,
        window: ObservationWindow,
    },
    /// One reconstructed DNS exchange.
    Dns {
        capture_id: &'a str,
        exchange: &'a DnsExchange,
        window: ObservationWindow,
    },
    /// One reconstructed TLS handshake.
    Tls {
        capture_id: &'a str,
        exchange: &'a TlsExchange,
        window: ObservationWindow,
    },
    /// One reconstructed HTTP exchange.
    Http {
        capture_id: &'a str,
        exchange: &'a HttpExchange,
        window: ObservationWindow,
    },
    /// The capture's quality facts.
    Capture {
        capture_id: &'a str,
        quality: &'a CaptureQualityAssessment,
        window: ObservationWindow,
    },
}

impl<'a> RuleInput<'a> {
    /// The capture every citation of this evaluation points into (§16.1).
    /// Captures outlive the analysis, so the id is borrowed for the input's own
    /// lifetime and a rule can cite frames without copying anything.
    pub fn capture_id(&self) -> &'a str {
        match self {
            Self::Transport { capture_id, .. }
            | Self::Rtt { capture_id, .. }
            | Self::Dns { capture_id, .. }
            | Self::Tls { capture_id, .. }
            | Self::Http { capture_id, .. }
            | Self::Capture { capture_id, .. } => capture_id,
        }
    }

    /// The object being judged, as the typed reference a finding must carry
    /// (§4.5). Built from the input's own identity, never from a rendering.
    pub fn entity(&self) -> AnomalyEntityReference {
        match self {
            Self::Transport { flow, .. } => {
                AnomalyEntityReference::TransportSession(session_reference(flow))
            }
            Self::Rtt { flow, .. } => AnomalyEntityReference::Flow((*flow).clone()),
            Self::Dns { exchange, .. } => {
                AnomalyEntityReference::ProtocolExchange(exchange.exchange_id)
            }
            Self::Tls { exchange, .. } => {
                AnomalyEntityReference::ProtocolExchange(exchange.exchange_id)
            }
            Self::Http { exchange, .. } => {
                AnomalyEntityReference::ProtocolExchange(exchange.exchange_id)
            }
            Self::Capture { capture_id, .. } => AnomalyEntityReference::Capture {
                capture_id: (*capture_id).to_string(),
            },
        }
    }

    /// The input family this object belongs to, the other half of the routing
    /// decision [`RuleTarget::of`] makes for a scope: a rule is only judged
    /// over an input it was planned for (§6.2).
    pub const fn target(&self) -> RuleTarget {
        match self {
            Self::Transport { .. } => RuleTarget::Transport,
            Self::Rtt { .. } => RuleTarget::Performance,
            Self::Dns { .. } | Self::Tls { .. } | Self::Http { .. } => RuleTarget::Exchange,
            Self::Capture { .. } => RuleTarget::Capture,
        }
    }

    /// The exchange identifier, when this input judges one interaction.
    pub fn exchange_id(&self) -> Option<&ExchangeId> {
        match self {
            Self::Dns { exchange, .. } => Some(&exchange.exchange_id),
            Self::Tls { exchange, .. } => Some(&exchange.exchange_id),
            Self::Http { exchange, .. } => Some(&exchange.exchange_id),
            _ => None,
        }
    }

    /// How far the observation reached, which every rule that judges an
    /// unfinished event needs (§8.1, §9.2, §10.1: a capture that ended early
    /// makes an unfinished event, not a timed-out one). Stated per input so a
    /// rule never has to guess whether the observation had room to finish.
    pub fn window(&self) -> ObservationWindow {
        match self {
            Self::Transport { window, .. }
            | Self::Rtt { window, .. }
            | Self::Dns { window, .. }
            | Self::Tls { window, .. }
            | Self::Http { window, .. }
            | Self::Capture { window, .. } => *window,
        }
    }

    /// The latest stamp this input itself carries, `None` when the object was
    /// never timestamped. A finding's observation time comes from here, so a
    /// rule never has to guess one.
    pub fn observed_at(&self) -> Option<PacketTimestamp> {
        match self {
            Self::Dns { exchange, .. } => exchange.started_at.or(exchange.completed_at),
            Self::Tls { exchange, .. } => exchange.started_at.or(exchange.completed_at),
            Self::Http { exchange, .. } => exchange.started_at.or(exchange.completed_at),
            // A flow's own span is what its summary measured, when it had one.
            Self::Transport { summary, .. } | Self::Rtt { summary, .. } => summary
                .started_at_micros
                .or(summary.ended_at_micros)
                .map(PacketTimestamp::from_micros),
            Self::Capture { .. } => None,
        }
    }

    /// Whether this input actually carries the given observation kind, so a
    /// rule can decide between `Skipped` and `InsufficientData` honestly
    /// rather than assuming a gap means "nothing happened".
    pub fn provides(&self, observation_type: ObservationType) -> bool {
        matches!(
            (self, observation_type),
            (Self::Transport { .. }, ObservationType::TransportSummary)
                | (Self::Transport { .. }, ObservationType::TcpBehaviour)
                | (Self::Rtt { .. }, ObservationType::RttStatistics)
                | (Self::Rtt { .. }, ObservationType::TransportSummary)
                | (Self::Dns { .. }, ObservationType::DnsExchange)
                | (Self::Tls { .. }, ObservationType::TlsExchange)
                | (Self::Http { .. }, ObservationType::HttpExchange)
                | (Self::Capture { .. }, ObservationType::CaptureQuality)
        )
    }

    /// The required observations this input cannot supply. Empty means every
    /// hard dependency is met; a non-empty list is what turns an evaluation
    /// into insufficient data, never into a clean result (§5.5, §18.2).
    pub fn missing_required(
        &self,
        requirements: &[ObservationRequirement],
    ) -> Vec<ObservationType> {
        requirements
            .iter()
            .filter(|requirement| {
                requirement.required && !self.provides(requirement.observation_type)
            })
            .map(|requirement| requirement.observation_type)
            .collect()
    }
}

/// The session a directional flow key belongs to: the same ordered endpoint
/// pair the session layer uses, so a finding about a connection names the
/// connection and not one of its two directions.
fn session_reference(flow: &FlowKey) -> TransportSessionRef {
    let (a, b) = match flow.direction {
        FlowDirection::Forward => (flow.source.clone(), flow.destination.clone()),
        FlowDirection::Reverse => (flow.destination.clone(), flow.source.clone()),
    };
    if flow.protocol.eq_ignore_ascii_case("udp") {
        TransportSessionRef::Udp(UdpSessionKey { a, b })
    } else {
        TransportSessionRef::Tcp(TcpSessionKey { a, b })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::model::Endpoint;
    use crate::transport::facts::TransportFlowState;

    fn flow(protocol: &str) -> FlowKey {
        FlowKey::observed(
            Endpoint::network("10.0.0.1".to_string(), Some(5000)),
            Endpoint::network("10.0.0.2".to_string(), Some(80)),
            protocol,
        )
        .expect("distinct endpoints")
    }

    fn empty_summary() -> TransportFlowSummary {
        TransportFlowState::new().finish()
    }

    fn transport_input<'a>(summary: &'a TransportFlowSummary, flow: &'a FlowKey) -> RuleInput<'a> {
        RuleInput::Transport {
            capture_id: "a.pcap",
            flow,
            summary,
            facts: &[],
            window: ObservationWindow::unknown(),
        }
    }

    #[test]
    fn a_transport_input_provides_both_transport_observations() {
        let summary = empty_summary();
        let key = flow("tcp");
        let input = transport_input(&summary, &key);
        assert!(input.provides(ObservationType::TransportSummary));
        assert!(input.provides(ObservationType::TcpBehaviour));
        assert!(!input.provides(ObservationType::DnsExchange));
    }

    #[test]
    fn a_transport_finding_names_the_session_not_one_direction() {
        let summary = empty_summary();
        let forward = flow("tcp");
        let reverse = FlowKey {
            source: forward.destination.clone(),
            destination: forward.source.clone(),
            protocol: forward.protocol.clone(),
            direction: FlowDirection::Reverse,
        };
        let a = transport_input(&summary, &forward).entity();
        let b = transport_input(&summary, &reverse).entity();
        assert_eq!(
            a, b,
            "both directions of one connection describe one session (§4.5)"
        );
        assert!(matches!(a, AnomalyEntityReference::TransportSession(_)));
    }

    #[test]
    fn a_performance_finding_names_the_direction_it_measured() {
        let summary = empty_summary();
        let key = flow("tcp");
        let input = RuleInput::Rtt {
            capture_id: "a.pcap",
            flow: &key,
            summary: &summary,
            statistics: &summary.rtt,
            window: ObservationWindow::unknown(),
        };
        assert!(matches!(input.entity(), AnomalyEntityReference::Flow(_)));
        assert!(input.provides(ObservationType::RttStatistics));
    }

    #[test]
    fn a_udp_flow_is_not_reported_as_a_tcp_session() {
        let summary = empty_summary();
        let key = flow("udp");
        let AnomalyEntityReference::TransportSession(TransportSessionRef::Udp(_)) =
            transport_input(&summary, &key).entity()
        else {
            panic!("a udp flow's session is a udp session");
        };
    }

    #[test]
    fn an_unstamped_flow_input_states_no_observation_time() {
        let summary = empty_summary();
        let key = flow("tcp");
        assert!(transport_input(&summary, &key).exchange_id().is_none());
        // Every input can now answer the reach question, even with nothing in it.
        assert_eq!(
            transport_input(&summary, &key).window(),
            ObservationWindow::unknown()
        );
        assert!(transport_input(&summary, &key).observed_at().is_none());
    }

    #[test]
    fn a_missing_required_observation_is_listed_not_zeroed() {
        let summary = empty_summary();
        let key = flow("tcp");
        let input = transport_input(&summary, &key);
        let requirements = [
            ObservationRequirement::required(ObservationType::TransportSummary),
            ObservationRequirement::required(ObservationType::DnsExchange),
            ObservationRequirement::optional(ObservationType::RttStatistics),
        ];
        let missing = input.missing_required(&requirements);
        assert_eq!(missing, vec![ObservationType::DnsExchange]);
    }

    #[test]
    fn every_scope_routes_onto_exactly_one_input_family() {
        use super::RuleTarget as Target;
        use crate::anomaly::rule::RuleExecutionScope as Scope;
        assert_eq!(Target::of(Scope::Packet), Target::Transport);
        assert_eq!(Target::of(Scope::TransportSession), Target::Transport);
        assert_eq!(Target::of(Scope::Flow), Target::Performance);
        assert_eq!(Target::of(Scope::ApplicationSession), Target::Exchange);
        assert_eq!(Target::of(Scope::ProtocolExchange), Target::Exchange);
        assert_eq!(Target::of(Scope::Capture), Target::Capture);
        assert_eq!(Target::of(Scope::CrossEntity), Target::Capture);
    }

    #[test]
    fn a_target_accepts_only_the_entities_it_can_state() {
        use super::RuleTarget as Target;
        let entity = transport_entity();
        assert!(Target::Transport.accepts(&entity));
        assert!(!Target::Exchange.accepts(&entity));
        assert!(!Target::Capture.accepts(&entity));
    }

    fn transport_entity() -> AnomalyEntityReference {
        let summary = empty_summary();
        let key = flow("tcp");
        transport_input(&summary, &key).entity()
    }

    #[test]
    fn every_observation_type_has_a_label() {
        assert_eq!(ObservationType::ALL.len(), 7);
        for kind in ObservationType::ALL {
            assert_eq!(kind.to_string(), kind.as_str());
        }
    }
}
