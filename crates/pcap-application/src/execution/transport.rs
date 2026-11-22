//! TCP/UDP transport behaviour pipeline (PCAP-PLAN-001 §4-A1.5~A1.10).
//!
//! [`analyse_transport`] folds an observation stream into bounded flow state,
//! capture quality metrics, and UDP pseudo-session summaries. It reuses the
//! same stream-termination rules as [`scan`]: a record defect is counted and
//! the stream continues; a cancellation, timeout or resource-limit stops it
//! while preserving everything already measured.
//!
//! The result is an internal API only — no MCP tool output is wired here
//! (P-02: batch 2 makes zero changes to existing tools).
use crate::execution::scan::{is_record_defect, stop_reason};
use futures::stream::BoxStream;
use futures::StreamExt;
use pcap_domain::{
    udp_datagram_of, CaptureQualityAssessment, CaptureQualityAssessor, FlowKey, PacketQuality,
    TcpBehaviourFact, TerminationReason, UdpSessionPolicy, UdpSessionTable,
};
use pcap_infrastructure::flow_registry::{FlowRegistry, FlowRegistryLimits, FlowRegistryOutcome};
use pcap_ports::{AnalysisError, ObservationEvent};
use std::collections::BTreeMap;

/// How many behaviour facts one flow keeps for the detection rules.
///
/// A retransmission storm on a long-lived flow would otherwise make the run's
/// memory grow with the packet count, while the rules that read facts judge
/// patterns a few hundred facts already settle. Facts past the bound are
/// counted, never silently forgotten (`observation_limits`).
pub const MAX_FACTS_PER_FLOW: usize = 512;

// ---------------------------------------------------------------------------
// Outcome types
// ---------------------------------------------------------------------------

/// The behaviour facts the transport state emitted, kept per flow.
///
/// `FlowRegistry` folds a flow's state away when it releases it, and the TCP
/// rules need the facts themselves to cite frames (§16.1), so the pipeline
/// keeps a bounded copy beside the summaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowFactBook {
    facts: BTreeMap<FlowKey, Vec<TcpBehaviourFact>>,
    /// Facts the per-flow bound left out, in total.
    pub dropped: u64,
    /// Flows the book never reached because the observation named no pair.
    pub unattributed: u64,
}

impl FlowFactBook {
    /// Absorbs the facts one observation produced, keeping the oldest ones.
    pub fn observe(&mut self, flow: Option<FlowKey>, mut facts: Vec<TcpBehaviourFact>) {
        let Some(flow) = flow else {
            self.unattributed = self.unattributed.saturating_add(1);
            return;
        };
        if facts.is_empty() {
            return;
        }
        let held = self.facts.entry(flow).or_default();
        let room = MAX_FACTS_PER_FLOW.saturating_sub(held.len());
        if room == 0 {
            self.dropped = self.dropped.saturating_add(facts.len() as u64);
            return;
        }
        if facts.len() > room {
            self.dropped = self
                .dropped
                .saturating_add(u64::try_from(facts.len() - room).unwrap_or(u64::MAX));
            facts.truncate(room);
        }
        held.extend(facts);
    }

    /// The facts of one flow, empty when the book holds none.
    pub fn get(&self, flow: &FlowKey) -> &[TcpBehaviourFact] {
        self.facts.get(flow).map_or(&[], Vec::as_slice)
    }

    /// Flows the book carries facts for, in key order.
    pub fn flows(&self) -> impl Iterator<Item = &FlowKey> {
        self.facts.keys()
    }

    pub fn len(&self) -> usize {
        self.facts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }

    /// Total facts held, for a report that states how much behaviour it kept.
    pub fn fact_count(&self) -> usize {
        self.facts.values().map(Vec::len).sum()
    }
}

/// Summary of the UDP pseudo-session analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpAnalysisSummary {
    /// Host/port pairs observed.
    pub pairs: usize,
    /// Activity windows the table held.
    pub windows: usize,
    /// Pairs seen in both directions.
    pub bidirectional_pairs: usize,
    /// Datagrams that were attributed to a window (Folded | Started | Split).
    pub folded_datagrams: u64,
    /// Datagrams that could not be admitted because of a table bound.
    pub refused_datagrams: u64,
    /// Windows that were released to keep the table bounded.
    pub released_windows: u64,
}

impl UdpAnalysisSummary {
    fn from_table(table: &UdpSessionTable) -> Self {
        Self {
            pairs: table.pairs(),
            windows: table.windows().len(),
            bidirectional_pairs: table.bidirectional_pairs(),
            folded_datagrams: table.folded_datagrams(),
            refused_datagrams: table.refused_pairs(),
            released_windows: table.released_windows(),
        }
    }
}

/// Everything the transport pipeline measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportAnalysisOutcome {
    /// Flows, their transport behaviour, and registry accounting.
    pub flows: FlowRegistryOutcome,
    /// Behaviour facts the flows emitted, bounded per flow, kept beside the
    /// summaries so the TCP rules can cite the frames they were derived from.
    pub facts: FlowFactBook,
    /// Capture-level quality metrics.
    pub quality: CaptureQualityAssessment,
    /// UDP pseudo-session summary (zero pairs when the capture had no UDP).
    pub udp: UdpAnalysisSummary,
    /// Why the stream ended.
    pub termination: TerminationReason,
    /// Observations processed successfully.
    pub processed: u64,
    /// Observations quarantined as issues (Record/Mapping/Validation).
    pub issues: u64,
    /// Records that failed to decode (ParseFailed stream errors).
    pub failed: u64,
}

impl TransportAnalysisOutcome {
    /// Statements about all limits that applied during the analysis.
    pub fn observation_limits(&self) -> Vec<String> {
        let mut limits = self.flows.observation_limits();
        if self.udp.refused_datagrams > 0 {
            limits.push(format!(
                "{} UDP pairs could not be admitted to the table",
                self.udp.refused_datagrams
            ));
        }
        if self.udp.released_windows > 0 {
            limits.push(format!(
                "{} UDP activity windows were released to stay bounded",
                self.udp.released_windows
            ));
        }
        if self.facts.dropped > 0 {
            limits.push(format!(
                "{} behaviour facts were left out at the bound of {MAX_FACTS_PER_FLOW} per flow, so the transport rules judged the facts kept",
                self.facts.dropped
            ));
        }
        limits
    }
}

// ---------------------------------------------------------------------------
// Pipeline entry point
// ---------------------------------------------------------------------------

/// Configuration for one transport analysis.
#[derive(Clone, Debug, Default)]
pub struct TransportAnalysisConfig {
    pub flow_limits: FlowRegistryLimits,
    pub udp_policy: UdpSessionPolicy,
}

/// Folds an observation stream into bounded flow, quality, and UDP state.
///
/// The stream termination follows exactly the rules [`scan`] applies to
/// record streams: `Ok(Packet)` folds, `Ok(Issue)` counts,
/// `Err(ParseFailed)` increments `failed` and continues, and any other
/// `Err` stops with the matching [`TerminationReason`] while preserving
/// everything already measured.
pub async fn analyse_transport(
    mut events: BoxStream<'_, Result<ObservationEvent, AnalysisError>>,
    config: TransportAnalysisConfig,
) -> TransportAnalysisOutcome {
    use pcap_ports::ObservationEvent;

    let mut registry = FlowRegistry::new(config.flow_limits);
    let mut quality = CaptureQualityAssessor::default();
    let mut udp_table = UdpSessionTable::new(config.udp_policy);

    let mut processed: u64 = 0;
    let mut issues: u64 = 0;
    let mut failed: u64 = 0;
    let mut stopped = None;
    let mut facts = FlowFactBook::default();

    while let Some(item) = events.next().await {
        match item {
            Ok(ObservationEvent::Packet(observation)) => {
                quality.observe(&observation);
                let recording = registry.record(&observation);
                facts.observe(recording.flow, recording.facts);
                // Feed UDP datagrams to the session table.
                if let Some(datagram) = udp_datagram_of(&observation) {
                    udp_table.observe(&datagram);
                }
                processed = processed.saturating_add(1);
            }
            Ok(ObservationEvent::Issue(issue)) => {
                quality.observe_issue(issue.quality);
                issues = issues.saturating_add(1);
                // A Partial-quality issue may still carry a packet observation;
                // the issue itself is not fed to the registry.
                let _ = issue; // quality already recorded
            }
            Err(ref error) if is_record_defect(error) => {
                quality.observe_issue(PacketQuality::Malformed);
                failed = failed.saturating_add(1);
            }
            Err(error) => {
                match stop_reason(&error) {
                    Some(reason) => {
                        stopped = Some(reason);
                        break;
                    }
                    // Engine refused the request outright: the caller
                    // must handle this; we return what we have.
                    None => {
                        stopped = Some(TerminationReason::EngineFailure);
                        break;
                    }
                }
            }
        }
    }

    // Mark capture end so UDP windows that were still open get closed.
    udp_table.finish();

    let flows = registry.finish();
    let quality = quality.finish();
    let udp = UdpAnalysisSummary::from_table(&udp_table);

    TransportAnalysisOutcome {
        flows,
        facts,
        quality,
        udp,
        termination: stopped.unwrap_or(TerminationReason::Exhausted),
        processed,
        issues,
        failed,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        flags, ApplicationObservation, FrameObservation, NetworkObservation, PacketObservation,
        PacketTimestamp, TcpObservation, TransportObservation, UdpObservation,
    };
    use pcap_infrastructure::flow_registry::DEFAULT_MAX_FLOWS;
    use pcap_ports::{ObservationEvent, PacketIssue};
    use std::net::IpAddr;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(
        number: u64,
        at_micros: i64,
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
        bits: u16,
        payload: u32,
    ) -> PacketObservation {
        PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds: at_micros.div_euclid(1_000_000),
                nanoseconds: at_micros.rem_euclid(1_000_000) as u32 * 1_000,
            }),
            frame: FrameObservation {
                captured_length: 60 + payload,
                original_length: Some(60 + payload),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: address(src),
                destination: address(dst),
                protocol_number: Some(6),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: sport,
                destination_port: dport,
                sequence_number: Some(1),
                acknowledgement_number: Some(1),
                flags: Some(bits),
                window_size: Some(64_000),
                payload_length: Some(payload),
            })),
            application: Vec::new(),
            raw_protocols: vec!["frame".into(), "ip".into(), "tcp".into()],
        }
    }

    fn udp_obs(
        number: u64,
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
        length: u16,
    ) -> PacketObservation {
        PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds: 0,
                nanoseconds: number as u32 * 1_000,
            }),
            frame: FrameObservation {
                captured_length: 42 + u32::from(length),
                original_length: Some(42 + u32::from(length)),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: address(src),
                destination: address(dst),
                protocol_number: Some(17),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(TransportObservation::Udp(UdpObservation {
                source_port: sport,
                destination_port: dport,
                length: Some(length),
            })),
            application: Vec::new(),
            raw_protocols: vec!["frame".into(), "ip".into(), "udp".into()],
        }
    }

    fn stream_of(
        events: Vec<Result<ObservationEvent, AnalysisError>>,
    ) -> BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
        Box::pin(futures::stream::iter(events))
    }

    fn pkt(obs: PacketObservation) -> Result<ObservationEvent, AnalysisError> {
        Ok(ObservationEvent::Packet(Box::new(obs)))
    }

    fn config(max_flows: usize) -> TransportAnalysisConfig {
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits {
                max_flows,
                max_retained_reports: max_flows,
                ..Default::default()
            },
            udp_policy: UdpSessionPolicy::default(),
        }
    }

    #[tokio::test]
    async fn an_exhausted_tcp_stream_yields_one_flow() {
        let events = vec![
            pkt(tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::SYN, 0)),
            pkt(tcp(
                2,
                1_000,
                "10.0.0.2",
                443,
                "10.0.0.1",
                1234,
                flags::SYN | flags::ACK,
                0,
            )),
            pkt(tcp(
                3,
                2_000,
                "10.0.0.1",
                1234,
                "10.0.0.2",
                443,
                flags::ACK,
                0,
            )),
        ];
        let outcome = analyse_transport(stream_of(events), config(DEFAULT_MAX_FLOWS)).await;
        assert_eq!(outcome.termination, TerminationReason::Exhausted);
        assert_eq!(outcome.processed, 3);
        assert_eq!(outcome.issues, 0);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.flows.flows.len(), 1);
        assert_eq!(outcome.flows.evictions, 0);
        assert!(outcome.quality.tcp_packets > 0);
    }

    #[tokio::test]
    async fn the_same_sequence_always_produces_the_same_outcome() {
        let run = || {
            let events = vec![
                pkt(tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::SYN, 0)),
                pkt(tcp(
                    2,
                    1_000,
                    "10.0.0.2",
                    443,
                    "10.0.0.1",
                    1234,
                    flags::SYN | flags::ACK,
                    0,
                )),
                pkt(tcp(
                    3,
                    2_000,
                    "10.0.0.1",
                    1234,
                    "10.0.0.2",
                    443,
                    flags::ACK,
                    10,
                )),
            ];
            // Safety: the stream lives long enough because we block_on it.
            analyse_transport(stream_of(events), config(DEFAULT_MAX_FLOWS))
        };
        // Use block_on inside a sync test to compare two async runs.
        let a = futures::executor::block_on(run());
        let b = futures::executor::block_on(run());
        assert_eq!(a.processed, b.processed);
        assert_eq!(a.flows.flows.len(), b.flows.flows.len());
        assert_eq!(a.termination, b.termination);
    }

    #[tokio::test]
    async fn a_bound_of_two_keeps_state_from_growing_with_flows() {
        let mut events = Vec::new();
        for host in 0..10u64 {
            events.push(pkt(tcp(
                host,
                host as i64 * 100,
                &format!("10.0.0.{}", host),
                1234,
                &format!("10.1.0.{}", host),
                443,
                flags::ACK,
                4,
            )));
        }
        let outcome = analyse_transport(stream_of(events), config(2)).await;
        assert_eq!(outcome.termination, TerminationReason::Exhausted);
        assert_eq!(outcome.processed, 10);
        assert!(
            outcome.flows.evictions >= 8,
            "at least 8 flows had to be released"
        );
        // The registry never held more than 2 at once.
        assert!(outcome
            .flows
            .observation_limits()
            .iter()
            .any(|l| l.contains("released at the bound")));
    }

    #[tokio::test]
    async fn udp_datagrams_reach_the_pseudo_session_table() {
        let events = vec![
            pkt(udp_obs(1, "10.0.0.1", 1234, "10.0.0.2", 53, 32)),
            pkt(udp_obs(2, "10.0.0.2", 53, "10.0.0.1", 1234, 128)),
            pkt(udp_obs(3, "10.0.0.1", 1234, "10.0.0.2", 53, 16)),
        ];
        let outcome = analyse_transport(stream_of(events), config(DEFAULT_MAX_FLOWS)).await;
        assert_eq!(outcome.udp.pairs, 1);
        assert_eq!(outcome.udp.bidirectional_pairs, 1);
        assert_eq!(outcome.udp.folded_datagrams, 3);
    }

    #[tokio::test]
    async fn a_quarantined_issue_counts_in_quality_not_flows() {
        let issue = Ok(ObservationEvent::Issue(PacketIssue {
            packet_number: Some(2),
            kind: pcap_ports::IssueKind::Validation,
            quality: PacketQuality::Partial,
            detail: "missing tcp fields".into(),
        }));
        let events = vec![
            pkt(tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::SYN, 0)),
            issue,
            pkt(tcp(
                3,
                2_000,
                "10.0.0.1",
                1234,
                "10.0.0.2",
                443,
                flags::ACK,
                0,
            )),
        ];
        let outcome = analyse_transport(stream_of(events), config(DEFAULT_MAX_FLOWS)).await;
        assert_eq!(outcome.processed, 2, "the issue is not a packet");
        assert_eq!(outcome.issues, 1);
        assert!(outcome.quality.partial_packets > 0);
    }

    #[tokio::test]
    async fn cancellation_stops_the_stream_preserving_state() {
        let events = vec![
            pkt(tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::SYN, 0)),
            pkt(tcp(
                2,
                1_000,
                "10.0.0.2",
                443,
                "10.0.0.1",
                1234,
                flags::SYN | flags::ACK,
                0,
            )),
            Err(AnalysisError::Cancelled),
            // These must not be processed:
            pkt(tcp(
                3,
                2_000,
                "10.0.0.1",
                1234,
                "10.0.0.2",
                443,
                flags::ACK,
                0,
            )),
        ];
        let outcome = analyse_transport(stream_of(events), config(DEFAULT_MAX_FLOWS)).await;
        assert_eq!(outcome.termination, TerminationReason::Cancelled);
        assert_eq!(outcome.processed, 2, "the cancellation stopped the fold");
        assert_eq!(outcome.flows.flows.len(), 1);
    }

    #[tokio::test]
    async fn a_parse_failure_is_counted_and_the_stream_continues() {
        let events = vec![
            pkt(tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::SYN, 0)),
            Err(AnalysisError::ParseFailed("not utf-8".into())),
            pkt(tcp(
                3,
                2_000,
                "10.0.0.1",
                1234,
                "10.0.0.2",
                443,
                flags::ACK,
                0,
            )),
        ];
        let outcome = analyse_transport(stream_of(events), config(DEFAULT_MAX_FLOWS)).await;
        assert_eq!(outcome.termination, TerminationReason::Exhausted);
        assert_eq!(outcome.processed, 2);
        assert_eq!(outcome.failed, 1);
        assert!(outcome.quality.failed_packets > 0);
    }

    #[tokio::test]
    async fn observation_limits_are_stated_when_any_bound_applied() {
        let mut events = Vec::new();
        for host in 0..4u64 {
            events.push(pkt(tcp(
                host,
                host as i64 * 100,
                &format!("10.0.0.{}", host),
                1234,
                &format!("10.1.0.{}", host),
                443,
                flags::ACK,
                0,
            )));
        }
        let outcome = analyse_transport(stream_of(events), config(1)).await;
        let limits = outcome.observation_limits();
        assert!(limits.iter().any(|l| l.contains("released at the bound")));
    }

    #[tokio::test]
    async fn application_hints_do_not_change_the_transport_outcome() {
        // A packet with DNS application hint still goes through transport logic.
        let mut obs = tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 53, flags::SYN, 0);
        obs.application = vec![ApplicationObservation::Other {
            protocol_name: "dns".into(),
        }];
        let outcome = analyse_transport(stream_of(vec![pkt(obs)]), config(DEFAULT_MAX_FLOWS)).await;
        assert_eq!(outcome.processed, 1);
        assert_eq!(outcome.flows.flows.len(), 1);
    }
}
