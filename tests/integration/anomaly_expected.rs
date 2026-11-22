//! Expected-anomaly outcomes for the built-in rule set (PCAP-PLAN-001 §4-A3.13,
//! PCAP-SD-005 §23). The claim is narrow and hard: the detection pipeline
//! [`analyse_anomalies`] judges the reduced facts A1 and A2 produce, and for
//! every one of the 31 frozen rules (§5.2) this file states what a capture that
//! *shows* the phenomenon must report and what a capture that *does not* show
//! it must not report.
//!
//! The inputs are the A1/A2 fact types themselves — `TransportFlowSummary`,
//! `TcpBehaviourFact`, `DnsExchange`, `TlsExchange`, `HttpExchange`,
//! `CaptureQualityAssessment` — because §6.2 makes those reductions the single
//! place a judgement is grounded, and a baseline of the *rules* has to fix the
//! facts a rule reads rather than re-derive them from packet bytes. How those
//! facts come out of bytes is `transport_expected.rs`, `exchange_expected.rs`
//! and `crates/pcap-adapter-tshark/tests/engine.rs`'s job; this file picks up
//! where they leave off.
//!
//! Three properties are asserted per rule and one per run:
//! - **verdict** (§6): a scenario that shows the phenomenon produces a finding,
//!   one that does not produces none, and the coverage row says which of
//!   "judged clean", "detected" or "not judgeable" happened. A gap is never
//!   folded into absence (§18.2).
//! - **severity and confidence** (§13, §14): every finding carries the
//!   confidence band its rule declares, an anomaly's severity is never below
//!   that rule's base, and a lone HTTP 5xx or a lone reset stays out of
//!   Critical (§13.4).
//! - **traceability** (§16.1): a finding cites frames, the run turns citations
//!   into evidence, and reading one back names the same frame.
//! - **determinism** (§19.2): the same facts, the same resolved rule set and
//!   the same configuration produce the same report, twice, byte for byte.

use pcap_application::{
    analyse_anomalies, DetectionOutcome, DetectionRequest, ExchangeAnalysisOutcome, FlowFactBook,
    TransportAnalysisOutcome, UdpAnalysisSummary,
};
use pcap_domain::{
    AnalysisResult, AnalysisScope, AnomalyEntityReference, AnomalyFinding, AnomalyLifecycleState,
    AnomalyType, BidirectionalFlow, CaptureQualityAssessment, ConfidenceFactor, ConfidenceLevel,
    ConnectOutcome, ConnectionPhase, DnsCorrelationKey, DnsExchange, DnsRetryClassification,
    Endpoint, ExchangeId, ExchangeQuality, ExchangeState, FindingQuality, FlowDirection, FlowKey,
    FlowLifecycleState, FlowTerminationReason, HttpExchange, HttpExchangeFailureType,
    ObservationDirectionality, ObservationWindow, PacketCount, PacketTimestamp, RttStatistics,
    RuleGroup, RuleId, Severity, TcpBehaviourFact, TerminationReason, TimeBucketWidth,
    TlsCompletionConfidence, TlsExchange, TlsHandshakeState, TlsVisibilityLevel,
    TransportFlowState, TransportFlowSummary,
};
use pcap_infrastructure::{
    flow_registry::{FlowRegistryLimits, FlowRegistryOutcome, FlowReport},
    DetectionConfig, RuleRegistry, RuleSet, RuleTuning,
};
use std::net::IpAddr;

/// The capture id every scenario names, so a citation is comparable across
/// runs without carrying a real file path.
const CAPTURE: &str = "anomaly-baseline.pcap";
/// The rule the clean baseline cannot settle, and the only one: §10.2 asks
/// whether a response message *ended*, and the observation layer records its
/// start alone (PCAP-PLAN-001 §11 gap G-01). Naming it once keeps every "all
/// rules judged" claim honest about the one that does not.
const UNJUDGEABLE_ON_CLEAN: &str = "PCAP-RULE-HTTP-002";
/// The epoch the synthetic stamps hang off, the same base the committed samples
/// use (`synth::BASE_SECONDS`), so a reader recognises the numbers.
const BASE_SECONDS: i64 = 1_700_000_000;

// ---------------------------------------------------------------------------
// Stamps
// ---------------------------------------------------------------------------

fn stamp(offset_seconds: i64) -> Option<PacketTimestamp> {
    Some(PacketTimestamp {
        seconds: BASE_SECONDS + offset_seconds,
        nanoseconds: 0,
    })
}

/// Microseconds since the epoch, the unit the flow summaries span in.
fn micros(offset_seconds: i64, micros: i64) -> i64 {
    (BASE_SECONDS + offset_seconds) * 1_000_000 + micros
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("a literal address")
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// The facts one detection run is given. A scenario is data, not a procedure,
/// so the positive and negative cases differ only in what they assert and a
/// reader can see both in one place.
struct Scenario {
    flows: Vec<(FlowKey, TransportFlowSummary, Vec<TcpBehaviourFact>)>,
    dns: Vec<DnsExchange>,
    tls: Vec<TlsExchange>,
    http: Vec<HttpExchange>,
    quality: CaptureQualityAssessment,
    /// Whether the reading stopped before the capture ended (§18.2 turns this
    /// into "unfinished", never into "timed out").
    truncated: bool,
    /// How far the observation reached, in seconds after `BASE_SECONDS`.
    reached: i64,
}

impl Scenario {
    fn new() -> Self {
        Self {
            flows: Vec::new(),
            dns: Vec::new(),
            tls: Vec::new(),
            http: Vec::new(),
            quality: clean_quality(),
            truncated: false,
            reached: 10,
        }
    }

    fn with_flow(
        mut self,
        port: u16,
        summary: TransportFlowSummary,
        facts: Vec<TcpBehaviourFact>,
    ) -> Self {
        self.flows.push((flow(port), summary, facts));
        self
    }

    fn with_dns(mut self, exchange: DnsExchange) -> Self {
        self.dns.push(exchange);
        self
    }

    fn with_tls(mut self, exchange: TlsExchange) -> Self {
        self.tls.push(exchange);
        self
    }

    fn with_http(mut self, exchange: HttpExchange) -> Self {
        self.http.push(exchange);
        self
    }
}

/// The directional key one test conversation belongs to. Distinct source ports
/// keep the sessions apart, which is what the deduplication key needs to keep
/// two phenomena from folding into one anomaly.
fn flow(source_port: u16) -> FlowKey {
    FlowKey::observed(
        Endpoint::network("10.0.0.1".to_string(), Some(source_port)),
        Endpoint::network("10.0.0.2".to_string(), Some(443)),
        "tcp",
    )
    .expect("distinct endpoints")
}

/// A finished flow summary as the transport pipeline leaves a conversation that
/// completed normally: measured round trips, payload both ways, a bounded span
/// and no gap. Every anomaly scenario starts from this and states the one thing
/// that went wrong, so a rule's finding can only come from that thing.
fn established() -> TransportFlowSummary {
    let mut summary = TransportFlowState::new().finish();
    summary.observations = 6;
    summary.tcp_observations = 6;
    summary.phase = ConnectionPhase::Established;
    summary.outcome = ConnectOutcome::Established {
        duration_micros: Some(30_000),
    };
    summary.rtt = RttStatistics {
        samples: 5,
        min_micros: Some(10_000),
        max_micros: Some(40_000),
        mean_micros: Some(20_000),
        ..RttStatistics::default()
    };
    summary.forward_payload_bytes = 5_000;
    summary.reverse_payload_bytes = 5_000;
    summary.data_segments = 10;
    summary.started_at_micros = Some(micros(0, 0));
    summary.ended_at_micros = Some(micros(0, 20_000));
    summary.max_idle_micros = Some(20_000);
    // The frames the direction's measurements span, so a derived metric from
    // this flow cites packets the way every other finding does (§16.4).
    summary.first_packet = Some(1);
    summary.last_packet = Some(6);
    summary.max_idle_bounds = Some((1, 2));
    summary
}

/// The capture quality a complete, two-sided, defect-free reading produces.
fn clean_quality() -> CaptureQualityAssessment {
    CaptureQualityAssessment {
        packet_count: 6,
        truncated_packets: 0,
        partial_packets: 0,
        failed_packets: 0,
        tcp_packets: 6,
        syn_packets: 1,
        syn_ack_packets: 1,
        directionality: ObservationDirectionality::Bidirectional,
        mid_capture_start: Some(false),
        interface_drops: Some(0),
        content_hash: None,
    }
}

/// A DNS transaction that was answered normally. Every DNS scenario edits the
/// one field that carries the phenomenon under test.
fn dns(number: u64, rcode: u8) -> DnsExchange {
    DnsExchange {
        exchange_id: ExchangeId::new(number).expect("valid exchange id"),
        correlation_key: DnsCorrelationKey {
            src: address("10.0.0.1"),
            dst: address("10.0.0.53"),
            sport: 40_000 + u16::try_from(number).expect("a bounded id"),
            dport: 53,
            transaction_id: 0x1234,
            query_name: Some("example.com".to_string()),
            query_type: Some(1),
        },
        response_code: Some(rcode),
        state: ExchangeState::Completed,
        quality: ExchangeQuality::Complete,
        started_at: stamp(0),
        completed_at: stamp(0),
        rtt_micros: Some(50_000),
        query_packet: number * 10,
        response_packet: Some(number * 10 + 1),
        retry_classification: DnsRetryClassification::IndependentQuery,
    }
}

/// A TLS conversation that completed and whose records were readable.
fn tls(number: u64) -> TlsExchange {
    TlsExchange {
        exchange_id: ExchangeId::new(number).expect("valid exchange id"),
        flow_key: (
            address("10.0.0.1"),
            address("10.0.0.2"),
            40_000 + u16::try_from(number).expect("a bounded id"),
            443,
        ),
        state: TlsHandshakeState::Completed,
        quality: ExchangeQuality::Complete,
        completion_confidence: TlsCompletionConfidence::Confirmed,
        visibility: TlsVisibilityLevel::PlaintextVisible,
        server_name: Some("example.com".to_string()),
        alert_level: None,
        alert_description: None,
        started_at: stamp(0),
        completed_at: stamp(1),
        rtt_micros: Some(80_000),
        packet_references: vec![number * 10, number * 10 + 1, number * 10 + 2],
    }
}

/// An HTTP request that was answered with 200 quickly and completely.
fn http(number: u64, status: u16) -> HttpExchange {
    HttpExchange {
        exchange_id: ExchangeId::new(number).expect("valid exchange id"),
        flow_key: (
            address("10.0.0.1"),
            address("10.0.0.2"),
            40_000 + u16::try_from(number).expect("a bounded id"),
            80,
        ),
        method: Some("GET".to_string()),
        request_uri: Some("/index.html".to_string()),
        status_code: Some(status),
        host: Some("example.com".to_string()),
        state: ExchangeState::Completed,
        quality: ExchangeQuality::Complete,
        failure_type: None,
        started_at: stamp(0),
        completed_at: stamp(0),
        duration_micros: Some(10_000),
        request_packet: number * 10,
        response_packet: Some(number * 10 + 1),
    }
}

/// The threshold values one run judges against. Only REQ-005 §11 numbers the
/// specification actually fixes are written here; the rest of `[detection]`
/// stays unset in `config/default.toml`, and a rule that needs a value nobody
/// chose reports insufficient data instead of inventing one (§18.2). The two
/// per-rule blocks state the budgets §12 has no group-level knob for: a TCP
/// connect attempt (TCP-002) and a silence (PERF-004).
fn tuned() -> DetectionConfig {
    let mut config = DetectionConfig::default();
    config.tcp.duplicate_ack_threshold = Some(3);
    config.tcp.retransmission_rate_threshold = Some(0.05);
    config.tcp.zero_window_persistence_ms = Some(1_000);
    config.dns.udp_timeout_ms = Some(2_000);
    config.dns.slow_response_threshold_ms = Some(500);
    config.tls.handshake_timeout_ms = Some(3_000);
    config.http.response_timeout_ms = Some(3_000);
    config.http.slow_response_threshold_ms = Some(1_000);
    config.performance.minimum_rtt_samples = Some(3);
    config.performance.high_rtt_threshold_ms = Some(200);
    config.performance.low_throughput_threshold_bps = Some(1_000_000);
    config.performance.minimum_payload_bytes = Some(1_000);
    config.rules.insert(
        "PCAP-RULE-TCP-002".to_string(),
        RuleTuning {
            timeout_ms: Some(5_000),
            ..RuleTuning::default()
        },
    );
    config.rules.insert(
        "PCAP-RULE-PERF-004".to_string(),
        RuleTuning {
            threshold_ms: Some(30_000),
            ..RuleTuning::default()
        },
    );
    config
}

fn rule_set() -> RuleSet {
    rule_set_with(tuned())
}

/// The built-in table resolved against a caller's own configuration, so a test
/// can move one knob without restating the tuning the baseline depends on.
fn rule_set_with(config: DetectionConfig) -> RuleSet {
    RuleRegistry::builtin()
        .resolve(&config)
        .expect("the baseline tuning resolves against the built-in table")
}

/// Runs the whole pipeline over one scenario: plan, execute, deduplicate,
/// aggregate, relate, count coverage. Nothing else is wired here — the entry
/// point is the one the `anomaly_detect` task body calls.
fn detect(scenario: &Scenario, rules: &RuleSet) -> DetectionOutcome {
    let mut book = FlowFactBook::default();
    let mut reports: Vec<FlowReport> = Vec::with_capacity(scenario.flows.len());
    for (key, summary, facts) in &scenario.flows {
        book.observe(Some(key.clone()), facts.clone());
        reports.push(FlowReport {
            key: key.clone(),
            flow: BidirectionalFlow::new(key),
            transport: Some(summary.clone()),
            lifecycle: FlowLifecycleState::Closed,
            termination: FlowTerminationReason::AllSessionsClosed,
        });
    }
    let transport = TransportAnalysisOutcome {
        flows: FlowRegistryOutcome {
            flows: reports,
            evicted: Vec::new(),
            evictions: 0,
            reports_dropped: 0,
            refused_flows: 0,
            unattributable_packets: 0,
            limits: FlowRegistryLimits::default(),
        },
        facts: book,
        quality: scenario.quality.clone(),
        udp: UdpAnalysisSummary {
            pairs: 0,
            windows: 0,
            bidirectional_pairs: 0,
            folded_datagrams: 0,
            refused_datagrams: 0,
            released_windows: 0,
        },
        termination: TerminationReason::Exhausted,
        processed: u64::try_from(scenario.flows.len()).expect("a bounded scenario"),
        issues: 0,
        failed: 0,
    };
    let exchanges = ExchangeAnalysisOutcome {
        dns: scenario.dns.clone(),
        tls: scenario.tls.clone(),
        http: scenario.http.clone(),
        http2: Vec::new(),
        processed: u64::try_from(scenario.dns.len() + scenario.tls.len() + scenario.http.len())
            .expect("a bounded scenario"),
        issues: Vec::new(),
    };
    let records = scenario.quality.packet_count;
    analyse_anomalies(
        rules,
        CAPTURE,
        Some(&transport),
        Some(&exchanges),
        ObservationWindow::new(stamp(scenario.reached), scenario.truncated),
        &DetectionRequest::new(CAPTURE),
        TimeBucketWidth::seconds(1),
        AnalysisResult::new(
            AnalysisScope::new(CAPTURE),
            PacketCount(records),
            PacketCount(0),
            TerminationReason::Exhausted,
        ),
    )
}

/// Every built-in rule, in table order, with the anomaly type its definition
/// declares. The pairs are read out of the registry rather than written down,
/// so a baseline that drifts from the table fails instead of agreeing with it.
fn built_in_table() -> Vec<(RuleId, AnomalyType)> {
    RuleRegistry::builtin()
        .definitions()
        .iter()
        .map(|rule| (rule.rule_id.clone(), rule.anomaly_type))
        .collect()
}

fn findings_for<'a>(outcome: &'a DetectionOutcome, id: &'a RuleId) -> Vec<&'a AnomalyFinding> {
    outcome
        .findings
        .iter()
        .filter(|finding| &finding.rule_id == id)
        .collect()
}

fn coverage_for<'a>(
    outcome: &'a DetectionOutcome,
    id: &RuleId,
) -> &'a pcap_application::RuleCoverage {
    outcome
        .coverage
        .rules
        .iter()
        .find(|row| &row.rule_id == id)
        .unwrap_or_else(|| panic!("{id} is missing from the coverage report"))
}

// ---------------------------------------------------------------------------
// The scenario that shows every phenomenon
// ---------------------------------------------------------------------------

/// One flow per TCP/PERF phenomenon, one exchange per protocol-interaction
/// phenomenon, one capture that lost records. A rule with a finding here has
/// nothing to attribute it to but the object built to carry it.
fn broken() -> Scenario {
    // TCP-001: the handshake segment observed again, still unanswered. The same
    // flow is TCP-002's subject: an attempt that never drew an answer.
    let mut syn = established();
    syn.phase = ConnectionPhase::SynObserved;
    syn.outcome = ConnectOutcome::SynUnanswered {
        elapsed_micros: Some(1_000_000),
        last_packet: Some(3),
    };
    syn.ended_at_micros = Some(micros(1, 0));
    syn.retransmissions = 1;

    // TCP-003 + PERF-001: payload offered twice, and often enough to be a rate.
    let mut data = established();
    data.retransmissions = 4;
    data.payload_retransmissions = 4;
    data.data_segments = 8;

    // TCP-004 + TCP-005: three duplicate acknowledgements, then the hole is
    // filled by a retransmission.
    let mut fast = established();
    fast.duplicate_ack_runs = 1;
    fast.duplicate_acknowledgements = 3;
    fast.duplicate_runs_at_threshold = 1;
    fast.retransmissions = 1;

    // TCP-006: a segment jumped over an open hole.
    let mut order = established();
    order.out_of_order_packets = 1;

    // TCP-007: a reset ended the connection.
    let mut reset = established();
    reset.phase = ConnectionPhase::Reset;
    reset.outcome = ConnectOutcome::Refused {
        reset_packet: 12,
        elapsed_micros: Some(500_000),
    };

    // TCP-008 + PERF-005: the receiver advertised no space and kept it closed
    // for longer than the persistence threshold.
    let mut window = established();
    window.zero_window_runs = 1;
    window.zero_window_micros = 2_000_000;

    // TCP-009: as much data outstanding as the receiver had room for.
    let mut full = established();
    full.window_full_packets = 1;

    // PERF-002: a measured round trip above the budget.
    let mut rtt = established();
    rtt.rtt = RttStatistics {
        samples: 8,
        min_micros: Some(250_000),
        max_micros: Some(410_000),
        mean_micros: Some(300_000),
        ..RttStatistics::default()
    };

    // PERF-003: a little payload stretched over a long observation.
    let mut throughput = established();
    throughput.forward_payload_bytes = 500;
    throughput.reverse_payload_bytes = 500;
    throughput.ended_at_micros = Some(micros(40, 0));

    // PERF-004: a silence longer than the configured budget, falling between
    // two named frames so the observation is citable.
    let mut idle = established();
    idle.max_idle_micros = Some(60_000_000);
    idle.max_idle_bounds = Some((4, 5));

    let scenario = Scenario::new()
        .with_flow(
            5_001,
            syn,
            vec![TcpBehaviourFact::Retransmitted {
                packet_number: 3,
                sequence: 0,
                bytes: 1,
                index: 1,
            }],
        )
        .with_flow(
            5_002,
            data,
            vec![TcpBehaviourFact::Retransmitted {
                packet_number: 9,
                sequence: 1,
                bytes: 500,
                index: 1,
            }],
        )
        .with_flow(
            5_003,
            fast,
            vec![
                TcpBehaviourFact::DuplicateAckRun {
                    packet_number: 7,
                    acknowledgement: 2_000,
                    duplicates: 3,
                },
                TcpBehaviourFact::Retransmitted {
                    packet_number: 8,
                    sequence: 1_001,
                    bytes: 400,
                    index: 2,
                },
            ],
        )
        .with_flow(
            5_004,
            order,
            vec![TcpBehaviourFact::OutOfOrder {
                packet_number: 6,
                sequence: 2_000,
                missing_bytes: 500,
            }],
        )
        .with_flow(
            5_005,
            reset,
            vec![TcpBehaviourFact::ResetObserved {
                packet_number: 12,
                from: FlowDirection::Forward,
                during: ConnectionPhase::Established,
            }],
        )
        .with_flow(
            5_006,
            window,
            vec![TcpBehaviourFact::ZeroWindow {
                packet_number: Some(13),
                consecutive: 2,
                duration_micros: Some(2_000_000),
            }],
        )
        .with_flow(
            5_007,
            full,
            vec![TcpBehaviourFact::WindowFull {
                packet_number: 14,
                granted: 65_535,
                outstanding_bytes: 65_535,
            }],
        )
        .with_flow(5_008, rtt, Vec::new())
        .with_flow(5_009, throughput, Vec::new())
        .with_flow(5_010, idle, Vec::new())
        // DNS-001: a query the observation never saw answered.
        .with_dns({
            let mut unanswered = dns(1, 0);
            unanswered.response_code = None;
            unanswered.response_packet = None;
            unanswered.state = ExchangeState::Pending;
            unanswered.quality = ExchangeQuality::Partial;
            unanswered.completed_at = None;
            unanswered.rtt_micros = None;
            unanswered
        })
        // DNS-002, 003, 004: the three response codes that carry meaning.
        .with_dns(dns(2, 3))
        .with_dns(dns(3, 2))
        .with_dns(dns(4, 5))
        // DNS-005: the engine itself marked the repeat a retransmission.
        .with_dns({
            let mut retry = dns(5, 0);
            retry.retry_classification = DnsRetryClassification::ConfirmedRetry;
            retry
        })
        // DNS-006: an answer that took longer than the slow budget.
        .with_dns({
            let mut slow = dns(6, 0);
            slow.rtt_micros = Some(1_200_000);
            slow
        })
        // TLS-001 + TLS-002: a ClientHello nothing answered, still pending when
        // the observation ended.
        .with_tls({
            let mut stopped = tls(1);
            stopped.state = TlsHandshakeState::ClientHelloObserved;
            stopped.completion_confidence = TlsCompletionConfidence::Unknown;
            stopped.visibility = TlsVisibilityLevel::HandshakePartiallyVisible;
            stopped.completed_at = None;
            stopped.rtt_micros = None;
            stopped
        })
        // TLS-003 + TLS-004: an alert whose description names the disagreement.
        .with_tls({
            let mut alerted = tls(2);
            alerted.state = TlsHandshakeState::Alerted;
            alerted.alert_level = Some(2);
            alerted.alert_description = Some(40);
            alerted
        })
        // HTTP-001: a request the observation never saw answered.
        .with_http({
            let mut waiting = http(1, 0);
            waiting.status_code = None;
            waiting.response_packet = None;
            waiting.state = ExchangeState::Pending;
            waiting.quality = ExchangeQuality::Partial;
            waiting.completed_at = None;
            waiting.duration_micros = None;
            waiting
        })
        // HTTP-002: a response that started and did not finish.
        .with_http({
            let mut truncated_response = http(2, 200);
            truncated_response.failure_type = Some(HttpExchangeFailureType::ResponseIncomplete);
            truncated_response
        })
        // HTTP-003: a response with no request that can be paired to it.
        .with_http({
            let mut unmatched = http(3, 200);
            unmatched.method = None;
            unmatched.request_uri = None;
            unmatched
        })
        // HTTP-004 and HTTP-005: the two status classes.
        .with_http(http(4, 404))
        .with_http(http(5, 500))
        // HTTP-006: an answer that took longer than the slow budget.
        .with_http({
            let mut slow = http(6, 200);
            slow.duration_micros = Some(2_000_000);
            slow
        });

    // CAP-001: the capture itself is what fell short.
    let mut broken_quality = clean_quality();
    broken_quality.truncated_packets = 1;
    broken_quality.failed_packets = 2;
    broken_quality.interface_drops = Some(3);
    broken_quality.directionality = ObservationDirectionality::Unidirectional;
    broken_quality.mid_capture_start = Some(true);
    let mut scenario = scenario;
    scenario.quality = broken_quality;
    scenario
}

/// Nothing a rule can fault: a completed conversation, an answered query with
/// NOERROR, a handshake that finished, a request answered 200 inside budget, a
/// capture with no defects.
fn clean() -> Scenario {
    Scenario::new()
        .with_flow(5_001, established(), Vec::new())
        .with_dns(dns(1, 0))
        .with_tls(tls(1))
        .with_http(http(1, 200))
}

// ---------------------------------------------------------------------------
// Per-rule positive and negative baselines
// ---------------------------------------------------------------------------

/// §5.2, §6: all 31 built-in rules report the phenomenon their scenario shows,
/// under the anomaly type their own definition declares, at the confidence band
/// they declare, and above the severity they declare.
#[test]
fn every_built_in_rule_reports_the_phenomenon_its_scenario_shows() {
    let set = rule_set();
    let outcome = detect(&broken(), &set);
    let mut covered = 0usize;
    for (id, declared) in built_in_table() {
        let hits = findings_for(&outcome, &id);
        assert!(
            !hits.is_empty(),
            "{id} judged nothing in the scenario built to show its phenomenon: {:?}",
            coverage_for(&outcome, &id)
        );
        let definition = set.get(&id).expect("a built-in rule");
        for finding in &hits {
            assert_eq!(
                finding.anomaly_type, declared,
                "{id} reports the anomaly type its definition declares"
            );
            assert_ne!(
                finding.quality,
                FindingQuality::InsufficientData,
                "{id}'s finding is a judgement; a gap is never reported as a phenomenon"
            );
            assert_eq!(
                finding.rule_version, definition.version,
                "{id} stamps the version that judged"
            );
            assert_eq!(
                finding.severity,
                definition.severity_policy.base(),
                "{id} reports at its declared base before context is applied"
            );
            assert_eq!(
                finding.confidence.level(),
                definition.confidence_policy.base(),
                "{id} declares its evidence band per finding, independently of severity (§14)"
            );
            assert!(
                !finding.evidence.is_empty()
                    || matches!(
                        finding.affected_entity,
                        AnomalyEntityReference::Capture { .. }
                    ),
                "{id} cites the frames it judged, or names the whole capture its fact belongs to (§16.4)"
            );
        }
        covered += 1;
    }
    assert_eq!(
        covered, 31,
        "every row of the frozen table was checked (§5.2)"
    );
    assert_eq!(
        outcome.summary.rules_total, 31,
        "and the coverage report agrees the table is complete"
    );
}

/// §6, §18.2: a capture that shows nothing produces no finding for any rule,
/// and every row states either "judged clean" or the gap that is not a
/// judgement. 30 rows prove absence; HTTP-002 cannot, because the observation
/// records no message-boundary fact (§10.2, gap G-01), and the report says so
/// instead of silently counting it as clean.
#[test]
fn a_clean_capture_proves_absence_for_every_rule_that_can_be_judged() {
    let set = rule_set();
    let outcome = detect(&clean(), &set);
    for (id, _) in built_in_table() {
        assert!(
            findings_for(&outcome, &id).is_empty(),
            "{id} reported something the scenario does not show: {:?}",
            findings_for(&outcome, &id)
                .iter()
                .map(|finding| finding.description.clone())
                .collect::<Vec<_>>()
        );
        let row = coverage_for(&outcome, &id);
        assert!(
            !matches!(row.status, pcap_application::RuleStatus::Detected { .. }),
            "{id} detected in a capture that carries nothing to detect"
        );
        if id.as_str() == UNJUDGEABLE_ON_CLEAN {
            // The one row a clean run cannot settle: the gap has to be stated as
            // what it is, never counted as a judgement of normality (§18.2).
            assert!(
                !row.judged(),
                "{id} settled a message boundary the observation never recorded"
            );
            assert!(
                matches!(
                    row.status,
                    pcap_application::RuleStatus::InsufficientData { .. }
                ),
                "{id} must state its gap instead of reading as clean: {}",
                row.status.detail()
            );
            continue;
        }
        assert!(
            row.judged(),
            "{id} was not executed; a clean report requires that every rule ran (§18.3)"
        );
    }
    assert!(
        outcome.reported_nothing(),
        "the clean capture reported no anomaly at all"
    );
    // §18.2 in the direction that matters most: one rule could not judge this
    // capture, so the run states absence for 30 types and never calls the whole
    // report clean. A gap is not a normality, not even for the aggregate.
    assert!(!outcome.is_clean(), "an unjudgeable rule is not absence");
    assert!(!outcome
        .coverage
        .may_claim_absence(AnomalyType::HttpResponseIncomplete));
    assert!(outcome.coverage.may_claim_absence(AnomalyType::TcpReset));
    assert_eq!(outcome.coverage.detected(), 0);
    assert_eq!(outcome.coverage.not_executed(), 0);
    assert_eq!(
        outcome.coverage.judged_clean(),
        30,
        "30 of 31 rules proved absence on the clean capture"
    );
    let unjudgeable = outcome.coverage.rules_not_judged();
    assert_eq!(
        unjudgeable.len(),
        1,
        "exactly one rule could not judge, and it is stated: {unjudgeable:?}"
    );
    assert_eq!(
        unjudgeable[0].rule_id.as_str(),
        UNJUDGEABLE_ON_CLEAN,
        "only the incomplete-response rule lacks a message-boundary fact"
    );
}

/// §18.2's red line, from the other side: a deployment that never wired the
/// observation port does not get a clean report. The rules were not given facts,
/// so the run counts them as not judgeable and says so.
#[test]
fn a_run_without_facts_reports_nothing_rather_than_nothing_found() {
    let rules = rule_set();
    let outcome = analyse_anomalies(
        &rules,
        CAPTURE,
        None,
        None,
        ObservationWindow::new(stamp(10), false),
        &DetectionRequest::new(CAPTURE),
        TimeBucketWidth::seconds(1),
        AnalysisResult::new(
            AnalysisScope::new(CAPTURE),
            PacketCount(0),
            PacketCount(0),
            TerminationReason::Exhausted,
        ),
    );
    assert!(outcome.anomalies.is_empty());
    assert!(
        !outcome.is_clean(),
        "no facts is not the same as no anomaly"
    );
    assert_eq!(outcome.coverage.judged_clean(), 0);
    assert_eq!(outcome.coverage.executed(), 0);
    assert!(
        !outcome.limitations.is_empty(),
        "the report explains what it could not judge"
    );
    for row in &outcome.coverage.rules {
        assert!(
            !row.judged(),
            "{} judged without being given any fact",
            row.rule_id
        );
    }
}

// ---------------------------------------------------------------------------
// Severity and confidence stay independent (§13, §14)
// ---------------------------------------------------------------------------

/// §13.4: one HTTP 5xx and one reset are ordinary protocol facts. Even with the
/// whole rest of the capture reporting anomalies beside them, neither anomaly
/// may be raised to Critical by context: escalation needs more than one finding
/// on the same phenomenon, and these rules declare themselves non-escalating.
#[test]
fn a_lone_server_error_and_a_lone_reset_never_escalate_to_critical() {
    let rules = rule_set();
    // One conversation that completed and was then reset, one request answered
    // 500: the two phenomena, each shown exactly once over a capture with no
    // other defect. The handshake *did* complete, so TCP-002 has nothing to
    // report and the reset stands as one finding of its own (§13.4).
    let scenario = Scenario::new()
        .with_flow(
            5_005,
            established(),
            vec![TcpBehaviourFact::ResetObserved {
                packet_number: 12,
                from: FlowDirection::Forward,
                during: ConnectionPhase::Established,
            }],
        )
        .with_http(http(1, 500));
    let outcome = detect(&scenario, &rules);
    let reported = outcome
        .anomalies
        .iter()
        .map(|anomaly| anomaly.anomaly_type)
        .collect::<Vec<_>>();
    assert_eq!(
        outcome.anomalies.len(),
        2,
        "one reset and one server error, nothing else: {reported:?}"
    );
    for kind in [AnomalyType::TcpReset, AnomalyType::HttpServerError] {
        let hits = outcome.of_type(kind);
        assert_eq!(hits.len(), 1, "{kind} is stated once: {reported:?}");
        assert_ne!(
            hits[0].severity,
            Severity::Critical,
            "{} reached Critical on a single finding (§13.4)",
            kind.as_str()
        );
        let supporting = outcome
            .findings
            .iter()
            .filter(|finding| finding.anomaly_type == kind)
            .count();
        assert_eq!(
            supporting, 1,
            "{kind} escalated from exactly the one finding the capture showed"
        );
    }
    // Confidence is the other axis: a reset read directly from the segment that
    // carried it is high-confidence while still Medium severity (§14.1).
    let reset = outcome
        .anomalies
        .iter()
        .find(|anomaly| anomaly.anomaly_type == AnomalyType::TcpReset)
        .expect("the reset anomaly");
    assert_eq!(reset.severity, Severity::Medium);
    assert_eq!(reset.confidence.level(), ConfidenceLevel::High);
}

/// §13.5's ranking: severity orders the report, and the summary's counts are
/// the anomalies it lists, not the findings that produced them.
#[test]
fn the_report_is_ranked_by_severity_and_counts_what_it_lists() {
    let outcome = detect(&broken(), &rule_set());
    let mut previous: Option<Severity> = None;
    for anomaly in &outcome.anomalies {
        if let Some(level) = previous {
            assert!(
                anomaly.severity <= level,
                "{} is listed after a {} anomaly",
                anomaly.anomaly_type.as_str(),
                level.as_str()
            );
        }
        previous = Some(anomaly.severity);
    }
    let listed: usize = outcome.summary.by_severity.values().sum();
    assert_eq!(
        listed,
        outcome.anomalies.len(),
        "the severity histogram counts the report, not the raw findings"
    );
    assert!(outcome.summary.findings >= outcome.anomalies.len());
    assert_eq!(
        outcome.summary.peak_severity,
        outcome.anomalies.first().map(|anomaly| anomaly.severity),
        "the peak is the first row of a ranked report"
    );
}

// ---------------------------------------------------------------------------
// Evidence traceability (§16.1)
// ---------------------------------------------------------------------------

/// §16.1, PCAP-SD-011 §10.3: anomaly → finding → evidence id → frame. The
/// citations a run issued are read back from the repository and name the very
/// frame the finding cited, so a conclusion can be replayed from its citation.
#[tokio::test]
async fn a_conclusion_reads_back_the_frame_it_cited() {
    use pcap_application::EvidenceService;
    use pcap_contracts::EvidenceRequest;
    use pcap_infrastructure::MemoryEvidenceRepository;
    use tokio_util::sync::CancellationToken;

    let outcome = detect(&broken(), &rule_set());
    assert!(
        !outcome.citations.is_empty(),
        "the run issued citations for the frames its findings rested on"
    );
    let evidence = EvidenceService::new(std::sync::Arc::new(MemoryEvidenceRepository::new()));
    let stored = evidence.record_run(&outcome, Some("task-baseline"));
    assert_eq!(
        stored,
        outcome.citations.len(),
        "every citation was recorded, none dropped"
    );
    // Walk one anomaly all the way back to a frame.
    let anomaly = outcome
        .anomalies
        .iter()
        .find(|candidate| !candidate.evidence.is_empty())
        .expect("a reported anomaly cites evidence");
    let finding = outcome
        .findings
        .iter()
        .find(|finding| anomaly.findings.contains(&finding.finding_id))
        .expect("the anomaly names findings that exist");
    let cited = finding
        .evidence
        .iter()
        .map(|reference| reference.packet_number())
        .collect::<Vec<_>>();
    let answer = evidence
        .read(
            &EvidenceRequest::new(anomaly.evidence[0].as_str().to_owned()),
            CancellationToken::new(),
        )
        .await
        .expect("the recorded evidence reads back");
    let reference = answer
        .packet_reference
        .expect("packet evidence names the frame it cites");
    assert_eq!(
        reference.capture_id, CAPTURE,
        "the evidence stays bound to the capture it was read from (§3.3)"
    );
    assert!(
        cited.contains(&reference.packet_number),
        "the frame {reference:?} is one of the frames {finding:?} cited",
    );
    assert_eq!(
        outcome.citation_of(&anomaly.evidence[0]).map(str::to_owned),
        Some(CAPTURE.to_string()),
        "the run's own citation index resolves the same id"
    );
    assert!(
        !answer.limitations.is_empty() || answer.detail.is_none(),
        "an answer that could not re-read the frame says why instead of showing nothing"
    );
}

// ---------------------------------------------------------------------------
// Counter-evidence (§16.5, §23 item 11)
// ---------------------------------------------------------------------------

/// The handshake segment observed again and never answered — the same scene
/// `broken()` stages for TCP-001 — optionally followed by the frame that showed
/// the connection complete. Whether the run saw the end of it is the only
/// difference, which is exactly what §16.5 asks to be recorded.
fn repeated_syn(completes: bool) -> Scenario {
    let mut syn = established();
    syn.phase = ConnectionPhase::SynObserved;
    syn.outcome = ConnectOutcome::SynUnanswered {
        elapsed_micros: Some(1_000_000),
        last_packet: Some(3),
    };
    syn.ended_at_micros = Some(micros(1, 0));
    syn.retransmissions = 1;
    let mut facts = vec![TcpBehaviourFact::Retransmitted {
        packet_number: 3,
        sequence: 0,
        bytes: 1,
        index: 1,
    }];
    if completes {
        facts.push(TcpBehaviourFact::ConnectionEstablished {
            packet_number: 9,
            duration_micros: Some(1_500_000),
            syn_packet: Some(1),
        });
    }
    Scenario::new().with_flow(5_001, syn, facts)
}

/// A query nothing answered inside the time the reading covered. `reached` is
/// how far that reading went, so a value under the configured 2000ms budget
/// leaves the transaction unfinished rather than timed out (§8.1).
fn query_shorter_than_the_budget(reached: i64) -> Scenario {
    let mut unanswered = dns(1, 0);
    unanswered.response_code = None;
    unanswered.response_packet = None;
    unanswered.state = ExchangeState::Pending;
    unanswered.quality = ExchangeQuality::Partial;
    unanswered.completed_at = None;
    unanswered.rtt_micros = None;
    let mut scenario = Scenario::new().with_dns(unanswered);
    scenario.reached = reached;
    scenario
}

/// §16.5, §17.4: the later sighting of the normal case is recorded beside the
/// finding, never in place of it. The finding is still there, still cited, the
/// record resolves through the run's own citation index, and the standing is
/// what moves.
#[test]
fn a_later_sighting_of_the_normal_case_is_kept_beside_the_finding_it_weighs_against() {
    let outcome = detect(&repeated_syn(true), &rule_set());
    let id = RuleId::new(RuleGroup::Tcp, 1).expect("valid id");
    let hits = findings_for(&outcome, &id);
    assert_eq!(
        hits.len(),
        1,
        "a recovery does not withdraw the observation (§16.5)"
    );
    let finding = hits[0];
    assert_eq!(finding.counter_evidence.len(), 1, "{finding:?}");
    let record = &finding.counter_evidence[0];
    assert!(
        record.description.contains("frame 9"),
        "the record says what was seen: {record:?}"
    );
    assert_eq!(
        record.reference.as_ref().map(|one| one.packet_number()),
        Some(9),
        "and points at the frame that showed it"
    );
    let anomaly = outcome
        .anomalies
        .iter()
        .find(|candidate| candidate.anomaly_type == AnomalyType::TcpRetransmission)
        .expect("the retransmitted SYN is still reported");
    assert_eq!(anomaly.counter_evidence.len(), 1);
    assert_eq!(anomaly.findings.len(), 1, "the finding stays listed");
    let issued = anomaly.counter_evidence[0]
        .evidence_id
        .as_ref()
        .expect("the run issues the id while citing (§16.5)");
    assert_eq!(
        outcome.citation_of(issued),
        Some(CAPTURE),
        "the weakening claim resolves through the same citation index"
    );
    let citation = outcome
        .citations
        .iter()
        .find(|candidate| &candidate.evidence_id == issued)
        .expect("the id the record carries is one the run issued");
    assert_eq!(
        citation.reference.capture_id(),
        CAPTURE,
        "under the same capture the finding cites"
    );
    assert_eq!(
        citation.reference.packet_number(),
        9,
        "and it points at the frame the recovery was read from, not at a copy of the SYN"
    );
    assert_eq!(
        anomaly.lifecycle_state,
        AnomalyLifecycleState::Resolved,
        "a recovery backed by a record is what resolves the standing (§17.4)"
    );
}

/// The other half of the pair: nothing saw the end of the phenomenon, so the
/// run records no recovery and the anomaly keeps the standing the evidence of
/// the phenomenon alone supports.
#[test]
fn a_phenomenon_nobody_saw_the_end_of_records_no_recovery() {
    let outcome = detect(&repeated_syn(false), &rule_set());
    let id = RuleId::new(RuleGroup::Tcp, 1).expect("valid id");
    let finding = findings_for(&outcome, &id)
        .into_iter()
        .next()
        .expect("the repeats are still a finding");
    assert!(
        finding.counter_evidence.is_empty(),
        "a claim with no record behind it is not stated as a recovery: {finding:?}"
    );
    let anomaly = outcome
        .anomalies
        .iter()
        .find(|candidate| candidate.anomaly_type == AnomalyType::TcpRetransmission)
        .expect("the anomaly");
    assert!(anomaly.counter_evidence.is_empty());
    assert_eq!(anomaly.lifecycle_state, AnomalyLifecycleState::Detected);
}

/// §16.5 with §8.1: a silence cut short by the end of the records is weighed
/// against, and the weighing leaves the finding, its type and its severity
/// exactly as they were.
#[test]
fn a_silence_cut_short_by_the_end_of_the_records_is_weighed_against() {
    let set = rule_set();
    let outcome = detect(&query_shorter_than_the_budget(1), &set);
    let id = RuleId::new(RuleGroup::Dns, 1).expect("valid id");
    let finding = findings_for(&outcome, &id)
        .into_iter()
        .next()
        .expect("the unfinished transaction is reported");
    assert_eq!(finding.quality, FindingQuality::Partial);
    assert_eq!(finding.counter_evidence.len(), 1, "{finding:?}");
    let record = &finding.counter_evidence[0];
    assert_eq!(record.impact.as_str(), "capture_gap_in_window");
    assert!(
        record.description.contains("DNS_TIMEOUT"),
        "the record names the conclusion it weighs against: {record:?}"
    );
    assert!(
        !record.is_traceable() && record.evidence_id.is_none(),
        "a statement about the whole reading cites no frame and gets no id"
    );
    let anomaly = outcome
        .anomalies
        .iter()
        .find(|candidate| candidate.anomaly_type == AnomalyType::DnsTimeout)
        .expect("the anomaly is still reported");
    assert_eq!(anomaly.severity, Severity::High);
    assert!(
        anomaly
            .confidence
            .factors()
            .contains(&ConfidenceFactor::MissingPackets),
        "the doubt is stated as a factor, not hidden: {:?}",
        anomaly.confidence
    );
    // The same query the reading followed past the budget is timed out on the
    // evidence and records no gap: the §16.5 pair of this scenario.
    let measured = detect(&query_shorter_than_the_budget(10), &set);
    let completed = findings_for(&measured, &id)
        .into_iter()
        .next()
        .expect("the timeout is still a finding");
    assert!(
        completed.counter_evidence.is_empty(),
        "the budget was reached, so nothing was cut short: {completed:?}"
    );
}

/// §16.5 read with SD-011: the frame a recovery cites is re-readable through
/// the evidence repository under the id the record carries.
#[tokio::test]
async fn a_recorded_recovery_reads_back_through_the_evidence_repository() {
    use pcap_application::EvidenceService;
    use pcap_contracts::EvidenceRequest;
    use pcap_infrastructure::MemoryEvidenceRepository;
    use tokio_util::sync::CancellationToken;

    let outcome = detect(&repeated_syn(true), &rule_set());
    let evidence = EvidenceService::new(std::sync::Arc::new(MemoryEvidenceRepository::new()));
    assert_eq!(
        evidence.record_run(&outcome, Some("task-recovery")),
        outcome.citations.len(),
        "the run's citations, including the ones counter-evidence shares, are all recorded"
    );
    let anomaly = outcome
        .anomalies
        .iter()
        .find(|candidate| candidate.anomaly_type == AnomalyType::TcpRetransmission)
        .expect("the anomaly");
    let id = anomaly.counter_evidence[0]
        .evidence_id
        .as_ref()
        .expect("the record carries an id");
    let answer = evidence
        .read(
            &EvidenceRequest::new(id.as_str().to_owned()),
            CancellationToken::new(),
        )
        .await
        .expect("the recorded frame reads back");
    assert_eq!(
        answer
            .packet_reference
            .map(|reference| reference.packet_number),
        Some(9),
        "the weakening claim points at the frame that showed the handshake complete"
    );
}

// ---------------------------------------------------------------------------
// Determinism (§19.2)
// ---------------------------------------------------------------------------

/// §19.2: the same facts, the same resolved rule set and the same configuration
/// produce the same report. The projection covers the verdict, the identity it
/// is stamped with, both axes of judgement, the evidence ids, the records
/// weighing against them and the limits the run stated, so a drift anywhere in
/// the pipeline shows up here.
#[test]
fn the_same_facts_and_the_same_configuration_produce_the_same_report() {
    let scenario = broken();
    let first = detect(&scenario, &rule_set());
    let second = detect(&scenario, &rule_set());
    assert_eq!(fingerprint(&first), fingerprint(&second));
    assert_eq!(
        first.summary.rule_set_version, second.summary.rule_set_version,
        "the rule set version the two runs judged under is the same string"
    );
    assert_eq!(first.rule_versions, second.rule_versions);
    assert_eq!(first.summary, second.summary);
    assert_eq!(first.coverage, second.coverage);
    assert_eq!(first.limitations, second.limitations);
}

/// §19.2 over the scenario that shows every phenomenon *and* is cut short: the
/// §16.5 records, the ids issued for them and the standings they move are part
/// of the report a replay has to reproduce, not side effects outside it.
#[test]
fn a_cut_short_observation_replays_the_records_it_weighed_and_the_standings_it_moved() {
    let set = rule_set();
    let first = detect(&query_shorter_than_the_budget(1), &set);
    let second = detect(&query_shorter_than_the_budget(1), &set);
    assert_eq!(fingerprint(&first), fingerprint(&second));
    assert_eq!(
        fingerprint(&first)
            .iter()
            .filter(|line| line.starts_with("counter "))
            .count(),
        1,
        "the projection actually covers the §16.5 records: {:?}",
        fingerprint(&first)
    );
    let recovered = detect(&repeated_syn(true), &set);
    assert_eq!(
        recovered
            .anomalies
            .iter()
            .filter(|anomaly| anomaly.lifecycle_state == AnomalyLifecycleState::Resolved)
            .count(),
        1
    );
    assert!(fingerprint(&recovered)
        .iter()
        .any(|line| { line.starts_with("counter ") && line.contains("recovery_observed_later") }));
}

/// A report projected onto the fields a replay has to reproduce. Ordered by
/// construction, so a reordering in the pipeline is a change of behaviour.
fn fingerprint(outcome: &DetectionOutcome) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for anomaly in &outcome.anomalies {
        lines.push(format!(
            "anomaly {} {} {} {} {} {}",
            anomaly.anomaly_id,
            anomaly.anomaly_type.as_str(),
            anomaly.severity.as_str(),
            anomaly.confidence.score(),
            anomaly.lifecycle_state.as_str(),
            anomaly
                .evidence
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect::<Vec<_>>()
                .join("+")
        ));
        // §16.5's records are part of the report a replay has to reproduce:
        // what weighed against the conclusion, the id it cites through and the
        // statement itself, all in the order the run folded them.
        for record in &anomaly.counter_evidence {
            lines.push(format!(
                "counter {} {} {}",
                record.impact.as_str(),
                record
                    .evidence_id
                    .as_ref()
                    .map_or("-", |id| id.as_str())
                    .to_owned(),
                record.description
            ));
        }
    }
    for finding in &outcome.findings {
        lines.push(format!(
            "finding {} {} {} {} {}",
            finding.rule_id.as_str(),
            finding.finding_id,
            finding.quality.as_str(),
            finding.confidence.score(),
            finding
                .evidence
                .iter()
                .map(|reference| reference.packet_number().to_string())
                .collect::<Vec<_>>()
                .join("+")
        ));
        for record in &finding.counter_evidence {
            lines.push(format!(
                "finding counter {} {} {}",
                record.impact.as_str(),
                record
                    .reference
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |one| one.packet_number().to_string()),
                record.description
            ));
        }
    }
    for row in &outcome.coverage.rules {
        lines.push(format!(
            "coverage {} {} {}",
            row.rule_id.as_str(),
            row.version,
            row.status.as_str()
        ));
    }
    for limitation in &outcome.limitations {
        lines.push(format!("limitation {limitation}"));
    }
    lines
}

/// §12.6: turning one rule off in configuration is a coverage statement, not a
/// missing anomaly. The report keeps listing 31 rules and says which did not
/// run, so a narrowed run never reads as a clean one.
#[test]
fn disabling_a_rule_is_reported_and_never_counted_as_clean() {
    let mut config = tuned();
    config.rules.insert(
        "PCAP-RULE-TCP-007".to_string(),
        RuleTuning {
            enabled: false,
            ..RuleTuning::default()
        },
    );
    let rules = RuleRegistry::builtin().resolve(&config).expect("resolves");
    let outcome = detect(&broken(), &rules);
    let id = RuleId::new(RuleGroup::Tcp, 7).expect("valid id");
    assert!(
        findings_for(&outcome, &id).is_empty(),
        "a disabled rule judges nothing"
    );
    assert_eq!(
        outcome.coverage.total_rules(),
        31,
        "the disabled rule is still accounted for (§18.3)"
    );
    assert_eq!(outcome.summary.rules_executed, 30);
    let row = coverage_for(&outcome, &id);
    assert_eq!(
        row.status,
        pcap_application::RuleStatus::NotExecuted(pcap_application::SkipReason::Disabled),
        "the coverage row names the reason (§18.2)"
    );
    assert!(
        !outcome.is_clean(),
        "the run still reported other anomalies"
    );
}

/// §19.1 with §22.1's ADE-UT-006 and ADE-UT-007: the table may be walked by as
/// many workers as the policy allows, and the report cannot tell. Everything a
/// reader judges by is identical; only the recorded bound differs.
#[test]
fn the_report_is_the_same_whether_one_worker_or_sixteen_walk_the_table() {
    let scenario = broken();
    let alone = {
        let mut config = tuned();
        config.resource.max_concurrent_rules = Some(1);
        detect(&scenario, &rule_set_with(config))
    };
    let crowded = {
        let mut config = tuned();
        config.resource.max_concurrent_rules = Some(16);
        detect(&scenario, &rule_set_with(config))
    };
    assert!(alone.findings.len() > 1, "the scenario has work to split");
    assert_eq!(
        fingerprint(&alone),
        fingerprint(&crowded),
        "the verdicts, ids, evidence and stated limits are one report"
    );
    assert_eq!(alone.relations, crowded.relations);
    assert_eq!(alone.coverage, crowded.coverage);
    assert_eq!(
        alone.settings.resource.max_concurrent_rules, 1,
        "the snapshot records the bound the run actually used"
    );
    assert_eq!(crowded.settings.resource.max_concurrent_rules, 16);
}

/// §19.3: a bound that bites produces a limited report that says it is limited.
/// The findings the bound declined to hold are counted, and the rules that
/// detected them keep saying so in coverage (§18.2's red line applies to the
/// engine's own limits as much as to its inputs).
#[test]
fn a_pending_bound_that_bites_is_stated_rather_than_silently_applied() {
    let mut config = tuned();
    config.resource.max_pending_findings = Some(1);
    let outcome = detect(&broken(), &rule_set_with(config));
    assert_eq!(
        outcome.findings.len(),
        1,
        "the bound is what stopped the list, not the capture"
    );
    assert!(
        outcome.limitations.iter().any(|line| {
            line.contains("past the bound of 1 collected findings")
                && line.contains("the coverage rows still report the rules that detected them")
        }),
        "{:?}",
        outcome.limitations
    );
    assert!(
        outcome.coverage.detected() > 1,
        "the rules that detected still report it, so the run is not read as clean"
    );
    assert!(!outcome.is_clean());
    // A bound wide enough to hold the whole report changes nothing about it.
    let open = detect(&broken(), &rule_set());
    assert!(open.findings.len() > outcome.findings.len());
    assert!(
        !open
            .limitations
            .iter()
            .any(|line| line.contains("collected findings")),
        "an unhit bound is not stated"
    );
}

/// §19.1's per-entity bound limits what an anomaly *carries*, never what the
/// rules concluded from the group: the verdict, the citations and the standing
/// are computed over every finding, and the ones left off the list are counted
/// in the run's statements.
#[test]
fn a_findings_bound_narrows_what_an_anomaly_carries_not_what_it_concludes() {
    let scenario = broken();
    let open = detect(&scenario, &rule_set());
    let mut config = tuned();
    config.resource.max_findings_per_entity = Some(1);
    let capped = detect(&scenario, &rule_set_with(config));
    assert_eq!(open.anomalies.len(), capped.anomalies.len());
    assert!(
        open.anomalies.iter().any(|a| a.findings.len() > 1),
        "the scenario has a group for the bound to bite"
    );
    assert!(
        capped
            .limitations
            .iter()
            .any(|line| line
                .contains("folded into an anomaly past the bound of 1 listed per object")),
        "{:?}",
        capped.limitations
    );
    for listed in &capped.anomalies {
        let before = open
            .anomalies
            .iter()
            .find(|anomaly| anomaly.anomaly_id == listed.anomaly_id)
            .expect("the same groups get the same ids");
        assert_eq!(
            before.severity, listed.severity,
            "a bound cannot move a verdict"
        );
        assert_eq!(before.confidence, listed.confidence);
        assert_eq!(before.anomaly_type, listed.anomaly_type);
        assert_eq!(before.lifecycle_state, listed.lifecycle_state);
        assert_eq!(before.evidence, listed.evidence);
        assert_eq!(before.affected_entities, listed.affected_entities);
        assert!(listed.findings.len() <= 1);
        assert!(before.findings.starts_with(&listed.findings));
    }
}

/// §23.4: a finding carries its rule version, and the run records the
/// configuration snapshot those versions belong to, so a conclusion can be
/// replayed from the finding plus the settings that made it.
#[test]
fn every_finding_resolves_to_the_configuration_it_was_judged_under() {
    let outcome = detect(&broken(), &rule_set());
    assert!(
        !outcome.findings.is_empty(),
        "the scenario judges something"
    );
    assert_eq!(outcome.settings.rule_count(), 31);
    assert_eq!(
        outcome.settings.enabled_count(),
        31,
        "the baseline enables the whole table"
    );
    assert_eq!(
        outcome.settings.rule_set_version, outcome.summary.rule_set_version,
        "the summary's replayable version and the snapshot's are one string"
    );
    for finding in &outcome.findings {
        let row = outcome
            .setting_of(&finding.rule_id)
            .expect("every finding's rule is in the snapshot");
        assert_eq!(row.version, finding.rule_version.to_string());
        assert!(
            row.enabled,
            "{} judged without the configuration enabling it",
            finding.rule_id
        );
        assert!(!row.severity.is_empty());
    }
}

/// The bound a disabled rule's row records is the configuration's, and the
/// snapshot still names all 31 rules (§18.3's accounting, §23.4's snapshot).
#[test]
fn a_disabled_rule_is_still_a_row_of_the_snapshot() {
    let mut config = tuned();
    config.rules.insert(
        "PCAP-RULE-TCP-007".to_string(),
        RuleTuning {
            enabled: false,
            ..RuleTuning::default()
        },
    );
    let outcome = detect(&broken(), &rule_set_with(config));
    assert_eq!(outcome.settings.rule_count(), 31);
    assert_eq!(outcome.settings.enabled_count(), 30);
    let row = outcome
        .setting_of(&RuleId::new(RuleGroup::Tcp, 7).expect("valid id"))
        .expect("a disabled rule keeps its row");
    assert!(!row.enabled);
}
