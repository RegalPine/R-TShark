//! Expected-diagnosis outcomes over the finished detection (PCAP-PLAN-001
//! §4-A4.12, PCAP-SD-006 §13, M4 判据). The diagnosis judges the facts a
//! finished detection produced, so the scenarios here reuse the A3 baseline's
//! input shape: the A1/A2 fact types a run hands the detector, judged by the
//! same built-in rule set, then handed to the six-layer pipeline as the
//! snapshot the ports speak.
//!
//! Every scenario asserts the four things M4 demands of a diagnosis:
//! - **hypotheses**: the templates the anomalies armed, named by id;
//! - **evidence**: the support and the counter-evidence a selected hypothesis
//!   rests on, resolvable through the run's citation index;
//! - **limitations**: what the capture could not show, stated as a kind;
//! - **a conclusion**: CONFIRMED or STRONGLY_SUPPORTED where the evidence
//!   reaches, INDETERMINATE with its reason where it does not (R-08's forced
//!   path — never silence, never a guess).
//!
//! One property rides over every scenario: every evidence identifier a
//! conclusion names resolves through the run's own citation index (§16.1), so
//! a reader can walk from any claim back to the frames it rests on.
use pcap_application::diagnosis::SnapshotFacts;
use pcap_application::{
    analyse_anomalies, DetectionOutcome, DetectionRequest, DiagnosisOutcome, DiagnosticRequest,
    DiagnosticService, ExchangeAnalysisOutcome, FlowFactBook,
};
use pcap_domain::{
    AnalysisResult, AnalysisScope, AnomalyType, CaptureMetadata, CaptureQualityAssessment,
    ConfidenceLevel, ConnectOutcome, ConnectionPhase, DnsCorrelationKey, DnsExchange,
    DnsRetryClassification, Endpoint, ExchangeId, ExchangeQuality, ExchangeState, FlowKey,
    FlowLifecycleState, FlowTerminationReason, HttpExchange, ObservationDirectionality,
    ObservationWindow, PacketCount, PacketTimestamp, RttStatistics, TcpBehaviourFact,
    TerminationReason, TimeBucketWidth, TlsCompletionConfidence, TlsExchange, TlsHandshakeState,
    TlsVisibilityLevel, TransportFlowState, TransportFlowSummary,
};
use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
use pcap_infrastructure::flow_registry::{FlowRegistryLimits, FlowRegistryOutcome, FlowReport};
use pcap_infrastructure::{DetectionConfig, RuleRegistry, RuleSet, RuleTuning};
use pcap_ports::DiagnosticLimits;
use std::net::IpAddr;
use std::sync::Arc;

/// The capture id every scenario names, so a citation is comparable across
/// runs without carrying a real file path.
const CAPTURE: &str = "diagnosis-baseline.pcap";
/// The epoch the synthetic stamps hang off, the same base the committed samples
/// use (`synth::BASE_SECONDS`), so a reader recognises the numbers.
const BASE_SECONDS: i64 = 1_700_000_000;

// ---------------------------------------------------------------------------
// Stamps and keys
// ---------------------------------------------------------------------------

fn stamp(offset_seconds: i64) -> Option<PacketTimestamp> {
    Some(PacketTimestamp {
        seconds: BASE_SECONDS + offset_seconds,
        nanoseconds: 0,
    })
}

fn micros(offset_seconds: i64, micros: i64) -> i64 {
    (BASE_SECONDS + offset_seconds) * 1_000_000 + micros
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("a literal address")
}

/// The directional key one test conversation belongs to. Distinct source ports
/// keep the conversations apart, which is what the correlation needs to keep
/// two phenomena from folding into one fault event.
fn flow(source_port: u16) -> FlowKey {
    FlowKey::observed(
        Endpoint::network("10.0.0.1".to_string(), Some(source_port)),
        Endpoint::network("10.0.0.2".to_string(), Some(443)),
        "tcp",
    )
    .expect("distinct endpoints")
}

// ---------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------

/// A finished flow summary as the transport pipeline leaves a conversation
/// that completed normally. Every scenario starts from this and states the one
/// thing that went wrong, so a rule's finding can only come from that thing.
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
/// stays unset, and a rule that needs a value nobody chose reports
/// insufficient data instead of inventing one (§18.2).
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
    config.rules.insert(
        "PCAP-RULE-TCP-002".to_string(),
        RuleTuning {
            timeout_ms: Some(5_000),
            ..RuleTuning::default()
        },
    );
    config
}

fn rule_set() -> RuleSet {
    RuleRegistry::builtin()
        .resolve(&tuned())
        .expect("the baseline tuning resolves against the built-in table")
}

// ---------------------------------------------------------------------------
// Detection, then diagnosis
// ---------------------------------------------------------------------------

/// The facts one diagnosis run is judged on: the transport and exchange views
/// of one conversation pattern, plus the quality the reading itself had.
struct Scenario {
    flows: Vec<(FlowKey, TransportFlowSummary, Vec<TcpBehaviourFact>)>,
    dns: Vec<DnsExchange>,
    tls: Vec<TlsExchange>,
    http: Vec<HttpExchange>,
    quality: CaptureQualityAssessment,
    /// Whether the reading stopped before the capture ended.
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

/// Runs the detection pipeline over one scenario — the entry point the
/// `anomaly_detect` task body calls.
fn detect(scenario: &Scenario) -> (DetectionOutcome, ExchangeAnalysisOutcome) {
    let mut book = FlowFactBook::default();
    let mut reports: Vec<FlowReport> = Vec::with_capacity(scenario.flows.len());
    for (key, summary, facts) in &scenario.flows {
        book.observe(Some(key.clone()), facts.clone());
        reports.push(FlowReport {
            key: key.clone(),
            flow: pcap_domain::BidirectionalFlow::new(key),
            transport: Some(summary.clone()),
            lifecycle: FlowLifecycleState::Closed,
            termination: FlowTerminationReason::AllSessionsClosed,
        });
    }
    let transport = pcap_application::TransportAnalysisOutcome {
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
        udp: pcap_application::UdpAnalysisSummary {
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
    let detection = analyse_anomalies(
        &rule_set(),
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
    );
    (detection, exchanges)
}

/// Hands the finished detection to the six-layer pipeline as the snapshot the
/// ports speak: one immutable struct, four views, the same sharing pattern the
/// composition root uses.
fn diagnose(
    detection: &DetectionOutcome,
    exchanges: &ExchangeAnalysisOutcome,
    quality: &CaptureQualityAssessment,
) -> DiagnosisOutcome {
    let snapshot = Arc::new(
        SnapshotFacts::from_detection(detection)
            .with_capture_quality(Some(quality.clone()))
            .with_exchanges(Some(exchanges)),
    );
    let service = DiagnosticService::new(
        Arc::clone(&snapshot) as Arc<dyn pcap_ports::AnomalyFindingProvider>,
        Arc::clone(&snapshot) as Arc<dyn pcap_ports::EvidenceProvider>,
        Arc::new(BuiltinHypothesisRules),
        Arc::new(WeightedScoringPolicy::with_limits(DiagnosticLimits::spec())),
    );
    let metadata = CaptureMetadata::from_analysis(&AnalysisResult::new(
        AnalysisScope::new(CAPTURE),
        PacketCount(quality.packet_count),
        PacketCount(0),
        TerminationReason::Exhausted,
    ));
    service
        .run(DiagnosticRequest {
            capture_id: CAPTURE.to_owned(),
            capture_metadata: metadata,
        })
        .expect("the diagnosis runs over a well-formed snapshot")
}

/// The template a hypothesis names, when it was generated by one.
fn template_of(outcome: &DiagnosisOutcome, id: &str) -> Option<&'static str> {
    outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.id.as_str() == id)
        .and_then(|hypothesis| hypothesis.template_rule)
}

/// Every evidence identifier a conclusion or a hypothesis names resolves
/// through the run's own citation index (§16.1): the claim is walkable back to
/// its frames, which is what makes it a conclusion rather than a guess.
fn assert_every_claim_resolves(outcome: &DiagnosisOutcome) {
    assert!(
        !outcome.citations.is_empty(),
        "a run with conclusions cites the frames they rest on"
    );
    for (evidence_id, reference) in &outcome.citations {
        assert_eq!(
            reference.capture_id(),
            CAPTURE,
            "{evidence_id} stays bound to the capture it was read from"
        );
        assert!(
            reference.packet_number() > 0,
            "{evidence_id} names a frame a reader can open"
        );
    }
    let index: Vec<&str> = outcome
        .citations
        .iter()
        .map(|(evidence_id, _)| evidence_id.as_str())
        .collect();
    for finding in &outcome.findings {
        for evidence_id in finding
            .supporting_evidence
            .iter()
            .chain(&finding.contradicting_evidence)
        {
            assert!(
                index.contains(&evidence_id.as_str()),
                "finding {} names {} but the run never indexed it",
                finding.finding_id,
                evidence_id
            );
        }
    }
    for hypothesis in &outcome.hypotheses {
        for evidence_id in hypothesis
            .supporting_evidence
            .iter()
            .chain(&hypothesis.contradicting_evidence)
        {
            assert!(
                index.contains(&evidence_id.as_str()),
                "hypothesis {} names {} but the run never indexed it",
                hypothesis.id,
                evidence_id
            );
        }
    }
}

/// A selected hypothesis carries the support that earned its selection, in the
/// confidence band the verdict gave it.
fn assert_selected_with_support(outcome: &DiagnosisOutcome, template: &str) {
    let hypothesis = outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.template_rule == Some(template))
        .unwrap_or_else(|| panic!("{template} was armed by this scenario"));
    assert_eq!(
        hypothesis.status.as_str(),
        "SELECTED",
        "{template} won the competition on this evidence"
    );
    assert!(
        !hypothesis.supporting_evidence.is_empty(),
        "a selected hypothesis names what supports it"
    );
    assert!(
        matches!(
            hypothesis.confidence,
            ConfidenceLevel::Medium | ConfidenceLevel::High
        ),
        "selection rides a confidence the evidence earned, not a formula"
    );
    let primary = outcome
        .result
        .primary_finding
        .as_ref()
        .expect("a selected hypothesis resolves to a finding");
    assert!(
        matches!(
            primary.finding_type.as_str(),
            "CONFIRMED_WITHIN_CAPTURE" | "STRONGLY_SUPPORTED"
        ),
        "the conclusion says what kind of claim it is: {}",
        primary.finding_type
    );
    assert!(
        !primary.recommendations.is_empty(),
        "a conclusion proposes the verification its evidence supports (SD-007 §8.10)"
    );
}

// ---------------------------------------------------------------------------
// The six scenarios
// ---------------------------------------------------------------------------

/// TCP 连接失败：SYN 观测到、重传过、始终没有 SYN/ACK。HYP-TCP-001 被武装、
/// 赢得竞争、以命名证据的结论落地（HYP-TCP-001~004 的连接失败族）。
#[test]
fn tcp_connection_failure_selects_hyp_tcp_001_with_cited_support() {
    let mut syn = established();
    syn.phase = ConnectionPhase::SynObserved;
    syn.outcome = ConnectOutcome::SynUnanswered {
        elapsed_micros: Some(1_000_000),
        last_packet: Some(3),
    };
    syn.ended_at_micros = Some(micros(1, 0));
    // 只有未应答的握手一件事：重传的 SYN 与未应答的 SYN 同帧派生，会让
    // 两个模板共享同一份证据而被 §19.2 的独立性账本互相中性化——这不是
    // 这个场景要考的东西。
    let scenario = Scenario::new().with_flow(5_001, syn, Vec::new());
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::TcpHandshakeIncomplete),
        "the detection layer saw the unanswered handshake"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    // 假设：HYP-TCP-001 被武装并赢得竞争。
    assert_eq!(
        template_of(&outcome, "hyp-001"),
        Some("HYP-TCP-001"),
        "the unanswered handshake arms the connection-failure template"
    );
    assert_selected_with_support(&outcome, "HYP-TCP-001");
    // 结论与可回溯性。
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "FAULT_IDENTIFIED",
        "a selected, supported hypothesis identifies the fault"
    );
    assert_eq!(
        outcome.findings[0].fault_domain.as_str(),
        "NETWORK_PATH",
        "an unanswered handshake on a two-sided capture names the path"
    );
    assert_every_claim_resolves(&outcome);
}

/// DNS 解析失败：权威应答 SERVFAIL 与 REFUSED。HYP-DNS-002 被武装，结论落在
/// DNS 域，建议指向解析链路验证（HYP-DNS-001~002 的应答失败族）。
#[test]
fn dns_resolution_failure_selects_hyp_dns_002_in_the_dns_domain() {
    let scenario = Scenario::new().with_dns(dns(1, 2)).with_dns(dns(2, 5));
    let (detection, exchanges) = detect(&scenario);
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert_eq!(
        template_of(&outcome, "hyp-001"),
        Some("HYP-DNS-002"),
        "the authority's failure codes arm the resolver template"
    );
    assert_selected_with_support(&outcome, "HYP-DNS-002");
    let primary = outcome.result.primary_finding.as_ref().expect("conclusion");
    assert_eq!(primary.fault_domain.as_str(), "DNS");
    assert_every_claim_resolves(&outcome);
}

/// HTTP 请求没有可关联响应（REQ-006 §12.1-2）：HYP-HTTP-001 被武装，
/// 结论落在应用域，建议指向服务端验证（§12.1-7 的同族反向场景）。
#[test]
fn an_http_request_without_a_response_selects_hyp_http_001() {
    let mut waiting = http(1, 0);
    waiting.status_code = None;
    waiting.response_packet = None;
    waiting.state = ExchangeState::Pending;
    waiting.quality = ExchangeQuality::Partial;
    waiting.completed_at = None;
    waiting.duration_micros = None;
    let scenario = Scenario::new().with_http(waiting);
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::HttpRequestTimeout),
        "the detection layer saw the unanswered request"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);
    assert_eq!(
        template_of(&outcome, "hyp-001"),
        Some("HYP-HTTP-001"),
        "the unanswered request arms the request-without-response template"
    );
    assert_selected_with_support(&outcome, "HYP-HTTP-001");
    let primary = outcome.result.primary_finding.as_ref().expect("conclusion");
    assert_eq!(primary.fault_domain.as_str(), "APPLICATION");
    assert_every_claim_resolves(&outcome);
}

/// DNS NXDOMAIN（REQ-006 §12.1-3）：权威否定应答是协议事实，不是故障
/// 假设的材料（REQ-005 措辞红线：不评价意图）。诊断不造故障假设——
/// R-08 要求它说明它没有得出故障结论的理由，而不是沉默或硬套。
#[test]
fn an_authoritative_nxdomain_is_never_dressed_up_as_a_fault() {
    let scenario = Scenario::new().with_dns(dns(1, 3));
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::DnsNxDomain),
        "the detection layer reports the authoritative answer as a fact"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);
    assert!(
        outcome.hypotheses.is_empty(),
        "no template arms a fault hypothesis on a name-not-found answer"
    );
    assert_eq!(outcome.findings.len(), 1);
    assert_eq!(outcome.findings[0].finding_type.as_str(), "INDETERMINATE");
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "INDETERMINATE",
        "the diagnosis says what it cannot decide instead of inventing a fault"
    );
}

/// TLS 握手失败：告警终止了握手。HYP-TLS-001 被武装，结论落在 TLS 安全域
/// （§6.3 的 TLS 族）。
#[test]
fn tls_handshake_failure_selects_hyp_tls_001() {
    let mut alert = tls(1);
    alert.state = TlsHandshakeState::Alerted;
    alert.quality = ExchangeQuality::Complete;
    alert.completion_confidence = TlsCompletionConfidence::Confirmed;
    alert.alert_level = Some(2);
    alert.alert_description = Some(40);
    alert.completed_at = stamp(1);
    let scenario = Scenario::new().with_tls(alert);
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::TlsAlert),
        "the detection layer saw the alert that ended the handshake"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert_eq!(
        template_of(&outcome, "hyp-001"),
        Some("HYP-TLS-001"),
        "the alert arms the TLS template"
    );
    assert_selected_with_support(&outcome, "HYP-TLS-001");
    let primary = outcome.result.primary_finding.as_ref().expect("conclusion");
    assert_eq!(primary.fault_domain.as_str(), "TLS_SECURITY");
    assert_every_claim_resolves(&outcome);
}

/// HTTP 服务异常：请求得到了 5xx 应答。HYP-HTTP-002 被武装，结论落在应用域
/// （§6.3 的服务错误族）。
#[test]
fn http_server_error_selects_hyp_http_002_in_the_application_domain() {
    let scenario = Scenario::new().with_http(http(1, 500));
    let (detection, exchanges) = detect(&scenario);
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert_eq!(
        template_of(&outcome, "hyp-001"),
        Some("HYP-HTTP-002"),
        "the 5xx arms the server-error template"
    );
    assert_selected_with_support(&outcome, "HYP-HTTP-002");
    let primary = outcome.result.primary_finding.as_ref().expect("conclusion");
    assert_eq!(primary.fault_domain.as_str(), "APPLICATION");
    assert_every_claim_resolves(&outcome);
}

/// 性能异常：接收端窗口长期为零。HYP-TCP-003 被武装并得出结论；同一捕获中
/// 的高 RTT 观测无模板可检验，因此不产结论——观测被报告，不被编造。
#[test]
fn performance_degradation_selects_hyp_tcp_003_and_leaves_the_rest_observed() {
    let mut window = established();
    window.zero_window_runs = 1;
    window.zero_window_micros = 2_000_000;
    let mut rtt = established();
    rtt.rtt = RttStatistics {
        samples: 8,
        min_micros: Some(250_000),
        max_micros: Some(410_000),
        mean_micros: Some(300_000),
        ..RttStatistics::default()
    };
    let scenario = Scenario::new()
        .with_flow(
            5_001,
            window,
            vec![TcpBehaviourFact::ZeroWindow {
                packet_number: Some(13),
                consecutive: 2,
                duration_micros: Some(2_000_000),
            }],
        )
        .with_flow(5_002, rtt, Vec::new());
    let (detection, exchanges) = detect(&scenario);
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert_eq!(
        template_of(&outcome, "hyp-001"),
        Some("HYP-TCP-003"),
        "the persistent zero window arms the receiver-congestion template"
    );
    assert_selected_with_support(&outcome, "HYP-TCP-003");
    assert_every_claim_resolves(&outcome);
    // 无模板触发的观测不产结论，但也没有被吞掉：异常事实留在检测层，诊断
    // 如实说明它只解释了它有模板的那部分（§8.4）：没有任何假设被制造出来
    // 去填补模板的空白。
    assert!(
        outcome
            .hypotheses
            .iter()
            .all(|hypothesis| hypothesis.template_rule.is_some()),
        "no hypothesis is manufactured for a phenomenon no template watches"
    );
}

/// 捕获质量受限（R-08 强制路径）：截断的读取叠加未应答的握手。HYP-CAP-001
/// 质疑证据本身，结论降级为 INDETERMINATE 并说明原因——绝不假装看清了。
#[test]
fn a_truncated_reading_degrades_the_conclusion_to_indeterminate() {
    let mut syn = established();
    syn.phase = ConnectionPhase::SynObserved;
    syn.outcome = ConnectOutcome::SynUnanswered {
        elapsed_micros: Some(1_000_000),
        last_packet: Some(3),
    };
    syn.ended_at_micros = Some(micros(1, 0));
    let mut quality = clean_quality();
    quality.truncated_packets = 1;
    quality.directionality = ObservationDirectionality::Unidirectional;
    let scenario = Scenario::new()
        .with_flow(5_001, syn, Vec::new())
        .truncated_reading(quality.clone());
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::CaptureIncomplete),
        "the capture rule reports the truncation instead of passing over it"
    );
    let outcome = diagnose(&detection, &exchanges, &quality);

    // 假设：质量模板被武装，且它的域就是抓包本身。
    let quality_hypothesis = outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.template_rule == Some("HYP-CAP-001"))
        .expect("the capture-quality template questions the evidence itself");
    assert_eq!(quality_hypothesis.fault_domain.as_str(), "CAPTURE_QUALITY");
    // 结论：降级为 INDETERMINATE，带着原因与限制，而不是一个看似干净的判定。
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "INDETERMINATE",
        "evidence the capture cannot vouch for never yields a named fault (R-08)"
    );
    let primary = outcome
        .result
        .primary_finding
        .as_ref()
        .expect("the forced path still produces a finding");
    assert_eq!(primary.finding_type.as_str(), "INDETERMINATE");
    assert!(
        primary.indeterminate_reason.is_some(),
        "the INDETERMINATE finding states which of the nine reasons applies"
    );
    assert!(
        outcome
            .limitations
            .iter()
            .any(
                |limitation| limitation.kind.as_str() == "UNIDIRECTIONAL_ONLY"
                    || limitation.kind.as_str() == "PACKET_TRUNCATION"
            ),
        "the run states the capture limitation beside the degraded conclusion: {:?}",
        outcome.limitations
    );
    assert_every_claim_resolves(&outcome);
}

/// DNS 请求超时叠加单侧抓包（REQ-006 §12.1-4）：查询发出去了，响应始终未
/// 见，而捕获本身只保留单向流量——安静不能证明解析器没有应答（SD-014
/// §14.6），HYP-DNS-001 被武装但结论降级为 INDETERMINATE，原因指向单向
/// 边界，限制由结构化条目陈述。
#[test]
fn a_dns_timeout_on_a_one_way_capture_cannot_be_read_as_a_dead_server() {
    let mut waiting = dns(1, 0);
    waiting.state = ExchangeState::Incomplete;
    waiting.quality = ExchangeQuality::IncompleteCapture;
    waiting.response_code = None;
    waiting.response_packet = None;
    waiting.completed_at = None;
    waiting.rtt_micros = None;
    let mut scenario = Scenario::new().with_dns(waiting);
    scenario.quality.directionality = ObservationDirectionality::Unidirectional;
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::DnsTimeout),
        "the detection layer saw the unanswered query"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    // 假设：无响应模板被武装，但单向捕获的质量模板也同时在场。
    assert!(
        outcome
            .hypotheses
            .iter()
            .any(|hypothesis| hypothesis.template_rule == Some("HYP-DNS-001")),
        "the unanswered query arms the request-without-response template"
    );
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "INDETERMINATE",
        "a one-way capture cannot vouch for the missing answer (R-08)"
    );
    let conclusion = outcome
        .findings
        .first()
        .expect("an armed hypothesis still produces a stated outcome");
    assert_eq!(
        conclusion
            .indeterminate_reason
            .map(|reason| reason.as_str()),
        Some("unidirectional_capture"),
        "the reason names the direction boundary, not a dead resolver"
    );
    assert!(
        outcome
            .limitations
            .iter()
            .any(|limitation| limitation.kind.as_str() == "UNIDIRECTIONAL_ONLY"),
        "the run states the one-sided limitation beside the degraded conclusion"
    );
    assert_every_claim_resolves(&outcome);
}

/// 握手成功后的持续重传叠加高时延（REQ-006 §12.1-6，SD-014 §14.5）：同一
/// 条会话上零窗持续、发送端填满通告窗口与重传并存，接收端拥塞模板以两份
/// 窗口证据胜出——重传被报告为观测，不被直接等同于链路丢包。
#[test]
fn persistent_retransmissions_over_a_slow_connection_select_the_window_cause() {
    let mut congested = established();
    congested.zero_window_runs = 1;
    congested.zero_window_micros = 2_000_000;
    congested.window_full_packets = 4;
    congested.rtt = RttStatistics {
        samples: 8,
        min_micros: Some(250_000),
        max_micros: Some(410_000),
        mean_micros: Some(300_000),
        ..RttStatistics::default()
    };
    let facts = vec![
        TcpBehaviourFact::ZeroWindow {
            packet_number: Some(13),
            consecutive: 2,
            duration_micros: Some(2_000_000),
        },
        TcpBehaviourFact::WindowFull {
            packet_number: 11,
            granted: 4_000,
            outstanding_bytes: 4_000,
        },
        TcpBehaviourFact::WindowFull {
            packet_number: 12,
            granted: 4_000,
            outstanding_bytes: 4_000,
        },
        TcpBehaviourFact::WindowFull {
            packet_number: 14,
            granted: 4_000,
            outstanding_bytes: 4_000,
        },
        TcpBehaviourFact::WindowFull {
            packet_number: 15,
            granted: 4_000,
            outstanding_bytes: 4_000,
        },
        TcpBehaviourFact::Retransmitted {
            packet_number: 5,
            sequence: 2_000,
            bytes: 1_000,
            index: 1,
        },
        TcpBehaviourFact::Retransmitted {
            packet_number: 7,
            sequence: 4_000,
            bytes: 1_000,
            index: 2,
        },
    ];
    let scenario = Scenario::new().with_flow(5_001, congested, facts);
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::TcpRetransmission),
        "the retransmissions are reported as observations"
    );
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::TcpZeroWindow),
        "the persistent zero window is reported beside them"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    // 选拔按模板找，不按候选序号：本场景有两个模板被武装，序号不承载语义。
    let winner = outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.template_rule == Some("HYP-TCP-003"))
        .expect("the zero-window evidence arms the receiver-congestion template");
    assert_eq!(
        outcome.result.hypothesis_ranking[0].hypothesis_id, winner.id,
        "the receiver-window evidence wins the competition on this combination"
    );
    assert_selected_with_support(&outcome, "HYP-TCP-003");
    // §14.5 的红线：重传只是被报告的观测，没有一个假设被制造出来把它直
    // 接命名为链路丢包。
    assert!(
        outcome
            .hypotheses
            .iter()
            .all(|hypothesis| hypothesis.template_rule.is_some()),
        "no hypothesis is manufactured to name retransmission as packet loss"
    );
    assert_every_claim_resolves(&outcome);
}

/// 会话中途开始的抓包（REQ-006 §12.1-8）：建立阶段不在捕获内，捕获层报
/// 出这个边界；会话内的性能观测没有模板看守，诊断交出 R-08 强制路径的
/// INDETERMINATE——原因路径 CaptureStartedAfterFault 与限制
/// CAPTURE_STARTED_MIDWAY 都说出结论停在观察起点，不沉默、不臆断。
#[test]
fn a_capture_started_midway_reports_the_boundary_its_verdict_stops_at() {
    let mut slow = established();
    slow.rtt = RttStatistics {
        samples: 8,
        min_micros: Some(250_000),
        max_micros: Some(410_000),
        mean_micros: Some(300_000),
        ..RttStatistics::default()
    };
    let mut scenario = Scenario::new().with_flow(5_001, slow, Vec::new());
    // 会话的握手发生在捕获开始之前：质量层如实报告这个边界。
    scenario.quality.mid_capture_start = Some(true);
    scenario.quality.syn_packets = 0;
    scenario.quality.syn_ack_packets = 0;
    let (detection, exchanges) = detect(&scenario);
    assert!(
        detection
            .findings
            .iter()
            .any(|finding| finding.anomaly_type == AnomalyType::CaptureIncomplete),
        "the capture layer names the boundary it began inside"
    );
    assert!(
        !detection.anomalies.is_empty(),
        "the session's own observations are on the table"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert!(
        outcome
            .hypotheses
            .iter()
            .any(|hypothesis| hypothesis.template_rule == Some("HYP-CAP-001")),
        "the capture-quality template questions the evidence itself"
    );
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "INDETERMINATE",
        "a setup the capture never saw cannot ground a named fault (R-08)"
    );
    let conclusion = outcome
        .findings
        .first()
        .expect("the forced path still produces a finding");
    assert_eq!(
        conclusion
            .indeterminate_reason
            .map(|reason| reason.as_str()),
        Some("capture_started_after_fault"),
        "the reason names the boundary the fault may sit behind"
    );
    assert!(
        outcome
            .limitations
            .iter()
            .any(|limitation| limitation.kind.as_str() == "CAPTURE_STARTED_MIDWAY"),
        "the run states the mid-capture limitation: {:?}",
        outcome.limitations
    );
}

// ---------------------------------------------------------------------------
// The INDETERMINATE specials
// ---------------------------------------------------------------------------

/// 空证据：没有任何现象的干净捕获不产假设、不产结论——没有东西被检验时，
/// 「无异常」只是一个被覆盖率背书的陈述，不是一个结论。
#[test]
fn a_clean_capture_claims_nothing_and_says_so() {
    let scenario = Scenario::new();
    let (detection, exchanges) = detect(&scenario);
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert!(
        outcome.hypotheses.is_empty(),
        "no anomaly, no template armed, no hypothesis manufactured"
    );
    assert!(outcome.findings.is_empty());
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "NO_ANOMALY_OBSERVED",
        "nothing observed is exactly that — never a claim the network is fine"
    );
    assert!(
        outcome.citations.is_empty(),
        "nothing was cited because nothing was claimed"
    );
}

/// 无模板触发的观测：检测报了异常，但没有假设族看守这个现象。诊断保持
/// ANOMALIES_IDENTIFIED——异常被承认，结论被拒绝编造（§8.4）。
#[test]
fn observed_anomalies_without_a_template_stay_unexplained_not_invented() {
    let mut rtt = established();
    rtt.rtt = RttStatistics {
        samples: 8,
        min_micros: Some(250_000),
        max_micros: Some(410_000),
        mean_micros: Some(300_000),
        ..RttStatistics::default()
    };
    let scenario = Scenario::new().with_flow(5_001, rtt, Vec::new());
    let (detection, exchanges) = detect(&scenario);
    assert!(
        !detection.anomalies.is_empty(),
        "the detection layer reported the phenomenon"
    );
    let outcome = diagnose(&detection, &exchanges, &scenario.quality);

    assert!(
        outcome.hypotheses.is_empty(),
        "no template watches this phenomenon, so none is armed"
    );
    // R-08：有异常却评不出来，必须说出为什么——一条 INDETERMINATE，理由
    // 指向假设不可区分，而不是静默或编造一个定位（§10.3）。
    assert_eq!(
        outcome.findings.len(),
        1,
        "an anomaly nobody watches is stated, not silenced"
    );
    let conclusion = &outcome.findings[0];
    assert_eq!(conclusion.finding_type.as_str(), "INDETERMINATE");
    assert_eq!(
        conclusion
            .indeterminate_reason
            .map(|reason| reason.as_str()),
        Some("hypotheses_indistinguishable")
    );
    assert_eq!(
        outcome.result.overall_status.as_str(),
        "INDETERMINATE",
        "the run acknowledges what it could not decide"
    );
    assert!(
        outcome.result.hypothesis_ranking.is_empty(),
        "nothing was ranked because nothing competed"
    );
}

impl Scenario {
    /// Overrides the reading quality with the given assessment, marking the
    /// observation window truncated (the quality a truncated reading reports).
    fn truncated_reading(mut self, quality: CaptureQualityAssessment) -> Self {
        self.quality = quality;
        self.truncated = true;
        self
    }
}
