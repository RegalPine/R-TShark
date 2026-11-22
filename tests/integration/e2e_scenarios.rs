//! End-to-end acceptance scenarios over whole sample files (PCAP-SD-014 §14,
//! PCAP-REQ-004 §2 TS-007, A6 批次 4).
//!
//! `diagnosis_expected.rs` judges hand-built facts, so its scenarios state the
//! one thing that went wrong and nothing else. This file closes the other end
//! of the ladder: whole committed (or synthesised, for the two REQ-006 §12.1
//! combos that stay unmanifested by design) files go through the same three
//! pipelines the shipped server runs — `analyse_transport`,
//! `analyse_exchanges`, `analyse_anomalies` under `config/default.toml` — and
//! the finished detection is handed to `DiagnosticService` the way the
//! `troubleshooting_analyze` task body does. The assertion is the whole chain,
//! not a stand-in for it.
//!
//! Two properties are checked:
//! - **TS-007's seven segments**: completeness, protocol identification,
//!   detection, Flow/Session correlation, hypotheses, evidence, and the report
//!   each leave an artifact a reader can point at, in one run over the
//!   mixed-protocol sample.
//! - **§14's six scenario expectations, one test each**: what the report may
//!   claim is bounded by what the capture shows — a one-sided capture never
//!   asserts the peer stayed silent, an NXDOMAIN is a name-resolution result
//!   and not a network verdict, a TLS alert is an observed record and not a
//!   certificate verdict, and a 5xx is an observed server answer and not a
//!   network fault.
//!
//! Every claim the diagnosis makes resolves through the run's own citation
//! index (§16.1); the walk is shared, so a scenario cannot pass on an
//! untraceable conclusion.
use pcap_application::diagnosis::SnapshotFacts;
use pcap_application::{
    analyse_anomalies, analyse_exchanges, analyse_transport, DetectionOutcome, DetectionRequest,
    DiagnosisOutcome, DiagnosticRequest, DiagnosticService, ExchangeAnalysisOutcome,
    ExchangeConfig, TransportAnalysisConfig, TransportAnalysisOutcome,
};
use pcap_domain::{
    AnalysisResult, AnalysisScope, CaptureMetadata, ConnectionPhase, DiagnosticLimitationKind,
    ExchangeQuality, ExchangeState, ObservationDirectionality, ObservationWindow, PacketCount,
    PacketTimestamp, RootCauseCategory, TerminationReason, TimeBucketWidth,
};
use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
use pcap_infrastructure::{flow_registry::FlowRegistryLimits, AppConfig, RuleRegistry};
use pcap_ports::DiagnosticLimits;
use std::collections::BTreeSet;
use std::sync::Arc;

// The samples this target decodes are the ones `synth.rs` writes, and the
// decoder is the shared chain in `capture_reader.rs`, included once here.
#[allow(unused_imports)]
use crate::synth;
#[path = "capture_reader.rs"]
mod capture_reader;
use capture_reader::*;

/// The factory configuration, resolved once per run. Reading the shipped file
/// rather than restating thresholds is the point: an acceptance scenario is
/// judged under the product's default tuning.
const CONFIG: &str = "config/default.toml";

/// The capture id the two synthesised REQ-006 §12.1 combos are analysed under.
const SCENARIO_RETRANS: &str = "req-006-scenario-retrans-high-rtt";
const SCENARIO_ONE_WAY: &str = "req-006-scenario-dns-one-way";

// ---------------------------------------------------------------------------
// One run of the whole chain
// ---------------------------------------------------------------------------

/// Everything one full run produced — the shape `troubleshooting_analyze`
/// hands back, one field per pipeline segment.
struct Run {
    file: String,
    observations: usize,
    transport: TransportAnalysisOutcome,
    exchanges: ExchangeAnalysisOutcome,
    detection: DetectionOutcome,
    diagnosis: DiagnosisOutcome,
}

/// Runs A1, A2, A3 and the diagnosis over `bytes` named `file`.
async fn analyse_bytes(file: &str, bytes: &[u8]) -> Run {
    let container = read_container(bytes);
    let records = decode(&container.records);
    let observations = records.len();

    let transport = analyse_transport(
        stream_of(records.clone()),
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits::default(),
            udp_policy: pcap_domain::UdpSessionPolicy::default(),
        },
    )
    .await;
    let exchanges = analyse_exchanges(stream_of(records), &ExchangeConfig::default()).await;

    let config = AppConfig::from_file(&workspace_root().join(CONFIG))
        .unwrap_or_else(|failure| panic!("the shipped {CONFIG} must parse: {failure}"));
    let rules = RuleRegistry::builtin()
        .resolve(&config.detection)
        .unwrap_or_else(|failure| {
            panic!("the shipped `[detection]` block must resolve: {failure}")
        });

    // The reach of the reading: the last stamp the file carried, and whether
    // the container stopped inside a record (§8.1 keeps those two statements
    // apart from a peer that never answered).
    let last_seen = container.records.last().map(|record| PacketTimestamp {
        seconds: i64::from(record.seconds),
        nanoseconds: record.micros * 1_000,
    });
    let analysis = AnalysisResult::new(
        AnalysisScope::new(file),
        PacketCount(u64::try_from(observations).expect("a bounded count")),
        PacketCount(0),
        TerminationReason::Exhausted,
    );
    let detection = analyse_anomalies(
        &rules,
        file,
        Some(&transport),
        Some(&exchanges),
        ObservationWindow::new(last_seen, container.truncated),
        &DetectionRequest::new(file),
        TimeBucketWidth::seconds(1),
        analysis,
    );

    // The diagnosis judges the finished detection, the capture quality the
    // transport pipeline measured, and the exchanges behind the anomalies.
    let snapshot = Arc::new(
        SnapshotFacts::from_detection(&detection)
            .with_capture_quality(Some(transport.quality.clone()))
            .with_exchanges(Some(&exchanges)),
    );
    let service = DiagnosticService::new(
        Arc::clone(&snapshot) as Arc<dyn pcap_ports::AnomalyFindingProvider>,
        Arc::clone(&snapshot) as Arc<dyn pcap_ports::EvidenceProvider>,
        Arc::new(BuiltinHypothesisRules),
        Arc::new(WeightedScoringPolicy::with_limits(DiagnosticLimits::spec())),
    );
    let diagnosis = service
        .run(DiagnosticRequest {
            capture_id: file.to_owned(),
            capture_metadata: CaptureMetadata::from_analysis(&AnalysisResult::new(
                AnalysisScope::new(file),
                PacketCount(u64::try_from(observations).expect("a bounded count")),
                PacketCount(0),
                TerminationReason::Exhausted,
            )),
        })
        .expect("the diagnosis runs over a well-formed snapshot");

    Run {
        file: file.to_owned(),
        observations,
        transport,
        exchanges,
        detection,
        diagnosis,
    }
}

/// Runs the whole chain over one committed sample file.
async fn analyse(file: &str) -> Run {
    let path = synth::directory().join(file);
    let bytes =
        std::fs::read(&path).unwrap_or_else(|failure| panic!("read {}: {failure}", path.display()));
    analyse_bytes(file, &bytes).await
}

// ---------------------------------------------------------------------------
// Shared walks
// ---------------------------------------------------------------------------

/// Maintenance aid for SD-014 §14: prints what each run produced across every
/// segment, so a scenario can be checked against the bytes instead of the
/// test's word. Silent unless asked for, so a normal run stays silent.
fn dump(run: &Run) {
    if std::env::var("R_TSHARK_DUMP_E2E").is_err() {
        return;
    }
    println!("== {} ({} observations)", run.file, run.observations);
    println!("quality: {:?}", run.transport.quality);
    println!(
        "flows: {} udp pairs: {}",
        run.transport.flows.flows.len(),
        run.transport.udp.pairs
    );
    println!(
        "dns: {} tls: {} http: {} processed: {}",
        run.exchanges.dns.len(),
        run.exchanges.tls.len(),
        run.exchanges.http.len(),
        run.exchanges.processed
    );
    for anomaly in &run.detection.anomalies {
        println!(
            "anomaly: {} {} (evidence {})",
            anomaly.anomaly_id,
            anomaly.anomaly_type.as_str(),
            anomaly.evidence.len()
        );
    }
    for finding in &run.detection.findings {
        println!(
            "finding: {} {} {:?} frames {:?}",
            finding.rule_id,
            finding.anomaly_type.as_str(),
            finding.quality,
            finding
                .evidence
                .iter()
                .map(|reference| reference.packet_number())
                .collect::<Vec<_>>()
        );
    }
    println!("status: {}", run.diagnosis.result.overall_status.as_str());
    for hypothesis in &run.diagnosis.hypotheses {
        println!(
            "hyp: {} {:?} {} conf {:?} support {} counter {}",
            hypothesis.id.as_str(),
            hypothesis.template_rule,
            hypothesis.status.as_str(),
            hypothesis.confidence,
            hypothesis.supporting_evidence.len(),
            hypothesis.contradicting_evidence.len(),
        );
    }
    for finding in &run.diagnosis.findings {
        println!(
            "dffinding: {} {} domain {} reason {:?} cat {:?}",
            finding.finding_id,
            finding.finding_type.as_str(),
            finding.fault_domain.as_str(),
            finding
                .indeterminate_reason
                .as_ref()
                .map(|reason| reason.as_str()),
            finding.root_cause_category
        );
    }
    println!("citations: {}", run.diagnosis.citations.len());
    println!(
        "limitations: {:?}",
        run.diagnosis
            .limitations
            .iter()
            .map(|limitation| limitation.kind.as_str())
            .collect::<Vec<_>>()
    );
    println!("summary: {}", run.diagnosis.summary);
}

/// Every evidence identifier any claim names resolves through the run's own
/// citation index (§16.1): the claim is walkable back to its frames, which is
/// what makes it a conclusion rather than a guess. A run that reaches a
/// conclusion cites the frames it rests on; a run that reaches none stays
/// silent about frames instead of decorating an undecidable answer.
fn assert_claims_resolve(run: &Run) {
    let index: BTreeSet<&str> = run
        .diagnosis
        .citations
        .iter()
        .map(|(evidence_id, _)| evidence_id.as_str())
        .collect();
    for (evidence_id, reference) in &run.diagnosis.citations {
        assert_eq!(
            reference.capture_id(),
            run.file,
            "{evidence_id} stays bound to the capture it was read from"
        );
        assert!(
            reference.packet_number() > 0,
            "{evidence_id} names a frame a reader can open"
        );
    }
    for finding in &run.diagnosis.findings {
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
    for hypothesis in &run.diagnosis.hypotheses {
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
    let claims_conclusions = run.diagnosis.findings.iter().any(|finding| {
        !finding.supporting_evidence.is_empty() || !finding.contradicting_evidence.is_empty()
    });
    if claims_conclusions {
        assert!(
            !run.diagnosis.citations.is_empty(),
            "a run with conclusions cites the frames they rest on"
        );
    }
}

/// The anomaly types one run reported, sorted for a stable comparison.
fn reported(run: &Run) -> Vec<String> {
    let mut names: Vec<String> = run
        .detection
        .anomalies
        .iter()
        .map(|anomaly| anomaly.anomaly_type.as_str().to_owned())
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// TS-007: the whole chain over one mixed capture
// ---------------------------------------------------------------------------

#[tokio::test]
/// REQ-004 §2 TS-007 over the mixed-protocol sample: every segment of the
/// troubleshooting chain leaves its artifact in one run — the completeness
/// facts, the protocol and endpoint identification, the detection judgement,
/// the Flow/Session correlation, the hypothesis outcome, the evidence walk
/// and the report itself.
async fn ts_007_walks_the_whole_troubleshooting_chain_over_a_mixed_capture() {
    let run = analyse("mixed-protocol.pcap").await;
    dump(&run);

    // 检查捕获文件完整性：the quality facts the reading measured.
    let quality = &run.transport.quality;
    assert_eq!(
        quality.packet_count, 9,
        "the completeness statement counts every record the file holds"
    );
    assert_eq!(
        quality.truncated_packets, 0,
        "the mixed sample is complete on disk, and the run says so"
    );
    assert_eq!(
        quality.directionality,
        ObservationDirectionality::Bidirectional,
        "both handshake directions were recorded, so response-side claims are in scope"
    );

    // 识别主要协议和通信对象：two conversations of two kinds, named.
    assert_eq!(run.observations, 9);
    assert_eq!(
        run.transport.flows.flows.len(),
        2,
        "the transport layer names the two endpoints the conversations belong to"
    );
    assert_eq!(run.transport.udp.pairs, 1, "one UDP session pair");
    assert_eq!(run.exchanges.http.len(), 1);
    assert_eq!(run.exchanges.dns.len(), 1);
    assert_eq!(
        run.exchanges.http[0].status_code,
        Some(200),
        "the HTTP conversation is identified down to its response code"
    );
    assert_eq!(
        run.exchanges.dns[0].correlation_key.query_name.as_deref(),
        Some("example.com"),
        "the DNS conversation is identified down to the name it asked for"
    );

    // 运行基础异常检测：the whole frozen table judged the sample.
    assert_eq!(
        run.detection.coverage.rules.len(),
        31,
        "the detection segment runs every frozen rule, not a subset"
    );
    assert!(
        run.detection.anomalies.is_empty(),
        "the shipped tuning judges this mixed sample clean: {:?}",
        reported(&run)
    );

    // 关联异常与 Flow、Session：with no anomaly, the correlation the segment
    // states is the one it can prove — both exchanges joined and completed,
    // every record the file holds fed through the exchange layer.
    assert_eq!(
        run.exchanges.processed, 9,
        "the exchange layer processed every record the file holds"
    );
    assert_eq!(run.exchanges.http[0].state, ExchangeState::Completed);
    assert_eq!(run.exchanges.dns[0].state, ExchangeState::Completed);

    // 生成故障假设：no anomaly arms no template, and the honest outcome is
    // exactly that — with the six rules the shipped tuning cannot bound
    // (no PERF threshold, no alert description, no response end) named in
    // the summary, never a dressed-up clean bill of health (PCAP-SD-006
    // §13.2: nothing observed is never a claim that the network is fine).
    assert!(run.diagnosis.hypotheses.is_empty());
    assert!(run.diagnosis.findings.is_empty());
    assert_eq!(
        run.diagnosis.result.overall_status.as_str(),
        "PARTIAL_ANALYSIS",
        "rules the shipped tuning cannot bound keep the run honest about what it judged"
    );

    // 关联支持证据和反证：no conclusion, so no citation — the honest shape.
    assert!(run.diagnosis.citations.is_empty());

    // 生成排错报告：the report states the outcome and the rules that could
    // not be judged under the shipped tuning.
    assert!(
        !run.diagnosis.summary.is_empty(),
        "the report segment produces the summary the caller displays"
    );
    assert!(
        run.diagnosis.summary.contains("PARTIAL_ANALYSIS"),
        "the summary names the outcome: {}",
        run.diagnosis.summary
    );
    assert!(
        run.diagnosis
            .summary
            .contains("lacked the inputs a judgement needs"),
        "the rules the shipped tuning cannot bound are stated, never silent: {}",
        run.diagnosis.summary
    );
}

// ---------------------------------------------------------------------------
// SD-014 §14: the six acceptance scenarios
// ---------------------------------------------------------------------------

#[tokio::test]
/// §14.1 TCP 连接失败：SYN 观测到、重传过、始终没有 SYN/ACK。检测层识别
/// 重传与不完整握手，传输层把连接重建为不完整状态，报告为单点抓包陈述
/// 边界；证据到达处假设命名证据，够不着处由 INDETERMINATE 兜底。
async fn a_failed_handshake_states_the_boundary_a_one_sided_capture_cannot_cross() {
    let run = analyse("tcp-failed-handshake.pcap").await;
    dump(&run);

    // 识别 SYN 重传 + 重建不完整连接状态（manifest PCAP-TEST-027 promises
    // the anomaly names; the flow stays at the SYN phase).
    let names = reported(&run);
    assert!(
        names.contains(&"TCP_HANDSHAKE_INCOMPLETE".to_owned())
            && names.contains(&"TCP_RETRANSMISSION".to_owned())
            && names.contains(&"CAPTURE_INCOMPLETE".to_owned()),
        "the detection layer saw the unanswered handshake, the repeats and the one-sided read: {names:?}"
    );
    let flow = &run.transport.flows.flows[0];
    assert_eq!(
        flow.transport.as_ref().expect("a TCP flow").phase,
        ConnectionPhase::SynObserved,
        "the connection is rebuilt as what it was: a handshake that never completed"
    );

    // 生成多个可能故障假设：the handshake, the retransmission and the
    // capture-quality readings each arm their own candidate.
    assert!(
        run.diagnosis.hypotheses.len() >= 2,
        "a failed handshake is a fork, not a foregone conclusion: {} candidates",
        run.diagnosis.hypotheses.len()
    );

    // 引用对应 Packet + 可回溯：the claims walk back to frames.
    assert_claims_resolve(&run);

    // 明确单点抓包不能证明 SYN 是否到达目标：the report states the capture
    // boundary as a limitation, and the finding names the reason a reader can
    // act on.
    assert!(
        run.diagnosis
            .limitations
            .iter()
            .any(|limitation| limitation.kind == DiagnosticLimitationKind::UnidirectionalOnly),
        "the one-sided read is a stated limitation, never silence"
    );
}

#[tokio::test]
/// §14.2 DNS 名称解析失败：请求与响应匹配，NXDOMAIN 被识别为名称解析结果；
/// 报告不把它读成网络不可达的证据。
async fn nxdomain_is_reported_as_a_name_resolution_result_never_a_network_verdict() {
    let run = analyse("dns-nxdomain.pcap").await;
    dump(&run);

    // 匹配请求与响应 + 关联原始请求和响应 Packet + 输出查询域名及响应信息.
    assert_eq!(run.exchanges.dns.len(), 1);
    let exchange = &run.exchanges.dns[0];
    assert_eq!(exchange.query_packet, 1);
    assert_eq!(exchange.response_packet, Some(2));
    assert_eq!(
        exchange.correlation_key.query_name.as_deref(),
        Some("example.com")
    );
    assert_eq!(exchange.response_code, Some(3));
    assert_eq!(exchange.state, ExchangeState::Completed);
    assert!(exchange.rtt_micros.is_some(), "the round trip was measured");

    // 识别 NXDOMAIN（manifest PCAP-TEST-034 promises the name）.
    assert!(
        reported(&run).contains(&"DNS_NXDOMAIN".to_owned()),
        "the detection layer names the protocol fact: {:?}",
        reported(&run)
    );

    // 说明这是名称解析结果，而不是网络不可达的直接证据：the report states
    // the observation, and no finding claims a network-path fault — a 5xx-free
    // authoritative answer is not a reachability measurement.
    assert!(
        !run.diagnosis
            .findings
            .iter()
            .any(|finding| finding.fault_domain.as_str() == "NETWORK_PATH"),
        "no finding may turn a name answer into a path verdict"
    );
    for finding in &run.diagnosis.findings {
        assert!(
            matches!(finding.root_cause_category, RootCauseCategory::Unknown),
            "the report records the phenomenon; the root-cause slot stays honest: {finding:?}"
        );
    }
    assert_claims_resolve(&run);
}

#[tokio::test]
/// §14.3 TLS 握手失败：握手异常被识别，Alert 保持为可观察事实；观察层
/// 不携带 alert 描述，报告就不把 Alert 解释成证书错误。
async fn a_tls_alert_stays_an_observed_record_never_a_certificate_verdict() {
    let run = analyse("tls-alert.pcap").await;
    dump(&run);

    // 识别 TLS 握手异常（manifest PCAP-TEST-037 promises both names）.
    let names = reported(&run);
    assert!(
        names.contains(&"TLS_ALERT".to_owned())
            && names.contains(&"TLS_HANDSHAKE_INCOMPLETE".to_owned()),
        "the detection layer saw the alert and the unfinished handshake: {names:?}"
    );

    // 考虑 TLS 版本与加密握手可见性：the observation layer carries the
    // record types and no alert description — the report's claims stay inside
    // that visibility, so no certificate verdict is possible from these bytes.
    assert_eq!(run.exchanges.tls.len(), 1);
    let exchange = &run.exchanges.tls[0];
    assert_eq!(
        exchange.alert_level, None,
        "the observation layer did not carry the alert description, and the exchange says so"
    );
    assert_eq!(
        exchange.server_name.as_deref(),
        Some("example.com"),
        "the ClientHello's SNI is the part of the handshake that was visible"
    );

    // 区分可观察事实和推测原因：whatever the diagnosis concludes, it is a
    // hypothesis about the negotiation, never a certificate finding, and the
    // root-cause slot stays honest.
    for finding in &run.diagnosis.findings {
        assert!(
            matches!(finding.root_cause_category, RootCauseCategory::Unknown),
            "an alert is a record, not a root cause: {finding:?}"
        );
        assert!(
            finding.fault_domain.as_str() != "NETWORK_PATH",
            "a TLS alert must not be read as a network fault either"
        );
    }

    // 保留相关 Packet Evidence：the claims walk back to frames.
    assert_claims_resolve(&run);
}

#[tokio::test]
/// §14.4 HTTP 服务异常：请求与响应正确关联，5xx 被识别为服务端错误状态码，
/// 响应时间在条件满足时被计算；报告不把它认定为网络故障。
async fn a_5xx_is_an_observed_server_answer_never_a_network_fault() {
    let run = analyse("http-error.pcap").await;
    dump(&run);

    // 正确关联请求响应 + 计算请求响应时间（条件满足时）.
    assert_eq!(run.exchanges.http.len(), 1);
    let exchange = &run.exchanges.http[0];
    assert_eq!(exchange.request_packet, 4);
    assert_eq!(exchange.response_packet, Some(5));
    assert_eq!(exchange.status_code, Some(500));
    assert_eq!(exchange.state, ExchangeState::Completed);
    assert_eq!(
        exchange.duration_micros,
        Some(60_000),
        "the request/response round trip is computed from the stamps"
    );

    // 识别服务端错误状态码（manifest PCAP-TEST-041 promises the name）.
    assert!(
        reported(&run).contains(&"HTTP_SERVER_ERROR".to_owned()),
        "the detection layer names the status fact: {:?}",
        reported(&run)
    );

    // 说明 PCAP 能证明的只是观察到的 HTTP 响应 + 不直接认定为网络故障：
    // the hypothesis the evidence supports names the application side, and no
    // finding claims the network.
    assert!(
        !run.diagnosis
            .findings
            .iter()
            .any(|finding| finding.fault_domain.as_str() == "NETWORK_PATH"),
        "a 5xx answer the server produced is not a network fault"
    );
    for finding in &run.diagnosis.findings {
        assert!(
            matches!(finding.root_cause_category, RootCauseCategory::Unknown),
            "the report records the observed response; the root-cause slot stays honest: {finding:?}"
        );
    }
    assert_claims_resolve(&run);
}

#[tokio::test]
/// §14.5 网络性能异常：重传被识别，RTT 统计被计算，时间线可关联；报告
/// 说明指标范围，不把重传直接等同于链路丢包。
async fn retransmissions_over_a_slow_path_carry_their_statistics_and_their_bounds() {
    let bytes = synth::retrans_with_high_rtt();
    let run = analyse_bytes(SCENARIO_RETRANS, &bytes).await;
    dump(&run);

    // 计算统计指标：the transport layer measured the slow handshake the
    // bytes state — the round trip the SYN waited 300 ms for is in the
    // statistics, next to the fast in-band sample the later ACKs provide.
    let flow = &run.transport.flows.flows[0];
    let rtt = &flow.transport.as_ref().expect("a TCP flow").rtt;
    assert!(
        rtt.samples > 0 && rtt.max_micros.is_some_and(|max| max >= 300_000),
        "the RTT statistics cover the slow path the sample states: {rtt:?}"
    );

    // 识别性能异常：the retransmissions both directions carried.
    assert!(
        reported(&run).contains(&"TCP_RETRANSMISSION".to_owned()),
        "the detection layer saw the repeats over the slow path: {:?}",
        reported(&run)
    );

    // 关联时间线：the diagnosis orders what the run saw into citable events.
    assert!(
        !run.diagnosis.timeline_refs.is_empty(),
        "the timeline segment orders the run's observations"
    );

    // 评估多个可能故障域：the retransmission reading arms its candidate.
    assert!(
        run.diagnosis
            .hypotheses
            .iter()
            .any(|hypothesis| { hypothesis.template_rule == Some("HYP-TCP-002") }),
        "the retransmission template is on the table: {:?}",
        run.diagnosis
            .hypotheses
            .iter()
            .map(|hypothesis| hypothesis.template_rule)
            .collect::<Vec<_>>()
    );

    // 不将重传直接等同于链路丢包：the report records the phenomenon and
    // keeps the root-cause slot honest — loss is never asserted as fact.
    for finding in &run.diagnosis.findings {
        assert!(
            matches!(finding.root_cause_category, RootCauseCategory::Unknown),
            "retransmissions are an observation, not a loss measurement: {finding:?}"
        );
    }
    assert_claims_resolve(&run);
}

#[tokio::test]
/// §14.6 单向捕获：方向不完整被检测陈述，Session 与 Exchange 的完整性
/// 随之降低，报告禁止根据缺失的反向报文断言对端未响应，无法确定时返回
/// INDETERMINATE。
async fn a_one_way_capture_reports_what_it_saw_without_asserting_the_peer_silent() {
    let bytes = synth::dns_one_way();
    let run = analyse_bytes(SCENARIO_ONE_WAY, &bytes).await;
    dump(&run);

    // 检测捕获方向不完整：no TCP was observed, so the handshake-based
    // direction question is answered honestly — it cannot be assessed.
    assert_eq!(
        run.transport.quality.directionality,
        ObservationDirectionality::NotAssessable,
        "the capture carries no handshake evidence either way, and the run says so"
    );

    // 降低 Session 和 ProtocolExchange 的完整性：the unanswered transaction
    // ends the run as incomplete — never dressed up as a completed answer.
    assert_eq!(run.exchanges.dns.len(), 1);
    let exchange = &run.exchanges.dns[0];
    assert_eq!(exchange.response_packet, None);
    assert_eq!(exchange.state, ExchangeState::Incomplete);
    assert_eq!(
        exchange.quality,
        ExchangeQuality::IncompleteCapture,
        "the exchange layer marks what the capture could not show (SD-004 §10.4)"
    );

    // 识别超时观察 + 禁止断言对端未响应：the timeout is judged against the
    // capture's own incompleteness, so the reading carries counter-evidence —
    // the answer may exist outside the capture — instead of asserting that
    // the peer never answered.
    assert!(
        reported(&run).contains(&"DNS_TIMEOUT".to_owned()),
        "the detection layer states what it observed: {:?}",
        reported(&run)
    );

    // 在无法确定时返回 INDETERMINATE：an unanswered query judged against an
    // incomplete exchange cannot ground a localization, and R-08 says so out
    // loud instead of guessing.
    assert_eq!(
        run.diagnosis.result.overall_status.as_str(),
        "INDETERMINATE",
        "the capture cannot decide whether the server or the capture lost the answer"
    );
    assert_claims_resolve(&run);
}
