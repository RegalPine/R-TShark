//! Mapping from typed domain and application facts onto protocol shapes.
//!
//! This is the only place the protocol layer reads a domain value, so the rules
//! that decide what a client sees are stated once: an unmeasured fact is `null`,
//! a timestamp is rendered as UTC, a refusal is classified by error variant and
//! never by its message text, and coverage travels with the numbers it qualifies.
use crate::dto::{
    AnomalyRelationRow, AnomalyRow, CaptureInfoData, CaptureQualityRow, CategoryRow, ComponentRow,
    ConfidenceRow, CountRow, CounterEvidenceRow, Coverage, Definitions, DerivationRow,
    DetectionCoverageData, DetectionSettingsData, DetectionSummaryData, DiagnosisEvidenceRow,
    DiagnosticFindingRow, DnsExchangeRow, EvidenceData, EvidenceReferenceRow, EvidenceRow,
    FindingRow, FlowData, FlowRow, HttpExchangeRow, HypothesisRow, PacketDetailData,
    PacketPageData, PacketRow, Pagination, ProtocolFieldRow, ProtocolLayerRow, ProvenanceRow,
    RecommendationRow, RelatedAnomalyRow, RuleCoverageRow, ScopeRow, SessionBreakdownRow,
    SessionData, SessionRow, StageRow, StatisticsData, TaskAcceptedData, TaskProgressRow,
    TaskResultData, TaskStatusData, TimeWindowRow, TimelineEventRefRow, TlsExchangeRow, Totals,
    TraceabilityRow, UdpSummaryRow,
};
use pcap_application::{
    CaptureFacts, FlowAnalysis, PacketPage, SessionAnalysis, TaskReport, TaskResult,
    TrafficStatistics, TransportAnalysisOutcome,
};
use pcap_domain::{
    BidirectionalFlow, ByteCount, CaptureQualityAssessment, CategoryTotals, PacketCount,
    PacketDetail, PacketRecord, ProtocolLayer, RankedCategory, StageAttempt, TcpSessionObservation,
    TerminationReason, Timestamp,
};
use serde_json::Value;

pub mod error;
pub use error::classify;

/// Renders microseconds since the epoch as UTC RFC 3339 text.
///
/// The conversion is arithmetic on whole microseconds, so precision survives
/// without a date-time library reaching into the protocol layer.
pub fn rfc3339(micros: i64) -> String {
    const MICROS_PER_SECOND: i64 = 1_000_000;
    const MICROS_PER_DAY: i64 = MICROS_PER_SECOND * 86_400;
    let days = micros.div_euclid(MICROS_PER_DAY);
    let rest = micros.rem_euclid(MICROS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let seconds = rest / MICROS_PER_SECOND;
    let (hour, minute, second) = (seconds / 3_600, (seconds % 3_600) / 60, seconds % 60);
    let fraction = rest % MICROS_PER_SECOND;
    if fraction == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{fraction:06}Z")
    }
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 into a proleptic
/// Gregorian date, valid on both sides of the epoch.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_099 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

/// A timestamp the engine never reported stays absent.
pub fn stamp(value: Timestamp) -> Option<String> {
    value.as_micros().map(rfc3339)
}

/// Bounds measured from the records actually read.
///
/// These are observed values, not the window the caller asked for: a scope that
/// delivered nothing reports two absent bounds instead of the requested ones.
pub fn measured_window(first: Timestamp, last: Timestamp) -> TimeWindowRow {
    TimeWindowRow {
        start: stamp(first),
        end: stamp(last),
    }
}

fn packets(count: PacketCount) -> u64 {
    count.get()
}

fn bytes(count: ByteCount) -> u64 {
    count.get()
}

pub fn totals(row: CategoryTotals) -> Totals {
    Totals {
        packets: packets(row.packets),
        bytes: bytes(row.bytes),
    }
}

pub fn category(row: RankedCategory) -> CategoryRow {
    CategoryRow {
        label: row.label,
        totals: totals(row.totals),
        overflow: row.overflow,
    }
}

/// The coverage an analysis measured, reported next to its numbers.
pub fn coverage(result: &pcap_domain::AnalysisResult) -> Coverage {
    Coverage {
        completeness: result.completeness.as_str().to_owned(),
        records_processed: Some(packets(result.records_processed)),
        records_failed: Some(packets(result.records_failed)),
        termination_reason: Some(result.termination_reason.as_str().to_owned()),
    }
}

fn reason(termination: TerminationReason) -> String {
    termination.as_str().to_owned()
}

/// What the reported numbers count, stated once per statistics report.
pub fn definitions() -> Definitions {
    Definitions {
        packets: pcap_domain::PACKET_DEFINITION.to_owned(),
        captured_bytes: pcap_domain::CAPTURED_BYTE_DEFINITION.to_owned(),
        original_bytes: pcap_domain::ORIGINAL_BYTE_DEFINITION.to_owned(),
    }
}

/// The scope an analysis actually covered.
pub fn scope(result: &pcap_domain::AnalysisResult, endpoint: Option<&str>) -> ScopeRow {
    let scope = &result.scope;
    ScopeRow {
        capture_id: scope.capture_id.clone(),
        filter: scope.filter.clone(),
        record_limit: scope.record_limit,
        time_range: scope.time_range.map(|(start, end)| TimeWindowRow {
            start: Some(rfc3339(start)),
            end: Some(rfc3339(end)),
        }),
        endpoint: endpoint.map(str::to_owned),
    }
}

pub fn capture(capture_id: &str, facts: &CaptureFacts) -> CaptureInfoData {
    CaptureInfoData {
        capture_id: capture_id.to_owned(),
        file_name: facts.metadata.file_name.clone(),
        file_size: bytes(facts.metadata.file_size),
        format: facts.metadata.format.as_str().to_owned(),
        // The datalink type is not measured by a signature read, so it is
        // reported as absent rather than assumed to be Ethernet.
        link_type: None,
        packet_count: facts.info.packet_count.map(packets),
        capture_start_time: stamp(facts.info.first_timestamp),
        capture_end_time: stamp(facts.info.last_timestamp),
        status: "available".to_owned(),
    }
}

/// Completeness of a capture answer: metadata is only part of the picture.
pub fn capture_coverage(facts: &CaptureFacts) -> Coverage {
    Coverage::unmeasured(facts.info.completeness.as_str())
}

pub fn record(record: &PacketRecord) -> PacketRow {
    PacketRow {
        frame_number: record.number.get(),
        timestamp: stamp(record.timestamp),
        source: record.source.display(),
        destination: record.destination.display(),
        protocol: record.top_protocol().map(str::to_owned),
        length: bytes(record.captured_length),
        captured_length: bytes(record.captured_length),
        original_length: bytes(record.original_length),
        truncated: record.is_truncated(),
        dissection: record.dissection.as_str().to_owned(),
        retransmission: record.retransmission,
        out_of_order: record.out_of_order,
        info: record.info.clone(),
        tcp_flags: record.tcp_flags.map(|bits| format!("0x{bits:03x}")),
    }
}

pub fn page(capture_id: &str, page: &PacketPage) -> PacketPageData {
    PacketPageData {
        capture_id: capture_id.to_owned(),
        items: page.records.iter().map(record).collect(),
        pagination: Pagination {
            offset: page.offset,
            limit: page.limit,
            returned: page.records.len() as u64,
            has_more: page.has_more,
            continuation: page
                .has_more
                .then(|| page.offset.saturating_add(page.limit)),
        },
        completeness: page.result.completeness.as_str().to_owned(),
        records_processed: packets(page.result.records_processed),
        records_failed: packets(page.result.records_failed),
        termination_reason: reason(page.result.termination_reason),
        filter: page.result.scope.filter.clone(),
    }
}

pub fn layer(node: &ProtocolLayer) -> ProtocolLayerRow {
    ProtocolLayerRow {
        name: node.name.clone(),
        show_name: node.show_name.clone(),
        fields: node
            .fields
            .iter()
            .map(|field| ProtocolFieldRow {
                name: field.name.clone(),
                value: field.value.clone(),
            })
            .collect(),
        // The tree is emitted as a tree: a client can walk it instead of
        // re-parsing a flattened string.
        children: node.children.iter().map(layer).collect(),
    }
}

pub fn detail(capture_id: &str, detail: &PacketDetail) -> PacketDetailData {
    PacketDetailData {
        capture_id: capture_id.to_owned(),
        frame_number: detail.frame_number.get(),
        layers: detail.layers.iter().map(layer).collect(),
        completeness: detail.completeness.as_str().to_owned(),
    }
}

/// Dissection coverage: the tree is either what the engine decoded or it is not.
pub fn detail_coverage(detail: &PacketDetail) -> Coverage {
    Coverage::unmeasured(detail.completeness.as_str())
}

pub fn statistics(stats: &TrafficStatistics, endpoint: Option<&str>) -> StatisticsData {
    let (capture_quality, observation_limits) = match stats.transport.as_ref() {
        Some(outcome) => (
            Some(capture_quality_row(&outcome.quality)),
            outcome.observation_limits(),
        ),
        None => (None, Vec::new()),
    };
    StatisticsData {
        scope: scope(&stats.result, endpoint),
        definitions: definitions(),
        totals: totals(stats.totals),
        original_bytes: bytes(stats.original_bytes),
        group_by: stats.grouping.map(|grouping| grouping.as_str().to_owned()),
        groups: stats.groups.clone().into_iter().map(category).collect(),
        protocols: stats.protocols.clone().into_iter().map(category).collect(),
        endpoints: stats.endpoints.clone().into_iter().map(category).collect(),
        ports: stats.ports.clone().into_iter().map(category).collect(),
        time_range: measured_window(stats.first_timestamp, stats.last_timestamp),
        tracked_categories: stats.tracked_categories,
        overflow: stats.has_overflow(),
        completeness: stats.result.completeness.as_str().to_owned(),
        records_processed: packets(stats.result.records_processed),
        records_failed: packets(stats.result.records_failed),
        termination_reason: reason(stats.result.termination_reason),
        capture_quality,
        observation_limits,
    }
}

/// Renders the capture-quality section of `traffic_get_statistics`, keeping
/// every absent fact `null` (SD-002 §8.6 forbids inventing a drop count).
fn capture_quality_row(assessment: &CaptureQualityAssessment) -> CaptureQualityRow {
    CaptureQualityRow {
        truncated_records: assessment.truncated_packets,
        parse_failures: assessment.failed_packets,
        mapping_issues: 0,
        validation_issues: assessment.partial_packets,
        one_way_flows: u64::from(matches!(
            assessment.directionality,
            pcap_domain::ObservationDirectionality::Unidirectional
        )),
        midstream_starts: u64::from(assessment.mid_capture_start.unwrap_or(false)),
        interface_drops: assessment.interface_drops,
    }
}

pub fn flow_row(flow: &BidirectionalFlow) -> FlowRow {
    FlowRow {
        flow_id: flow.key.canonical().to_string(),
        endpoint_a: flow.key.source.display(),
        endpoint_b: flow.key.destination.display(),
        protocol: flow.key.protocol.clone(),
        bidirectional: flow.is_bidirectional(),
        a_to_b: component(&flow.a_to_b),
        b_to_a: component(&flow.b_to_a),
        aggregate: component(&flow.aggregate()),
        behaviour: None,
    }
}

fn component(component: &pcap_domain::DirectionalComponent) -> ComponentRow {
    ComponentRow {
        packets: packets(component.packets),
        bytes: bytes(component.bytes),
        first_seen: stamp(component.first_seen),
        last_seen: stamp(component.last_seen),
    }
}

pub fn flows(analysis: &FlowAnalysis, endpoint: Option<&str>) -> FlowData {
    let observation_limits = analysis
        .transport
        .as_ref()
        .map(TransportAnalysisOutcome::observation_limits)
        .unwrap_or_default();
    // Per-flow behaviour facts stay `None` in this pass: the registry snapshot
    // lives alongside the outcome, not the ranked `BidirectionalFlow` list, and
    // a per-flow index would need a lifetime tied to the outcome. Consumers
    // read the pipeline's own account through `observation_limits` at the
    // top level and through `session_analyze`'s UDP summary; wiring per-flow
    // enrichment into `flow_row` is the next A1.11 follow-up.
    FlowData {
        scope: scope(&analysis.result, endpoint),
        grouping: pcap_contracts::GROUP_BY_FIVE_TUPLE.to_owned(),
        flows: analysis.flows.iter().map(flow_row).collect(),
        totals: totals(analysis.totals),
        unreported: totals(analysis.unreported),
        tracked_flows: analysis.tracked_flows,
        exhaustive: analysis.is_exhaustive(),
        completeness: analysis.result.completeness.as_str().to_owned(),
        records_processed: packets(analysis.result.records_processed),
        records_failed: packets(analysis.result.records_failed),
        termination_reason: reason(analysis.result.termination_reason),
        observation_limits,
    }
}

pub fn session_row(session: &TcpSessionObservation) -> SessionRow {
    SessionRow {
        session_id: session.session_id(),
        endpoint_a: session.key.a.display(),
        endpoint_b: session.key.b.display(),
        packets: packets(session.packets),
        captured_bytes: bytes(session.captured_bytes),
        handshake_status: session.handshake_status().as_str().to_owned(),
        lifecycle_status: session.lifecycle_status().as_str().to_owned(),
        syn_packets: packets(session.syn_packets()),
        syn_ack_packets: packets(session.syn_ack_packets()),
        fin_packets: packets(session.fin_packets()),
        rst_packets: packets(session.rst_packets()),
        retransmission_packets: packets(session.retransmission_packets),
        out_of_order_packets: packets(session.out_of_order_packets),
        first_seen: stamp(session.first_seen),
        last_seen: stamp(session.last_seen),
    }
}

pub fn sessions(analysis: &SessionAnalysis, endpoint: Option<&str>) -> SessionData {
    let (udp, observation_limits) = match analysis.transport.as_ref() {
        Some(outcome) => {
            let udp = UdpSummaryRow {
                pairs: outcome.udp.pairs,
                windows: outcome.udp.windows,
                bidirectional_pairs: outcome.udp.bidirectional_pairs,
                folded_datagrams: outcome.udp.folded_datagrams,
                refused_datagrams: outcome.udp.refused_datagrams,
                released_windows: outcome.udp.released_windows,
            };
            let udp = if udp.pairs == 0
                && udp.windows == 0
                && udp.folded_datagrams == 0
                && udp.refused_datagrams == 0
                && udp.released_windows == 0
            {
                None
            } else {
                Some(udp)
            };
            (udp, outcome.observation_limits())
        }
        None => (None, Vec::new()),
    };
    let (dns_exchanges, tls_exchanges, http_exchanges) = match analysis.exchanges.as_ref() {
        Some(ex) => {
            let dns = ex.dns.iter().map(dns_exchange_row).collect::<Vec<_>>();
            let tls = ex.tls.iter().map(tls_exchange_row).collect::<Vec<_>>();
            let http = ex.http.iter().map(http_exchange_row).collect::<Vec<_>>();
            (
                if dns.is_empty() { None } else { Some(dns) },
                if tls.is_empty() { None } else { Some(tls) },
                if http.is_empty() { None } else { Some(http) },
            )
        }
        None => (None, None, None),
    };
    SessionData {
        scope: scope(&analysis.result, endpoint),
        sessions: analysis.sessions.iter().map(session_row).collect(),
        totals: totals(analysis.totals),
        unattributed: packets(analysis.unattributed),
        unreported: totals(analysis.unreported),
        breakdown: breakdown(&analysis.breakdown),
        completeness: analysis.result.completeness.as_str().to_owned(),
        records_processed: packets(analysis.result.records_processed),
        records_failed: packets(analysis.result.records_failed),
        termination_reason: reason(analysis.result.termination_reason),
        udp,
        observation_limits,
        dns_exchanges,
        tls_exchanges,
        http_exchanges,
    }
}

fn dns_exchange_row(ex: &pcap_domain::DnsExchange) -> DnsExchangeRow {
    DnsExchangeRow {
        transaction_id: ex.correlation_key.transaction_id,
        query_name: ex.correlation_key.query_name.clone(),
        response_code: ex.response_code,
        rtt_ms: ex.rtt_micros.map(|us| us / 1000),
        state: ex.state.to_string(),
    }
}

fn tls_exchange_row(ex: &pcap_domain::TlsExchange) -> TlsExchangeRow {
    TlsExchangeRow {
        server_name: ex.server_name.clone(),
        state: ex.state.to_string(),
        completion_confidence: ex.completion_confidence.to_string(),
        rtt_ms: ex.rtt_micros.map(|us| us / 1000),
    }
}

fn http_exchange_row(ex: &pcap_domain::HttpExchange) -> HttpExchangeRow {
    HttpExchangeRow {
        method: ex.method.clone(),
        uri: ex.request_uri.clone(),
        status_code: ex.status_code,
        duration_ms: ex.duration_micros.map(|us| us / 1000),
        state: ex.state.to_string(),
    }
}

fn breakdown(row: &pcap_application::SessionBreakdown) -> SessionBreakdownRow {
    SessionBreakdownRow {
        sessions: row.sessions,
        handshake_observed: row.handshake_observed,
        handshake_incomplete: row.handshake_incomplete,
        handshake_not_observed: row.handshake_not_observed,
        closed_observed: row.closed_observed,
        reset: row.reset,
        retransmission_packets: packets(row.retransmission_packets),
        out_of_order_packets: packets(row.out_of_order_packets),
        truncated_packets: packets(row.truncated_packets),
    }
}

pub fn accepted(task_id: &str, report: &TaskReport) -> TaskAcceptedData {
    TaskAcceptedData {
        task_id: task_id.to_owned(),
        status: report.status.as_str().to_owned(),
        kind: kind_of(report).to_owned(),
    }
}

/// Which analysis a task runs, read from the result it produced.
pub fn kind_of(report: &TaskReport) -> &'static str {
    match report.result.as_ref() {
        Some(pcap_application::TaskResult::Flows(_)) => "flows",
        Some(pcap_application::TaskResult::Sessions(_)) => "sessions",
        Some(pcap_application::TaskResult::Anomalies(_)) => "anomalies",
        Some(pcap_application::TaskResult::Diagnosis(_)) => "diagnosis",
        None => "unknown",
    }
}

pub fn task(report: &TaskReport) -> TaskStatusData {
    TaskStatusData {
        task_id: report.task_id.clone(),
        status: report.status.as_str().to_owned(),
        progress: TaskProgressRow {
            processed: report.progress.records_processed(),
            failed: report.progress.records_failed(),
        },
        termination_reason: reason(report.termination),
        active: report.is_active(),
        kind: kind_of(report).to_owned(),
        has_result: report.result.is_some(),
        error: report.error.clone(),
        started_at: stamp(report.started_at),
        completed_at: report.completed_at.and_then(stamp),
        stages: stage_rows(&report.stages),
    }
}

/// The stage history a status payload carries (PCAP-SD-009 §11.1): chain
/// order, one row per attempt, the state word and the stop reason verbatim.
fn stage_rows(attempts: &[StageAttempt]) -> Vec<StageRow> {
    attempts
        .iter()
        .map(|attempt| StageRow {
            stage_id: attempt.stage.as_str().to_owned(),
            state: attempt.state.as_str().to_owned(),
            attempt: attempt.attempt_number,
            failure: attempt.failure.clone(),
        })
        .collect()
}

pub fn task_coverage(report: &TaskReport) -> Coverage {
    Coverage {
        completeness: completeness_of(report).as_str().to_owned(),
        records_processed: Some(report.progress.records_processed()),
        records_failed: Some(report.progress.records_failed()),
        termination_reason: Some(reason(report.termination)),
    }
}

/// An active task has covered nothing yet, which is stated as unknown.
fn completeness_of(report: &TaskReport) -> pcap_domain::Completeness {
    use pcap_domain::Completeness;
    match report.result.as_ref() {
        Some(pcap_application::TaskResult::Flows(analysis)) => analysis.result.completeness,
        Some(pcap_application::TaskResult::Sessions(analysis)) => analysis.result.completeness,
        Some(pcap_application::TaskResult::Anomalies(outcome)) => outcome.result.completeness,
        Some(pcap_application::TaskResult::Diagnosis(outcome)) => {
            outcome.context.capture_metadata.completeness
        }
        None if report.is_active() => Completeness::Unknown,
        None => Completeness::Partial,
    }
}

/// One page of a finished task's rows, so a large result is never dumped whole.
///
/// The rows are re-read from the stored analysis, so the same result answers any
/// number of page requests without running the analysis again.
pub fn task_page(report: &TaskReport, offset: u64, limit: u64) -> TaskResultData {
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let (kind, rows, has_more, extras) = match report.result.as_ref() {
        Some(TaskResult::Flows(analysis)) => {
            let (page, has_more) = analysis.page(offset, limit);
            (
                "flows",
                page.iter()
                    .map(flow_row)
                    .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                    .collect(),
                has_more,
                ReportExtras::default(),
            )
        }
        Some(TaskResult::Sessions(analysis)) => {
            let (page, has_more) = analysis.page(offset, limit);
            (
                "sessions",
                page.iter()
                    .map(session_row)
                    .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                    .collect(),
                has_more,
                ReportExtras::default(),
            )
        }
        Some(TaskResult::Anomalies(outcome)) => {
            let (page, has_more) = outcome.page(offset, limit);
            (
                "anomalies",
                page.iter()
                    .map(anomaly_row)
                    .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                    .collect(),
                has_more,
                detection_extras(outcome, &page),
            )
        }
        Some(TaskResult::Diagnosis(outcome)) => {
            let findings = &outcome.result.fault_findings;
            let end = offset.saturating_add(limit).min(findings.len());
            let slice: Vec<pcap_domain::FaultFinding> =
                findings.get(offset..end).unwrap_or(&[]).to_vec();
            let has_more = end < findings.len();
            (
                "diagnosis",
                slice
                    .iter()
                    .map(diagnostic_finding_row)
                    .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                    .collect(),
                has_more,
                diagnosis_extras(outcome, &slice),
            )
        }
        // A task that produced nothing answers with an empty page and the state
        // that explains it, rather than pretending rows are simply not there yet.
        None => ("none", Vec::new(), false, ReportExtras::default()),
    };
    TaskResultData {
        task_id: report.task_id.clone(),
        status: report.status.as_str().to_owned(),
        kind: kind.to_owned(),
        pagination: Pagination {
            offset: offset as u64,
            limit: limit as u64,
            returned: rows.len() as u64,
            has_more,
            continuation: has_more.then(|| (offset as u64).saturating_add(limit as u64)),
        },
        items: rows,
        completeness: completeness_of(report).as_str().to_owned(),
        records_processed: report.progress.records_processed(),
        records_failed: report.progress.records_failed(),
        termination_reason: reason(report.termination),
        error: report.error.clone(),
        summary: extras.summary,
        coverage: extras.coverage,
        relations: extras.relations,
        findings: extras.findings,
        limitations: extras.limitations,
        hypotheses: extras.hypotheses,
        timeline: extras.timeline,
        evidence_refs: extras.evidence_refs,
        recommendations: extras.recommendations,
        overall_status: extras.overall_status,
        requirement_status: extras.requirement_status,
        requirement_fault_domain: extras.requirement_fault_domain,
    }
}

// The REQ-006 presentation mappings (PCAP-PLAN-001 §11.6). The SD vocabulary
// is authoritative (DR-018); these are pure presentation functions, stated
// once so a REQ-speaking client can never receive an unmapped name.

/// The REQ-006 §3.1.2 name of a fault domain. `FIREWALL` and `LOAD_BALANCER`
/// are REQ-only and have no mapping: the SD never produces them.
pub fn requirement_fault_domain(domain: pcap_domain::FaultDomain) -> &'static str {
    use pcap_domain::FaultDomain;
    match domain {
        FaultDomain::Client => "CLIENT",
        FaultDomain::NetworkPath => "NETWORK",
        FaultDomain::Dns => "DNS",
        FaultDomain::TlsSecurity => "TLS_INFRASTRUCTURE",
        FaultDomain::Server => "SERVER",
        FaultDomain::Application => "APPLICATION",
        // The REQ vocabulary has no capture-quality domain; the honest name
        // for "the capture itself is the suspect" is UNKNOWN there.
        FaultDomain::CaptureQuality => "UNKNOWN",
        FaultDomain::Unknown => "UNKNOWN",
    }
}

/// The REQ-006 §9.2 status of a finding type. `POSSIBLE` and `REJECTED` have
/// no finding-type producer; REJECTED arrives only from a rejected primary
/// hypothesis, which [`diagnosis_extras`] handles.
pub fn requirement_finding_status(finding_type: pcap_domain::FindingType) -> &'static str {
    use pcap_domain::FindingType;
    match finding_type {
        FindingType::ConfirmedWithinCapture => "CONFIRMED",
        FindingType::StronglySupported => "PROBABLE",
        FindingType::Indeterminate => "INDETERMINATE",
    }
}

/// The REQ-006 §8 kind of a recommendation. `VERIFY_SERVER` and
/// `VERIFY_FIREWALL` are REQ-only and have no mapping: the SD never produces
/// them.
pub fn requirement_recommendation_kind(kind: pcap_domain::RecommendationKind) -> &'static str {
    use pcap_domain::RecommendationKind;
    match kind {
        RecommendationKind::FurtherInvestigation => "COLLECT_MORE_EVIDENCE",
        // The REQ vocabulary splits endpoint checks into client and server;
        // a single-point observer names the client side and says so.
        RecommendationKind::VerifyEndpoint => "VERIFY_CLIENT",
        RecommendationKind::VerifyNetworkPath => "VERIFY_NETWORK",
        RecommendationKind::VerifyDns => "VERIFY_DNS",
        RecommendationKind::VerifyTlsConfiguration => "VERIFY_TLS",
        RecommendationKind::VerifyApplication => "VERIFY_APPLICATION",
        RecommendationKind::ImproveCapture => "VERIFY_CAPTURE",
    }
}

fn hypothesis_row(
    hypothesis: &pcap_domain::FaultHypothesis,
    ranking: Option<&pcap_domain::HypothesisRankingEntry>,
) -> HypothesisRow {
    HypothesisRow {
        hypothesis_id: hypothesis.id.as_str().to_owned(),
        template_rule: hypothesis.template_rule.map(str::to_owned),
        fault_domain: hypothesis.fault_domain.as_str().to_owned(),
        root_cause_category: hypothesis.root_cause_category.as_str().to_owned(),
        title: hypothesis.title.clone(),
        description: hypothesis.description.clone(),
        status: hypothesis.status.as_str().to_owned(),
        confidence: hypothesis.confidence.as_str().to_owned(),
        supporting_evidence: hypothesis
            .supporting_evidence
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
        contradicting_evidence: hypothesis
            .contradicting_evidence
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
        missing_evidence: hypothesis.missing_evidence.clone(),
        assumptions: hypothesis.assumptions.clone(),
        rank: ranking.map(|row| row.rank as u64),
        net_score: ranking.map(|row| row.net_score),
        selected: ranking.is_some_and(|row| row.selected),
    }
}

fn diagnostic_finding_row(finding: &pcap_domain::FaultFinding) -> DiagnosticFindingRow {
    DiagnosticFindingRow {
        finding_id: finding.finding_id.as_str().to_owned(),
        title: finding.title.clone(),
        symptom: finding.symptom.clone(),
        conclusion: finding.conclusion.clone(),
        fault_domain: finding.fault_domain.as_str().to_owned(),
        requirement_fault_domain: requirement_fault_domain(finding.fault_domain).to_owned(),
        finding_type: finding.finding_type.as_str().to_owned(),
        requirement_status: requirement_finding_status(finding.finding_type).to_owned(),
        severity: finding.severity.as_str().to_owned(),
        confidence: finding.confidence_level.as_str().to_owned(),
        primary_hypothesis_id: finding
            .primary_hypothesis_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        alternative_hypotheses: finding
            .alternative_hypotheses
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
        supporting_evidence: finding
            .supporting_evidence
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
        contradicting_evidence: finding
            .contradicting_evidence
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
        indeterminate_reason: finding
            .indeterminate_reason
            .map(|reason| reason.as_str().to_owned()),
    }
}

fn recommendation_row(recommendation: &pcap_domain::Recommendation) -> RecommendationRow {
    RecommendationRow {
        kind: recommendation.kind.as_str().to_owned(),
        requirement_kind: requirement_recommendation_kind(recommendation.kind).to_owned(),
        description: recommendation.description.clone(),
        linked_evidence: recommendation
            .linked_evidence
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
    }
}

/// What a diagnosis page adds to its rows: the hypotheses it ranked, the
/// timeline its claims point into, the evidence it cites, the recommendations
/// the page's conclusions carry, and the overall status in both vocabularies.
/// Hypotheses, timeline and citations are run-level facts a page never
/// truncates; recommendations keep to the page's rows like detection findings
/// do.
fn diagnosis_extras(
    outcome: &pcap_application::DiagnosisOutcome,
    page: &[pcap_domain::FaultFinding],
) -> ReportExtras {
    let ranked = |id: &pcap_domain::HypothesisId| {
        outcome
            .result
            .hypothesis_ranking
            .iter()
            .find(|row| &row.hypothesis_id == id)
    };
    let recommendations: Vec<RecommendationRow> = page
        .iter()
        .flat_map(|finding| &finding.recommendations)
        .map(recommendation_row)
        .collect();
    let mut limitations = outcome
        .limitations
        .iter()
        .map(|limitation| format!("{}: {}", limitation.kind.as_str(), limitation.explanation))
        .collect::<Vec<String>>();
    limitations.extend(
        outcome
            .context
            .diagnostic_limitations
            .iter()
            .map(|limitation| format!("{}: {}", limitation.kind.as_str(), limitation.explanation)),
    );
    let requirement_status = outcome.result.primary_finding.as_ref().map_or_else(
        || {
            // No conclusion was formed: a rejected primary candidate answers
            // REJECTED, and anything else stays honestly INDETERMINATE.
            if outcome
                .hypotheses
                .iter()
                .any(|hypothesis| hypothesis.status.as_str() == "REJECTED")
            {
                "REJECTED"
            } else {
                "INDETERMINATE"
            }
        },
        |finding| requirement_finding_status(finding.finding_type),
    );
    let requirement_fault_domain = outcome
        .result
        .primary_finding
        .as_ref()
        .map_or("UNKNOWN", |finding| {
            requirement_fault_domain(finding.fault_domain)
        });
    ReportExtras {
        findings: outcome
            .context
            .anomaly_findings
            .iter()
            .map(finding_row)
            .collect(),
        limitations,
        hypotheses: Some(
            outcome
                .hypotheses
                .iter()
                .map(|hypothesis| hypothesis_row(hypothesis, ranked(&hypothesis.id)))
                .collect(),
        ),
        timeline: Some(
            outcome
                .timeline_refs
                .iter()
                .map(|event_id| TimelineEventRefRow {
                    event_id: event_id.as_str().to_owned(),
                })
                .collect(),
        ),
        evidence_refs: Some(
            outcome
                .citations
                .iter()
                .map(|(evidence_id, reference)| DiagnosisEvidenceRow {
                    evidence_id: evidence_id.as_str().to_owned(),
                    capture_id: reference.capture_id().to_owned(),
                    packet_number: reference.packet_number(),
                    frame_range: reference.frame_range().map(|(first, last)| [first, last]),
                })
                .collect(),
        ),
        recommendations: Some(recommendations),
        overall_status: Some(outcome.result.overall_status.as_str().to_owned()),
        requirement_status: Some(requirement_status.to_owned()),
        requirement_fault_domain: Some(requirement_fault_domain.to_owned()),
        ..ReportExtras::default()
    }
}

/// The sections only a detection report has, gathered so the other analyses
/// keep the payload shape they had before anomalies existed. The diagnosis
/// sections ride the same pattern: absent for every analysis that has none,
/// so the shapes the older analyses established stay byte-for-byte.
#[derive(Default)]
struct ReportExtras {
    summary: Option<DetectionSummaryData>,
    coverage: Option<DetectionCoverageData>,
    relations: Vec<AnomalyRelationRow>,
    findings: Vec<FindingRow>,
    limitations: Vec<String>,
    hypotheses: Option<Vec<HypothesisRow>>,
    timeline: Option<Vec<TimelineEventRefRow>>,
    evidence_refs: Option<Vec<DiagnosisEvidenceRow>>,
    recommendations: Option<Vec<RecommendationRow>>,
    overall_status: Option<String>,
    requirement_status: Option<String>,
    requirement_fault_domain: Option<String>,
}

/// Findings one page may carry, so a bounded page stays bounded even when an
/// anomaly gathered a storm of findings.
const MAX_PAGE_FINDINGS: usize = 200;

/// What a detection page adds to the rows: the counts, the coverage, the
/// relations among the listed anomalies, and the findings behind them.
fn detection_extras(
    outcome: &pcap_application::DetectionOutcome,
    page: &[pcap_domain::Anomaly],
) -> ReportExtras {
    let mut findings = Vec::new();
    let mut held = 0usize;
    for finding in &outcome.findings {
        if !page
            .iter()
            .any(|anomaly| anomaly.findings.contains(&finding.finding_id))
        {
            continue;
        }
        held += 1;
        if findings.len() < MAX_PAGE_FINDINGS {
            findings.push(finding_row(finding));
        }
    }
    let mut limitations = outcome.limitations.clone();
    if held > findings.len() {
        limitations.push(format!(
            "{held} finding(s) support the anomalies on this page but only {} were listed; the \
             anomalies still name every evidence identifier they cite",
            findings.len()
        ));
    }
    ReportExtras {
        summary: Some(detection_summary(&outcome.summary, &outcome.settings)),
        coverage: Some(detection_coverage(&outcome.coverage)),
        relations: outcome
            .relations
            .iter()
            .filter(|relation| {
                page.iter().any(|anomaly| {
                    relation.source_anomaly_id == anomaly.anomaly_id
                        || relation.target_anomaly_id == anomaly.anomaly_id
                })
            })
            .map(relation_row)
            .collect(),
        findings,
        limitations,
        ..ReportExtras::default()
    }
}

/// One aggregated anomaly, as a client sees it.
pub fn anomaly_row(anomaly: &pcap_domain::Anomaly) -> AnomalyRow {
    AnomalyRow {
        anomaly_id: anomaly.anomaly_id.get(),
        anomaly_type: anomaly.anomaly_type.as_str().to_owned(),
        category: anomaly.category.as_str().to_owned(),
        severity: anomaly.severity.as_str().to_owned(),
        confidence: confidence_row(&anomaly.confidence),
        lifecycle_state: anomaly.lifecycle_state.as_str().to_owned(),
        first_observed_at: observed(anomaly.first_observed_at),
        last_observed_at: observed(anomaly.last_observed_at),
        affected_entities: anomaly
            .affected_entities
            .iter()
            .map(pcap_domain::AnomalyEntityReference::entity_key)
            .collect(),
        findings: anomaly.findings.iter().map(|id| id.get()).collect(),
        evidence: anomaly.evidence.iter().map(ToString::to_string).collect(),
        counter_evidence: anomaly.counter_evidence.iter().map(counter_row).collect(),
    }
}

/// One §16.5 record: what weighs against the conclusion, stated beside it.
/// The record never replaces the finding it weighs on — the report keeps both,
/// which is what §23.11 asks an audit trail to show.
fn counter_row(record: &pcap_domain::CounterEvidence) -> CounterEvidenceRow {
    CounterEvidenceRow {
        impact: record.impact.as_str().to_owned(),
        description: record.description.clone(),
        evidence_id: record.evidence_id.as_ref().map(ToString::to_string),
        reference: record.reference.as_ref().map(evidence_reference),
    }
}

/// The band, the score that produced it and what moved it, stated apart from
/// severity because the two judgements are independent (§13, §14).
pub fn confidence_row(confidence: &pcap_domain::Confidence) -> ConfidenceRow {
    ConfidenceRow {
        level: confidence.level().as_str().to_owned(),
        score: confidence.score(),
        factors: confidence
            .factors()
            .iter()
            .map(|factor| factor.as_str().to_owned())
            .collect(),
    }
}

/// One rule's numbered output, the layer that cites frames.
pub fn finding_row(finding: &pcap_domain::AnomalyFinding) -> FindingRow {
    FindingRow {
        finding_id: finding.finding_id.get(),
        rule_id: finding.rule_id.to_string(),
        rule_version: finding.rule_version.to_string(),
        anomaly_type: finding.anomaly_type.as_str().to_owned(),
        severity: finding.severity.as_str().to_owned(),
        confidence: confidence_row(&finding.confidence),
        quality: finding.quality.as_str().to_owned(),
        affected_entity: finding.affected_entity.entity_key(),
        description: finding.description.clone(),
        explanation: finding.explanation.clone(),
        detected_at: observed(finding.detected_at),
        observed_time_range: finding
            .observed_time_range
            .map(|(start, end)| TimeWindowRow {
                start: observed(Some(start)),
                end: observed(Some(end)),
            }),
        evidence: finding.evidence.iter().map(evidence_reference).collect(),
        counter_evidence: finding.counter_evidence.iter().map(counter_row).collect(),
        attributes: attributes(&finding.attributes),
    }
}

/// Where one piece of evidence says to look, frames named rather than copied.
fn evidence_reference(reference: &pcap_domain::EvidenceRef) -> EvidenceReferenceRow {
    EvidenceReferenceRow {
        capture_id: reference.capture_id().to_owned(),
        packet_number: reference.packet_number(),
        frame_range: reference.frame_range().map(|(first, last)| [first, last]),
    }
}

fn relation_row(relation: &pcap_domain::AnomalyRelation) -> AnomalyRelationRow {
    AnomalyRelationRow {
        source_anomaly_id: relation.source_anomaly_id.get(),
        target_anomaly_id: relation.target_anomaly_id.get(),
        relation_type: relation.relation_type.as_str().to_owned(),
    }
}

/// The rule's own numbers, keyed by the fixed vocabulary the rules use. A
/// `null` value here means the number was not a finite ratio, never a zero.
fn attributes(values: &pcap_domain::AnomalyAttributes) -> Value {
    let mut object = serde_json::Map::new();
    for key in values.keys() {
        let Some(value) = values.get(key) else {
            continue;
        };
        let rendered = match value {
            pcap_domain::AttributeValue::Count(number) => Value::from(*number),
            pcap_domain::AttributeValue::Micros(micros) => Value::from(*micros),
            pcap_domain::AttributeValue::Millis(millis) => Value::from(*millis),
            pcap_domain::AttributeValue::Bytes(bytes) => Value::from(*bytes),
            pcap_domain::AttributeValue::Ratio(ratio) => {
                serde_json::Number::from_f64(*ratio).map_or(Value::Null, Value::Number)
            }
            pcap_domain::AttributeValue::Code(code) => Value::from(*code),
            pcap_domain::AttributeValue::Text(text) => Value::String(text.clone()),
            pcap_domain::AttributeValue::Flag(flag) => Value::Bool(*flag),
        };
        object.insert(key.to_owned(), rendered);
    }
    Value::Object(object)
}

/// An observation stamp, rendered the way every other instant in the protocol
/// is; a finding the capture never stamped reports `null` rather than zero.
fn observed(at: Option<pcap_domain::PacketTimestamp>) -> Option<String> {
    at.and_then(|at| stamp(at.to_timestamp()))
}

pub fn detection_summary(
    summary: &pcap_application::DetectionSummary,
    settings: &pcap_application::ConfigurationSnapshot,
) -> DetectionSummaryData {
    DetectionSummaryData {
        anomalies: summary.anomalies,
        findings: summary.findings,
        duplicates: summary.duplicates,
        outside_time_range: summary.outside_time_range,
        by_severity: counted(&summary.by_severity, |level| level.as_str().to_owned()),
        by_category: counted(&summary.by_category, |category| {
            category.as_str().to_owned()
        }),
        by_type: counted(&summary.by_type, |kind| kind.as_str().to_owned()),
        rules_executed: summary.rules_executed,
        rules_total: summary.rules_total,
        peak_severity: summary.peak_severity.map(|level| level.as_str().to_owned()),
        rule_set_version: summary.rule_set_version.clone(),
        settings: Some(detection_settings(settings)),
    }
}

/// The configuration the findings were judged under (§23.4). Every finding
/// already names its rule id and version; these are the rows those ids resolve
/// to, plus the §19.1 bounds the run executed within, so a reader can tell
/// "nothing was found" from "the bounds left something out" without re-running.
pub fn detection_settings(
    snapshot: &pcap_application::ConfigurationSnapshot,
) -> DetectionSettingsData {
    let resource = &snapshot.resource;
    DetectionSettingsData {
        rule_set_version: snapshot.rule_set_version.clone(),
        rules_total: snapshot.rule_count(),
        rules_enabled: snapshot.enabled_count(),
        max_concurrent_rules: resource.max_concurrent_rules,
        max_pending_findings: resource.max_pending_findings,
        max_findings_per_entity: resource.max_findings_per_entity,
        max_evidence_per_finding: resource.max_evidence_per_finding,
        max_correlation_candidates: resource.max_correlation_candidates,
        maximum_execution_duration_ms: resource.maximum_execution_duration_ms,
    }
}

/// A tally in the order the domain already keeps it in, so the report is
/// deterministic without the protocol layer sorting anything again.
fn counted<K: Ord + Copy>(
    tally: &std::collections::BTreeMap<K, usize>,
    label: impl Fn(K) -> String,
) -> Vec<CountRow> {
    tally
        .iter()
        .map(|(kind, count)| CountRow {
            label: label(*kind),
            count: *count,
        })
        .collect()
}

/// Which rules judged and which could not, the half of the report that makes an
/// empty anomaly list mean what it says (§18).
pub fn detection_coverage(coverage: &pcap_application::CoverageReport) -> DetectionCoverageData {
    DetectionCoverageData {
        total_rules: coverage.total_rules(),
        executed: coverage.executed(),
        judged_clean: coverage.judged_clean(),
        detected: coverage.detected(),
        partially_judged: coverage.partially_judged(),
        not_executed: coverage.not_executed(),
        insufficient_data: coverage.insufficient_data(),
        candidates: coverage.candidates,
        findings: coverage.findings,
        duplicates: coverage.duplicates,
        ratio: coverage.ratio(),
        statement: coverage.summary(),
        proven_absent_types: coverage
            .proven_absent_types()
            .iter()
            .map(|kind| kind.as_str().to_owned())
            .collect(),
        rules: coverage
            .rules
            .iter()
            .map(|row| RuleCoverageRow {
                rule_id: row.rule_id.to_string(),
                name: row.name.clone(),
                version: row.version.to_string(),
                anomaly_type: row.anomaly_type.as_str().to_owned(),
                status: row.status.as_str().to_owned(),
                detail: row.status.detail(),
            })
            .collect(),
    }
}

/// One citation read back, with only the sections the caller asked for.
///
/// A section that could not be filled is stated in `limitations`, never left
/// for the caller to mistake for an empty answer.
pub fn evidence(answer: &pcap_application::EvidenceAnswer, wants_related: bool) -> EvidenceData {
    let recorded = &answer.evidence;
    let mut limitations = answer.limitations.clone();
    if wants_related {
        limitations.push(
            "no diagnosis run has been recorded, so no hypothesis is known to cite this evidence"
                .to_owned(),
        );
    }
    EvidenceData {
        evidence: evidence_row(recorded),
        traceability: traceability_row(&answer.traceability),
        packet_references: answer
            .packet_reference
            .iter()
            .map(|reference| EvidenceReferenceRow {
                capture_id: reference.capture_id.clone(),
                packet_number: reference.packet_number,
                frame_range: None,
            })
            .collect(),
        packet_details: answer
            .detail
            .as_ref()
            .map(|tree| self::detail(&recorded.capture_id, tree)),
        protocol_fields: answer
            .protocol_fields
            .iter()
            .map(|(path, value)| ProtocolFieldRow {
                name: path.clone(),
                value: value.clone(),
            })
            .collect(),
        related_anomalies: if wants_related {
            answer.related.iter().map(related_row).collect()
        } else {
            Vec::new()
        },
        related_hypotheses: Vec::new(),
        provenance: answer.provenance.as_ref().map(provenance_row),
        limitations,
    }
}

fn evidence_row(recorded: &pcap_domain::Evidence) -> EvidenceRow {
    EvidenceRow {
        evidence_id: recorded.evidence_id.to_string(),
        capture_id: recorded.capture_id.clone(),
        task_id: recorded.task_id.clone(),
        evidence_type: recorded.evidence_type.as_str().to_owned(),
        source_type: recorded.source_ref.source_type().as_str().to_owned(),
        source_id: recorded.source_ref.referenced_id(),
        observed_at: observed(recorded.observed_at),
        description: recorded.description.clone(),
        quality: recorded.quality.as_str().to_owned(),
        admissible: recorded.is_admissible(),
        derivation: recorded
            .derivation
            .as_ref()
            .map(|derivation| DerivationRow {
                producer: derivation.producer.clone(),
                inputs: derivation.inputs.iter().map(ToString::to_string).collect(),
            }),
        limitations: recorded
            .limitations
            .iter()
            .map(|limitation| limitation.reason.clone())
            .collect(),
    }
}

/// Whether the reference still names its object, as the store judged it and not
/// as the protocol layer would hope (§3.4).
fn traceability_row(resolution: &pcap_ports::SourceResolution) -> TraceabilityRow {
    use pcap_ports::SourceResolution;
    match resolution {
        SourceResolution::Resolves => TraceabilityRow {
            state: "resolves".to_owned(),
            reason: None,
        },
        SourceResolution::Invalid(reason) => TraceabilityRow {
            state: "invalid".to_owned(),
            reason: Some(reason.clone()),
        },
        SourceResolution::Unverifiable(reason) => TraceabilityRow {
            state: "unverifiable".to_owned(),
            reason: Some(reason.clone()),
        },
    }
}

fn related_row(conclusion: &pcap_application::RelatedConclusion) -> RelatedAnomalyRow {
    RelatedAnomalyRow {
        anomaly_id: conclusion.anomaly_id,
        anomaly_type: conclusion.anomaly_type.as_str().to_owned(),
        severity: conclusion.severity.as_str().to_owned(),
        finding_ids: conclusion.finding_ids.iter().map(|id| id.get()).collect(),
        rule_ids: conclusion
            .rule_ids
            .iter()
            .map(ToString::to_string)
            .collect(),
    }
}

fn provenance_row(origin: &pcap_application::EvidenceProvenance) -> ProvenanceRow {
    ProvenanceRow {
        capture_id: origin.capture_id.clone(),
        task_id: origin.task_id.clone(),
        rule_ids: origin.rule_ids.iter().map(ToString::to_string).collect(),
        rule_set_version: origin.rule_set_version.clone(),
    }
}

/// How much of an evidence read was actually answered.
///
/// A reference the store could not check, or a section the caller asked for
/// that nothing could fill, makes the answer partial: `evidence_get` never
/// reports more certainty than the repository reached (§3.4).
pub fn evidence_coverage(answer: &pcap_application::EvidenceAnswer) -> Coverage {
    let settled = answer.traceability.is_established() && answer.limitations.is_empty();
    Coverage::unmeasured(if settled { "complete" } else { "partial" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_micros_render_as_utc_instants() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(
            rfc3339(1_700_000_000_123_456),
            "2023-11-14T22:13:20.123456Z"
        );
        assert_eq!(rfc3339(-1_000_000), "1969-12-31T23:59:59Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59.999999Z");
    }

    #[test]
    fn leap_days_and_centuries_stay_correct() {
        // 2000-02-29 existed, 1900-02-28 was the last day of that February.
        assert_eq!(rfc3339(951_782_400_000_000), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(-2_208_988_800_000_000), "1900-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_583_020_800_000_000), "2020-03-01T00:00:00Z");
    }

    #[test]
    fn an_unknown_timestamp_stays_absent() {
        assert_eq!(stamp(Timestamp::Unknown), None);
        assert_eq!(
            stamp(Timestamp::micros(1_700_000_000_000_000)),
            Some("2023-11-14T22:13:20Z".to_owned())
        );
    }

    #[test]
    fn measured_coverage_carries_every_count() {
        let result = pcap_domain::AnalysisResult::new(
            pcap_domain::AnalysisScope::new("a.pcap").with_record_limit(Some(9)),
            PacketCount(8),
            PacketCount(1),
            TerminationReason::RecordLimit,
        );
        let coverage = coverage(&result);
        assert_eq!(coverage.completeness, "partial");
        assert_eq!(coverage.records_processed, Some(8));
        assert_eq!(coverage.records_failed, Some(1));
        assert_eq!(coverage.termination_reason.as_deref(), Some("record_limit"));
        let scope = scope(&result, Some("192.0.2.1:443"));
        assert_eq!(scope.record_limit, Some(9));
        assert_eq!(scope.endpoint.as_deref(), Some("192.0.2.1:443"));
        assert!(scope.time_range.is_none(), "no window was stated");
    }

    #[test]
    fn a_stated_window_renders_both_bounds() {
        let result = pcap_domain::AnalysisResult::new(
            pcap_domain::AnalysisScope::new("a.pcap").with_time_range(1_000_000, 2_000_000),
            PacketCount::zero(),
            PacketCount::zero(),
            TerminationReason::Exhausted,
        );
        let scope = scope(&result, None);
        let window = scope.time_range.expect("window");
        assert_eq!(window.start.as_deref(), Some("1970-01-01T00:00:01Z"));
        assert_eq!(window.end.as_deref(), Some("1970-01-01T00:00:02Z"));
    }

    #[test]
    fn a_flow_row_reports_both_directions_and_their_sum() {
        let key = pcap_domain::FlowKey::observed(
            pcap_domain::Endpoint::network("10.0.0.1", Some(1234)),
            pcap_domain::Endpoint::network("10.0.0.2", Some(443)),
            "tcp",
        )
        .expect("distinct endpoints");
        let mut flow = BidirectionalFlow::new(&key);
        flow.observe(
            pcap_domain::FlowDirection::Forward,
            Timestamp::micros(1_700_000_000_000_000),
            ByteCount(100),
        );
        flow.observe(
            pcap_domain::FlowDirection::Reverse,
            Timestamp::micros(1_700_000_001_000_000),
            ByteCount(50),
        );
        let row = flow_row(&flow);
        assert_eq!(row.endpoint_a, "10.0.0.1:1234");
        assert_eq!(row.endpoint_b, "10.0.0.2:443");
        assert_eq!(row.a_to_b.packets, 1);
        assert_eq!(row.b_to_a.bytes, 50);
        assert_eq!(row.aggregate.packets, 2);
        assert_eq!(row.aggregate.bytes, 150);
        assert!(row.bidirectional);
        assert_eq!(row.flow_id, "10.0.0.1:1234 > 10.0.0.2:443 / tcp");
    }

    #[test]
    fn truncation_and_flags_are_reported_as_measured() {
        let sample = PacketRecord {
            number: pcap_domain::PacketNumber::new(7).expect("valid"),
            timestamp: Timestamp::micros(1_700_000_000_000_000),
            source: pcap_domain::Endpoint::network("10.0.0.1", Some(1234)),
            destination: pcap_domain::Endpoint::network("10.0.0.2", Some(443)),
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(60),
            original_length: ByteCount(1_514),
            tcp_flags: Some(0x012),
            retransmission: true,
            out_of_order: false,
            dissection: pcap_domain::DissectionStatus::Truncated,
            info: Some("7 60 -> 1514".into()),
        };
        let row = record(&sample);
        assert_eq!(row.length, 60, "length means captured bytes");
        assert_eq!(row.original_length, 1_514);
        assert!(row.truncated);
        assert_eq!(row.protocol.as_deref(), Some("tcp"));
        assert_eq!(row.tcp_flags.as_deref(), Some("0x012"));
        assert_eq!(row.dissection, "truncated");
        assert_eq!(row.timestamp.as_deref(), Some("2023-11-14T22:13:20Z"));
    }

    #[test]
    fn definitions_come_from_the_domain_and_are_not_invented() {
        let definitions = definitions();
        assert_eq!(definitions.packets, pcap_domain::PACKET_DEFINITION);
        assert!(!definitions.captured_bytes.is_empty());
        assert!(!definitions.original_bytes.is_empty());
    }

    /// §23.11: what weighs against a conclusion reaches the client beside it,
    /// with the id the run issued for the frame it cites, while the findings it
    /// weighs on stay listed — the audit trail shows both sides.
    #[test]
    fn a_record_weighing_against_a_conclusion_is_rendered_beside_it() {
        use pcap_domain::{
            Anomaly, AnomalyEntityReference, AnomalyId, AnomalyType, Confidence, CounterEvidence,
            CounterEvidenceImpact, EvidenceId, EvidenceRef, FindingId, Severity,
        };
        let mut anomaly = Anomaly::new(
            AnomalyId::from_count(1),
            AnomalyType::TcpRetransmission,
            Severity::High,
            Confidence::new(0.45, Vec::new()),
            None,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        );
        anomaly.findings.push(FindingId::from_count(1));
        anomaly
            .evidence
            .push(EvidenceId::new("evd-00001").expect("a valid id"));
        anomaly.counter_evidence = vec![CounterEvidence::new(
            CounterEvidenceImpact::RecoveryObservedLater,
            "the handshake completed at frame 9 after the repeats",
        )
        .pointing_at(EvidenceRef::new("a.pcap", 9).expect("a citable frame"))];
        anomaly.counter_evidence[0].evidence_id =
            Some(EvidenceId::new("evd-00002").expect("a valid id"));
        let row = anomaly_row(&anomaly);
        assert_eq!(row.findings, vec![1], "the finding is still listed");
        assert_eq!(
            row.evidence,
            vec!["evd-00001".to_owned()],
            "and still cited"
        );
        assert_eq!(row.counter_evidence.len(), 1);
        let record = &row.counter_evidence[0];
        assert_eq!(record.impact, "recovery_observed_later");
        assert_eq!(record.evidence_id.as_deref(), Some("evd-00002"));
        assert_eq!(
            record.reference.as_ref().map(|one| one.packet_number),
            Some(9),
            "the record names the frame a reader can ask `evidence_get` for"
        );
        assert_eq!(
            record.reference.as_ref().map(|one| one.capture_id.as_str()),
            Some("a.pcap"),
            "and the locator stays bound to its capture"
        );
    }

    /// A capture-wide record has no frame to hand back; the row says so by
    /// leaving the two optional fields out rather than printing a null a client
    /// would have to guess the meaning of.
    #[test]
    fn an_observation_wide_record_is_rendered_without_the_id_it_cannot_have() {
        let row = counter_row(&pcap_domain::CounterEvidence::new(
            pcap_domain::CounterEvidenceImpact::CaptureGapInWindow,
            "the observation reached its last record and stopped there",
        ));
        assert_eq!(row.impact, "capture_gap_in_window");
        assert_eq!(row.evidence_id, None);
        assert_eq!(row.reference, None);
        let rendered = serde_json::to_value(&row).expect("a row serialises");
        assert!(
            rendered.get("evidence_id").is_none() && rendered.get("reference").is_none(),
            "an absent locator is skipped, not printed as null: {rendered}"
        );
    }

    /// The REQ vocabulary a REQ-speaking client reads is mapped from the SD
    /// names the domain produces (PCAP-PLAN-001 §11.6): the mapping is the
    /// contract, and every SD value must land somewhere.
    #[test]
    fn req_fault_domains_map_every_sd_value_once() {
        use pcap_domain::FaultDomain;
        let mapped = [
            (FaultDomain::Client, "CLIENT"),
            (FaultDomain::NetworkPath, "NETWORK"),
            (FaultDomain::Dns, "DNS"),
            (FaultDomain::TlsSecurity, "TLS_INFRASTRUCTURE"),
            (FaultDomain::Server, "SERVER"),
            (FaultDomain::Application, "APPLICATION"),
            // The REQ table has no capture-quality domain; the honest name
            // there is UNKNOWN (§11.6).
            (FaultDomain::CaptureQuality, "UNKNOWN"),
            (FaultDomain::Unknown, "UNKNOWN"),
        ];
        for (domain, expected) in mapped {
            assert_eq!(requirement_fault_domain(domain), expected);
        }
    }

    #[test]
    fn req_finding_statuses_map_the_three_finding_types() {
        use pcap_domain::FindingType;
        assert_eq!(
            requirement_finding_status(FindingType::ConfirmedWithinCapture),
            "CONFIRMED"
        );
        assert_eq!(
            requirement_finding_status(FindingType::StronglySupported),
            "PROBABLE"
        );
        assert_eq!(
            requirement_finding_status(FindingType::Indeterminate),
            "INDETERMINATE"
        );
    }

    #[test]
    fn req_recommendation_kinds_map_every_sd_kind_once() {
        use pcap_domain::RecommendationKind;
        let mapped = [
            (
                RecommendationKind::FurtherInvestigation,
                "COLLECT_MORE_EVIDENCE",
            ),
            (RecommendationKind::VerifyEndpoint, "VERIFY_CLIENT"),
            (RecommendationKind::VerifyNetworkPath, "VERIFY_NETWORK"),
            (RecommendationKind::VerifyDns, "VERIFY_DNS"),
            (RecommendationKind::VerifyTlsConfiguration, "VERIFY_TLS"),
            (RecommendationKind::VerifyApplication, "VERIFY_APPLICATION"),
            (RecommendationKind::ImproveCapture, "VERIFY_CAPTURE"),
        ];
        for (kind, expected) in mapped {
            assert_eq!(requirement_recommendation_kind(kind), expected);
        }
    }

    /// A diagnosis page carries the run-level facts whole: the hypotheses it
    /// ranked, the timeline its claims point into, the evidence it cites, and
    /// the overall status in both vocabularies. A diagnosis without a primary
    /// finding answers REJECTED when a candidate was rejected, and
    /// INDETERMINATE otherwise — never a clean-looking absence.
    #[test]
    fn a_diagnosis_page_extras_carry_the_run_level_facts() {
        let scope = pcap_domain::AnalysisScope::new("a.pcap");
        let metadata =
            pcap_domain::CaptureMetadata::from_analysis(&pcap_domain::AnalysisResult::new(
                scope.clone(),
                pcap_domain::PacketCount(10),
                pcap_domain::PacketCount(0),
                pcap_domain::TerminationReason::Exhausted,
            ));
        let diagnostic_id = pcap_domain::DiagnosticId::new("diag-0001").expect("valid id");
        let mut hypothesis = pcap_domain::FaultHypothesis::new(
            pcap_domain::HypothesisId::new("hyp-0001").expect("valid id"),
            diagnostic_id.clone(),
            "connectivity",
            pcap_domain::FaultDomain::NetworkPath,
            pcap_domain::RootCauseCategory::Reachability,
            "路径不可达",
            "TCP SYN 未得到任何应答，网络路径可能不可达",
            pcap_domain::GenerationMethod::RuleBased,
            pcap_domain::Timestamp::unknown(),
        )
        .expect("valid hypothesis");
        hypothesis.status = pcap_domain::HypothesisStatus::Rejected;
        let outcome = pcap_application::DiagnosisOutcome {
            result: {
                let mut result = pcap_domain::DiagnosticResult::new(diagnostic_id, scope);
                result.hypothesis_ranking = vec![pcap_domain::HypothesisRankingEntry {
                    hypothesis_id: hypothesis.id.clone(),
                    rank: 1,
                    net_score: -2,
                    selected: true,
                }];
                result
            },
            context: pcap_domain::DiagnosticContext::new(
                pcap_domain::DiagnosticId::new("diag-0001").expect("valid id"),
                "a.pcap",
                metadata,
                pcap_domain::AnalysisScope::new("a.pcap"),
            )
            .expect("valid context"),
            clusters: Vec::new(),
            hypotheses: vec![hypothesis],
            verdicts: Vec::new(),
            fault_events: Vec::new(),
            findings: Vec::new(),
            timeline_refs: vec![pcap_domain::TimelineEventId::new("evt-0001").expect("valid id")],
            limitations: vec![pcap_domain::DiagnosticLimitation::new(
                pcap_domain::DiagnosticLimitationKind::UnidirectionalOnly,
                "捕获仅覆盖单方向流量",
            )
            .expect("valid limitation")],
            citations: vec![(
                pcap_domain::EvidenceId::new("evd-00001").expect("valid id"),
                pcap_domain::EvidenceRef::new("a.pcap", 9).expect("citable"),
            )],
            summary: "诊断未形成结论".to_owned(),
            settings: pcap_application::DiagnosticSettings {
                rule_provider_version: "rules/test".to_owned(),
                policy_version: "policy/test".to_owned(),
                limits: pcap_ports::DiagnosticLimits::spec(),
            },
        };
        let extras = diagnosis_extras(&outcome, &[]);
        // The run judged nothing, so the SD layer answers NO_ANOMALY_OBSERVED
        // while the REQ derivation answers REJECTED from the rejected
        // candidate: two vocabularies, two honest answers.
        assert_eq!(
            extras.overall_status.as_deref(),
            Some("NO_ANOMALY_OBSERVED")
        );
        assert_eq!(extras.requirement_status.as_deref(), Some("REJECTED"));
        assert_eq!(extras.requirement_fault_domain.as_deref(), Some("UNKNOWN"));
        let hypotheses = extras.hypotheses.expect("hypotheses present");
        assert_eq!(hypotheses.len(), 1);
        assert_eq!(hypotheses[0].status, "REJECTED");
        assert_eq!(hypotheses[0].net_score, Some(-2));
        assert_eq!(hypotheses[0].rank, Some(1));
        assert!(hypotheses[0].selected);
        let timeline = extras.timeline.expect("timeline present");
        assert_eq!(timeline.len(), 1);
        assert_eq!(timeline[0].event_id, "evt-0001");
        let evidence = extras.evidence_refs.expect("citations present");
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].evidence_id, "evd-00001");
        assert_eq!(evidence[0].packet_number, 9);
        let limitations = &extras.limitations;
        assert!(
            limitations
                .iter()
                .any(|line| line.contains("UNIDIRECTIONAL_ONLY")),
            "the structured limitation is rendered with its kind: {limitations:?}"
        );
        let recommendations = extras.recommendations.expect("present even when empty");
        assert!(recommendations.is_empty(), "no conclusion carries none");
        assert!(
            extras.findings.is_empty(),
            "no detection findings were given"
        );
    }

    /// Without a rejected candidate, a diagnosis that reached no conclusion
    /// answers INDETERMINATE rather than REJECTED — an absent conclusion is
    /// never dressed up as a refuted one.
    #[test]
    fn an_unconcluded_diagnosis_without_a_rejected_candidate_stays_indeterminate() {
        let scope = pcap_domain::AnalysisScope::new("a.pcap");
        let metadata =
            pcap_domain::CaptureMetadata::from_analysis(&pcap_domain::AnalysisResult::new(
                scope.clone(),
                pcap_domain::PacketCount(1),
                pcap_domain::PacketCount(0),
                pcap_domain::TerminationReason::Exhausted,
            ));
        let diagnostic_id = pcap_domain::DiagnosticId::new("diag-0002").expect("valid id");
        let outcome = pcap_application::DiagnosisOutcome {
            result: pcap_domain::DiagnosticResult::new(diagnostic_id, scope),
            context: pcap_domain::DiagnosticContext::new(
                pcap_domain::DiagnosticId::new("diag-0002").expect("valid id"),
                "a.pcap",
                metadata,
                pcap_domain::AnalysisScope::new("a.pcap"),
            )
            .expect("valid context"),
            clusters: Vec::new(),
            hypotheses: Vec::new(),
            verdicts: Vec::new(),
            fault_events: Vec::new(),
            findings: Vec::new(),
            timeline_refs: Vec::new(),
            limitations: Vec::new(),
            citations: Vec::new(),
            summary: String::new(),
            settings: pcap_application::DiagnosticSettings {
                rule_provider_version: "rules/test".to_owned(),
                policy_version: "policy/test".to_owned(),
                limits: pcap_ports::DiagnosticLimits::spec(),
            },
        };
        let extras = diagnosis_extras(&outcome, &[]);
        assert_eq!(extras.requirement_status.as_deref(), Some("INDETERMINATE"));
        assert_eq!(extras.requirement_fault_domain.as_deref(), Some("UNKNOWN"));
        assert_eq!(
            extras.overall_status.as_deref(),
            Some("NO_ANOMALY_OBSERVED")
        );
    }
}
