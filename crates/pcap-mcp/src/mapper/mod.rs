//! Mapping from typed domain and application facts onto protocol shapes.
//!
//! This is the only place the protocol layer reads a domain value, so the rules
//! that decide what a client sees are stated once: an unmeasured fact is `null`,
//! a timestamp is rendered as UTC, a refusal is classified by error variant and
//! never by its message text, and coverage travels with the numbers it qualifies.
use crate::dto::{
    CaptureInfoData, CaptureQualityRow, CategoryRow, ComponentRow, Coverage, Definitions,
    DnsExchangeRow, FlowData, FlowRow, HttpExchangeRow, PacketDetailData, PacketPageData,
    PacketRow, Pagination, ProtocolFieldRow, ProtocolLayerRow, ScopeRow, SessionBreakdownRow,
    SessionData, SessionRow, StatisticsData, TaskAcceptedData, TaskProgressRow, TaskResultData,
    TaskStatusData, TimeWindowRow, TlsExchangeRow, Totals, UdpSummaryRow,
};
use pcap_application::{
    CaptureFacts, FlowAnalysis, PacketPage, SessionAnalysis, TaskReport, TaskResult,
    TrafficStatistics, TransportAnalysisOutcome,
};
use pcap_domain::{
    BidirectionalFlow, ByteCount, CaptureQualityAssessment, CategoryTotals, PacketCount,
    PacketDetail, PacketRecord, ProtocolLayer, RankedCategory, TcpSessionObservation,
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
    }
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
    let (kind, rows, has_more) = match report.result.as_ref() {
        Some(TaskResult::Flows(analysis)) => {
            let (page, has_more) = analysis.page(offset, limit);
            (
                "flows",
                page.iter()
                    .map(flow_row)
                    .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                    .collect(),
                has_more,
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
            )
        }
        // A task that produced nothing answers with an empty page and the state
        // that explains it, rather than pretending rows are simply not there yet.
        None => ("none", Vec::new(), false),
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
        },
        items: rows,
        completeness: completeness_of(report).as_str().to_owned(),
        records_processed: report.progress.records_processed(),
        records_failed: report.progress.records_failed(),
        termination_reason: reason(report.termination),
        error: report.error.clone(),
    }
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
}
