//! Wire shapes crossed at the protocol boundary: tool arguments in, `data`
//! payloads out.
//!
//! These types exist because the wire and the domain must not share a definition:
//! a domain rename must not silently break a client, and a client-visible field
//! must not be renamed because the model changed. Every shape here states one
//! measured domain fact, and anything the engine could not measure stays `null`
//! rather than being inferred.
pub mod response;

use rmcp::schemars;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use response::{ApiError, ApiResponse, Coverage, Failure, RequestShell, SCHEMA_VERSION};

/// Half-open time window, carried as RFC 3339 text or fractional epoch seconds.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct TimeRangeArgs {
    /// Inclusive lower bound.
    #[schemars(description = "Inclusive window start: RFC 3339 or epoch seconds")]
    pub start: Option<String>,
    /// Exclusive upper bound.
    #[schemars(description = "Exclusive window end: RFC 3339 or epoch seconds")]
    pub end: Option<String>,
}

/// Reference to one authorized capture.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct CaptureInfoArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
}

/// A page of packet summaries.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct PacketPageArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "Maximum packets to return")]
    pub limit: Option<u64>,
    #[schemars(description = "Zero-based packet offset")]
    pub offset: Option<u64>,
    #[schemars(description = "Wireshark display filter")]
    pub display_filter: Option<String>,
    #[schemars(description = "Left-closed, right-open time window")]
    pub time_range: Option<TimeRangeArgs>,
    #[schemars(description = "Restrict to one communication partner, ip[:port]")]
    pub endpoint: Option<String>,
}

/// The decoded tree of one frame.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct PacketDetailArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "1-based frame number")]
    pub frame_number: u64,
}

/// Measured traffic over a scope.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct StatisticsArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "Wireshark display filter")]
    pub display_filter: Option<String>,
    #[schemars(description = "Left-closed, right-open time window")]
    pub time_range: Option<TimeRangeArgs>,
    #[schemars(description = "Rank rows by protocol, ip or port; omit for no grouped rows")]
    pub group_by: Option<String>,
    #[schemars(description = "How many ranked categories to report")]
    pub top_n: Option<u64>,
    #[schemars(description = "How many records the caller agrees to have measured")]
    pub record_limit: Option<u64>,
    #[schemars(description = "Restrict to one communication partner, ip[:port]")]
    pub endpoint: Option<String>,
}

/// Bidirectional flows over a scope, analysed as a task.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct FlowArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "Wireshark display filter")]
    pub display_filter: Option<String>,
    #[schemars(description = "Grouping rule; five_tuple is the only one defined")]
    pub grouping: Option<String>,
    #[schemars(description = "Left-closed, right-open time window")]
    pub time_range: Option<TimeRangeArgs>,
    #[schemars(description = "Restrict to one communication partner, ip[:port]")]
    pub endpoint: Option<String>,
    #[schemars(description = "How many ranked flows to report")]
    pub top_n: Option<u64>,
    #[schemars(description = "How many records the caller agrees to have measured")]
    pub record_limit: Option<u64>,
}

/// Observed TCP conversations over a scope.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct SessionArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "Wireshark display filter")]
    pub display_filter: Option<String>,
    #[schemars(description = "Left-closed, right-open time window")]
    pub time_range: Option<TimeRangeArgs>,
    #[schemars(description = "Restrict to one communication partner, ip[:port]")]
    pub endpoint: Option<String>,
    #[schemars(description = "How many ranked sessions to report")]
    pub top_n: Option<u64>,
    #[schemars(description = "How many records the caller agrees to have measured")]
    pub record_limit: Option<u64>,
}

/// Reference to an accepted analysis task.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct TaskArgs {
    #[schemars(description = "Identifier returned by flow_analyze or session_analyze")]
    pub task_id: String,
}

/// Packet and byte totals of one category.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub packets: u64,
    pub bytes: u64,
}

/// One ranked category of a bounded report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CategoryRow {
    pub label: String,
    #[serde(flatten)]
    pub totals: Totals,
    /// True when this row folds the categories the ranking left out.
    pub overflow: bool,
}

/// Traffic of one direction of a flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComponentRow {
    pub packets: u64,
    pub bytes: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

/// What an analysis was asked to cover.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScopeRow {
    pub capture_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_range: Option<TimeWindowRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

/// Left-closed, right-open window as rendered bounds.
///
/// A bound the scope never stated stays `null` instead of becoming an estimate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TimeWindowRow {
    pub start: Option<String>,
    pub end: Option<String>,
}

/// What each reported number counts, stated next to the numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Definitions {
    pub packets: String,
    pub captured_bytes: String,
    pub original_bytes: String,
}

/// `capture_get_info` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CaptureInfoData {
    pub capture_id: String,
    pub file_name: String,
    pub file_size: u64,
    pub format: String,
    /// Datalink type the engine would report; `null` until it is measured.
    pub link_type: Option<String>,
    pub packet_count: Option<u64>,
    pub capture_start_time: Option<String>,
    pub capture_end_time: Option<String>,
    pub status: String,
}

/// One row of a packet page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PacketRow {
    pub frame_number: u64,
    pub timestamp: Option<String>,
    pub source: String,
    pub destination: String,
    pub protocol: Option<String>,
    /// Bytes stored in the capture, the length the summary column means.
    pub length: u64,
    pub captured_length: u64,
    pub original_length: u64,
    pub truncated: bool,
    pub dissection: String,
    pub retransmission: bool,
    pub out_of_order: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
}

/// Page position of a returned slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Pagination {
    pub offset: u64,
    pub limit: u64,
    pub returned: u64,
    /// Measured by reading one record past the page, never guessed.
    pub has_more: bool,
}

/// `packet_list` and `packet_search` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PacketPageData {
    pub capture_id: String,
    pub items: Vec<PacketRow>,
    pub pagination: Pagination,
    pub completeness: String,
    pub records_processed: u64,
    pub records_failed: u64,
    pub termination_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

/// One node of the recursive protocol tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProtocolLayerRow {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show_name: Option<String>,
    pub fields: Vec<ProtocolFieldRow>,
    pub children: Vec<ProtocolLayerRow>,
}

/// One decoded field of a layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProtocolFieldRow {
    pub name: String,
    pub value: String,
}

/// `packet_get_detail` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PacketDetailData {
    pub capture_id: String,
    pub frame_number: u64,
    /// Recursive protocol tree, never a flattened string.
    pub layers: Vec<ProtocolLayerRow>,
    pub completeness: String,
}

/// Round-trip-time statistics a flow measured, absent when nothing was
/// measurable (Karn-filtered ambiguity and zero-window exclusions are counted
/// rather than silently dropped).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RttRow {
    pub samples: u64,
    pub min_micros: Option<u64>,
    pub max_micros: Option<u64>,
    pub mean_micros: Option<u64>,
    pub excluded_ambiguous: u64,
    pub excluded_zero_window: u64,
}

/// Behaviour facts the observation pipeline measured for a flow, PCAP-PLAN-001
/// §4-A1.11 compatible extension: absent until the deployment wires an
/// observation adapter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FlowBehaviourRow {
    pub retransmissions: u64,
    pub out_of_order_packets: u64,
    pub duplicate_ack_runs: u64,
    pub duplicate_acknowledgements: u64,
    pub duplicate_runs_at_threshold: u64,
    pub zero_window_runs: u64,
    pub zero_window_micros: u64,
    pub window_full_packets: u64,
    /// Handshake outcome name (`Established`/`Refused`/`Timeout`/…), read
    /// straight off the state machine; never a conclusion the engine drew.
    pub outcome: String,
    /// Handshake duration in microseconds, only when both SYN and its answer
    /// were observed.
    pub syn_ack_duration_micros: Option<u64>,
    pub rtt: RttRow,
    /// Statements about what the observation pipeline could not measure.
    pub observation_limits: Vec<String>,
}

/// Capture quality the observation pipeline measured on the whole scope,
/// PCAP-PLAN-001 §4-A1.11 compatible extension.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CaptureQualityRow {
    pub truncated_records: u64,
    pub parse_failures: u64,
    pub mapping_issues: u64,
    pub validation_issues: u64,
    pub one_way_flows: u64,
    pub midstream_starts: u64,
    /// Interface-reported drops, `null` when the source never exposed them
    /// (SD-002 §8.6 forbids inventing them).
    pub interface_drops: Option<u64>,
}

/// UDP pseudo-session activity measured through the observation pipeline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UdpSummaryRow {
    pub pairs: usize,
    pub windows: usize,
    pub bidirectional_pairs: usize,
    pub folded_datagrams: u64,
    pub refused_datagrams: u64,
    pub released_windows: u64,
}

/// DNS exchange row rendered by `session_analyze` when exchange analysis is wired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DnsExchangeRow {
    pub transaction_id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<i64>,
    pub state: String,
}

/// TLS exchange row rendered by `session_analyze` when exchange analysis is wired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TlsExchangeRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    pub state: String,
    pub completion_confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<i64>,
}

/// HTTP exchange row rendered by `session_analyze` when exchange analysis is wired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HttpExchangeRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    pub state: String,
}

/// `traffic_get_statistics` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatisticsData {
    pub scope: ScopeRow,
    pub definitions: Definitions,
    pub totals: Totals,
    /// Bytes on the wire, which exceed `totals.bytes` when frames were truncated.
    pub original_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_by: Option<String>,
    pub groups: Vec<CategoryRow>,
    pub protocols: Vec<CategoryRow>,
    pub endpoints: Vec<CategoryRow>,
    pub ports: Vec<CategoryRow>,
    /// Measured bounds of the records read, `null` when none were read.
    pub time_range: TimeWindowRow,
    pub tracked_categories: usize,
    /// True when grouped rows do not cover every category in the scope.
    pub overflow: bool,
    pub completeness: String,
    pub records_processed: u64,
    pub records_failed: u64,
    pub termination_reason: String,
    /// Capture quality from the observation pipeline; omitted until a
    /// deployment wires one, keeping the pre-A1.11 payload byte-for-byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_quality: Option<CaptureQualityRow>,
    /// Statements about the observation limits that applied. Empty vector
    /// when the deployment never reached an observation path.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observation_limits: Vec<String>,
}

/// One bidirectional flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FlowRow {
    pub flow_id: String,
    pub endpoint_a: String,
    pub endpoint_b: String,
    pub protocol: String,
    pub bidirectional: bool,
    pub a_to_b: ComponentRow,
    pub b_to_a: ComponentRow,
    pub aggregate: ComponentRow,
    /// Behaviour facts the transport pipeline measured for this flow, only
    /// when the deployment wired an observation adapter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behaviour: Option<FlowBehaviourRow>,
}

/// Flow analysis payload, shared by the task result and its resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FlowData {
    pub scope: ScopeRow,
    pub grouping: String,
    pub flows: Vec<FlowRow>,
    /// Traffic attributed to a flow, overflow rows included.
    pub totals: Totals,
    /// Traffic belonging to flows the tracking cap left out.
    pub unreported: Totals,
    pub tracked_flows: usize,
    /// True when the reported rows cover every flow in the scope.
    pub exhaustive: bool,
    pub completeness: String,
    pub records_processed: u64,
    pub records_failed: u64,
    pub termination_reason: String,
    /// Statements about the observation limits that applied to every flow.
    /// Empty when no observation port was wired, so the pre-A1.11 shape is
    /// preserved byte-for-byte.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observation_limits: Vec<String>,
}

/// One observed TCP conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionRow {
    pub session_id: String,
    pub endpoint_a: String,
    pub endpoint_b: String,
    pub packets: u64,
    pub captured_bytes: u64,
    /// Handshake evidence actually recorded, never inferred.
    pub handshake_status: String,
    pub lifecycle_status: String,
    pub syn_packets: u64,
    pub syn_ack_packets: u64,
    pub fin_packets: u64,
    pub rst_packets: u64,
    pub retransmission_packets: u64,
    pub out_of_order_packets: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

/// Session counts grouped by observed state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SessionBreakdownRow {
    pub sessions: usize,
    pub handshake_observed: usize,
    pub handshake_incomplete: usize,
    pub handshake_not_observed: usize,
    pub closed_observed: usize,
    pub reset: usize,
    pub retransmission_packets: u64,
    pub out_of_order_packets: u64,
    pub truncated_packets: u64,
}

/// Session analysis payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionData {
    pub scope: ScopeRow,
    pub sessions: Vec<SessionRow>,
    pub totals: Totals,
    /// Records carrying no TCP session evidence to attribute.
    pub unattributed: u64,
    /// Traffic belonging to sessions the tracking cap left out.
    pub unreported: Totals,
    pub breakdown: SessionBreakdownRow,
    pub completeness: String,
    pub records_processed: u64,
    pub records_failed: u64,
    pub termination_reason: String,
    /// UDP pseudo-session activity observed on the scope; absent when no
    /// observation adapter was wired or no UDP traffic reached it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<UdpSummaryRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observation_limits: Vec<String>,
    /// DNS exchange rows; absent when exchange analysis was not wired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_exchanges: Option<Vec<DnsExchangeRow>>,
    /// TLS exchange rows; absent when exchange analysis was not wired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_exchanges: Option<Vec<TlsExchangeRow>>,
    /// HTTP exchange rows; absent when exchange analysis was not wired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_exchanges: Option<Vec<HttpExchangeRow>>,
}

/// `flow_analyze` and `session_analyze` payload: the accepted task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskAcceptedData {
    pub task_id: String,
    pub status: String,
    /// Which analysis was accepted, so a client knows what to poll for.
    pub kind: String,
}

/// Progress counters of a running task.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TaskProgressRow {
    pub processed: u64,
    pub failed: u64,
}

/// `task_get_status` and `task_cancel` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskStatusData {
    pub task_id: String,
    pub status: String,
    pub progress: TaskProgressRow,
    pub termination_reason: String,
    pub active: bool,
    /// Which analysis the task runs, when its body is known to the registry.
    pub kind: String,
    pub has_result: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
}

/// A page of a finished task's rows, read through a resource.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TaskResultData {
    pub task_id: String,
    pub status: String,
    /// `flows` or `sessions`, so a client knows which rows to expect.
    pub kind: String,
    pub items: Vec<serde_json::Value>,
    pub pagination: Pagination,
    pub completeness: String,
    pub records_processed: u64,
    pub records_failed: u64,
    pub termination_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_argument_keeps_the_documented_names_optional() {
        let args: PacketPageArgs =
            serde_json::from_str(r#"{"capture_id":"captures/a.pcap"}"#).expect("minimal");
        assert_eq!(args.capture_id, "captures/a.pcap");
        assert!(args.limit.is_none());
        assert!(args.offset.is_none());
        assert!(args.display_filter.is_none());
        assert!(args.time_range.is_none());
        assert!(args.endpoint.is_none());
    }

    #[test]
    fn a_window_is_carried_as_text_only_the_server_parses() {
        let args: StatisticsArgs = serde_json::from_str(
            r#"{"capture_id":"a.pcap","time_range":{"start":"2026-11-20T08:00:00Z"}}"#,
        )
        .expect("half-open window");
        let window = args.time_range.expect("present");
        assert_eq!(window.start.as_deref(), Some("2026-11-20T08:00:00Z"));
        assert_eq!(window.end, None);
    }

    #[test]
    fn totals_flatten_into_a_ranked_row() {
        let row = CategoryRow {
            label: "tcp".to_owned(),
            totals: Totals {
                packets: 3,
                bytes: 30,
            },
            overflow: false,
        };
        let value = serde_json::to_value(row).expect("serializable");
        assert_eq!(value["label"], "tcp");
        assert_eq!(value["packets"], 3);
        assert_eq!(value["bytes"], 30);
        assert_eq!(value["overflow"], false);
    }

    #[test]
    fn absent_facts_render_as_null_not_as_a_guess() {
        let info = CaptureInfoData {
            capture_id: "a.pcap".to_owned(),
            file_name: "a.pcap".to_owned(),
            file_size: 24,
            format: "pcap".to_owned(),
            link_type: None,
            packet_count: None,
            capture_start_time: None,
            capture_end_time: None,
            status: "available".to_owned(),
        };
        let value = serde_json::to_value(info).expect("serializable");
        for field in [
            "link_type",
            "packet_count",
            "capture_start_time",
            "capture_end_time",
        ] {
            assert!(value[field].is_null(), "{field} must stay null: {value}");
        }
    }

    #[test]
    fn a_protocol_tree_keeps_its_nesting() {
        let layer = ProtocolLayerRow {
            name: "ip".to_owned(),
            show_name: Some("Internet Protocol".to_owned()),
            fields: vec![ProtocolFieldRow {
                name: "ip.src".to_owned(),
                value: "10.0.0.1".to_owned(),
            }],
            children: vec![ProtocolLayerRow {
                name: "tcp".to_owned(),
                show_name: None,
                fields: Vec::new(),
                children: Vec::new(),
            }],
        };
        let value = serde_json::to_value(layer).expect("serializable");
        assert_eq!(value["children"][0]["name"], "tcp");
        assert!(
            value["show_name"].get("0").is_none(),
            "a nameless layer stays absent"
        );
        assert_eq!(value["fields"][0]["value"], "10.0.0.1");
    }

    #[test]
    fn the_schema_version_is_the_documented_one() {
        assert_eq!(SCHEMA_VERSION, "1.0.0");
    }
}
