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
    #[schemars(
        description = "Identifier returned by flow_analyze, session_analyze or anomaly_detect"
    )]
    pub task_id: String,
}

/// Protocol anomaly detection over a scope, accepted as a task.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct AnomalyArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "Wireshark display filter")]
    pub display_filter: Option<String>,
    #[schemars(description = "Left-closed, right-open time window")]
    pub time_range: Option<TimeRangeArgs>,
    #[schemars(description = "Restrict to one communication partner, ip[:port]")]
    pub endpoint: Option<String>,
    #[schemars(
        description = "Protocol families to judge: tcp, dns, tls, http, capture; omit for all"
    )]
    pub protocols: Option<Vec<String>>,
    #[schemars(description = "Anomaly types to judge, by their documented label; omit for all")]
    pub anomaly_types: Option<Vec<String>>,
    #[schemars(
        description = "Named detection profile; it selects thresholds, never which rules exist"
    )]
    pub profile: Option<String>,
    #[schemars(description = "How many ranked anomalies to report")]
    pub top_n: Option<u64>,
    #[schemars(description = "How many records the caller agrees to have measured")]
    pub record_limit: Option<u64>,
}

/// One piece of evidence a previous conclusion cited.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct EvidenceArgs {
    #[schemars(description = "Evidence identifier an anomaly reported, as evd-nnnnn")]
    pub evidence_id: String,
    #[schemars(description = "Re-read the frame's decoded protocol tree from the engine")]
    pub include_packet_details: Option<bool>,
    #[schemars(description = "Flatten the re-read tree into dotted-path fields and values")]
    pub include_protocol_fields: Option<bool>,
    #[schemars(description = "List the conclusions and provenance that cite this evidence")]
    pub include_related_events: Option<bool>,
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
    /// The offset that continues this page when `has_more` holds
    /// (PCAP-SD-010 §10.3's explicit truncation marker); absent when the
    /// page is the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<u64>,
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

/// One stage's recorded attempt in a task's history (PCAP-SD-009 §11.1):
/// which stage, what state it reached, which try, and why it stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StageRow {
    pub stage_id: String,
    pub state: String,
    pub attempt: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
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
    /// The task's stage history (PCAP-SD-009 §11.1), in chain order; absent
    /// while no run has reported its attempts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageRow>,
}

/// A page of a finished task's rows, read through a resource.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TaskResultData {
    pub task_id: String,
    pub status: String,
    /// `flows`, `sessions` or `anomalies`, so a client knows which rows to expect.
    pub kind: String,
    pub items: Vec<serde_json::Value>,
    pub pagination: Pagination,
    pub completeness: String,
    pub records_processed: u64,
    pub records_failed: u64,
    pub termination_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Counts a detection report prints before it lists anything; absent for
    /// the analyses that have no such summary, keeping their payload byte-for-byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<DetectionSummaryData>,
    /// Which rules judged and which could not, so an empty anomaly list is
    /// never read as a proven absence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<DetectionCoverageData>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relations: Vec<AnomalyRelationRow>,
    /// The findings the listed anomalies rest on, capped and stated when the
    /// cap binds. A finding is what cites frames, so this is the layer a client
    /// needs to walk from a conclusion back to its evidence. On a diagnosis
    /// page these are the detection findings the diagnosis judged.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<FindingRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    /// The hypotheses a diagnosis ranked, absent for the analyses that have
    /// none (PCAP-SD-006 §4.4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hypotheses: Option<Vec<HypothesisRow>>,
    /// The timeline events a diagnosis's claims point into; the events
    /// themselves are the timeline engine's, never re-told here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline: Option<Vec<TimelineEventRefRow>>,
    /// The evidence a diagnosis cites, re-readable through `evidence_get`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_refs: Option<Vec<DiagnosisEvidenceRow>>,
    /// The recommendations the diagnosis tied to its findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendations: Option<Vec<RecommendationRow>>,
    /// The diagnosis's overall status, in the SD vocabulary; absent for the
    /// analyses that have no diagnosis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overall_status: Option<String>,
    /// The REQ-006 §9.2 status derived from the primary finding (§11.6);
    /// absent for the analyses that have no diagnosis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement_status: Option<String>,
    /// The REQ-006 §3.1.2 domain derived from the primary finding (§11.6);
    /// absent for the analyses that have no diagnosis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement_fault_domain: Option<String>,
}

/// How much a conclusion can be trusted, stated apart from how much it matters
/// (PCAP-SD-005 §13, §14: two judgements, never one substituted for the other).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ConfidenceRow {
    pub level: String,
    pub score: f64,
    /// What raised or lowered the band, so a reader sees why it is what it is.
    pub factors: Vec<String>,
}

/// One aggregated anomaly: the phenomenon, not one rule's output.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct AnomalyRow {
    pub anomaly_id: u64,
    pub anomaly_type: String,
    pub category: String,
    pub severity: String,
    pub confidence: ConfidenceRow,
    pub lifecycle_state: String,
    pub first_observed_at: Option<String>,
    pub last_observed_at: Option<String>,
    /// Typed entity keys the anomaly was observed on, as the domain renders them.
    pub affected_entities: Vec<String>,
    /// Findings gathered under this anomaly.
    pub findings: Vec<u64>,
    /// Evidence ids cited by those findings, readable through `evidence_get`.
    pub evidence: Vec<String>,
    /// What weighs against this conclusion (§16.5), kept beside it rather than
    /// instead of it: the anomaly is still reported, its evaluation is what
    /// moved, and every record stays in the report as the audit trail.
    pub counter_evidence: Vec<CounterEvidenceRow>,
}

/// One record weighing against a conclusion (PCAP-SD-005 §16.5). `impact` is
/// the named situation, `description` what was observed, and `evidence_id`
/// present when a frame carries the record and readable through `evidence_get`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct CounterEvidenceRow {
    pub impact: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    /// The frame the record was read from, when one carries it. A capture-wide
    /// statement — the read stopped, the copy is mirrored — names no single
    /// frame, and says so rather than citing one that proves nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<EvidenceReferenceRow>,
}

/// The frame locator one piece of evidence names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EvidenceReferenceRow {
    pub capture_id: String,
    pub packet_number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_range: Option<[u32; 2]>,
}

/// One rule's numbered output about one entity.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FindingRow {
    pub finding_id: u64,
    pub rule_id: String,
    pub rule_version: String,
    pub anomaly_type: String,
    pub severity: String,
    pub confidence: ConfidenceRow,
    pub quality: String,
    pub affected_entity: String,
    pub description: String,
    pub explanation: String,
    pub detected_at: Option<String>,
    /// The window the finding observed, with either bound absent when the
    /// facts behind it never stated one.
    pub observed_time_range: Option<TimeWindowRow>,
    pub evidence: Vec<EvidenceReferenceRow>,
    /// The §16.5 records this finding raised against its own conclusion. The
    /// anomaly they fold into restates them with the id the run issued.
    pub counter_evidence: Vec<CounterEvidenceRow>,
    /// The numbers that tripped the rule, keyed by the rules' fixed vocabulary.
    pub attributes: serde_json::Value,
}

/// How two reported anomalies relate (§15.4). A `potentially_causes` edge is a
/// stated hypothesis, never a proven causal claim.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AnomalyRelationRow {
    pub source_anomaly_id: u64,
    pub target_anomaly_id: u64,
    pub relation_type: String,
}

/// One label and how many times it appeared in a report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CountRow {
    pub label: String,
    pub count: usize,
}

/// The counts a detection report prints first (§18.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DetectionSummaryData {
    pub anomalies: usize,
    pub findings: usize,
    pub duplicates: usize,
    pub outside_time_range: usize,
    pub by_severity: Vec<CountRow>,
    pub by_category: Vec<CountRow>,
    pub by_type: Vec<CountRow>,
    pub rules_executed: usize,
    pub rules_total: usize,
    pub peak_severity: Option<String>,
    /// The rule set version that judged, part of what makes a run replayable.
    pub rule_set_version: String,
    /// The configuration the findings were judged under, so a report states the
    /// thresholds' owning snapshot instead of only their output (§23.4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<DetectionSettingsData>,
}

/// The effective detection configuration one run judged under: the rule set
/// version, how many rules its configuration left enabled, and the §19.1
/// bounds it executed within. Stating the bounds is what lets a reader tell a
/// complete report from one a bound truncated (§19.3 forbids the silent kind).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DetectionSettingsData {
    pub rule_set_version: String,
    pub rules_total: usize,
    pub rules_enabled: usize,
    pub max_concurrent_rules: usize,
    pub max_pending_findings: usize,
    pub max_findings_per_entity: usize,
    pub max_evidence_per_finding: usize,
    pub max_correlation_candidates: usize,
    /// The duration budget in milliseconds; `null` when the run is bounded by
    /// its own task lifecycle instead (§19.1, shipped state until A5.7).
    pub maximum_execution_duration_ms: Option<u64>,
}

/// One rule's place in the run's coverage.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RuleCoverageRow {
    pub rule_id: String,
    pub name: String,
    pub version: String,
    pub anomaly_type: String,
    /// `judged_clean`, `detected`, `partially_judged`, `not_executed` or
    /// `insufficient_data` — only the first may support an absence claim.
    pub status: String,
    pub detail: String,
}

/// What the run judged and what it could not (§18).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DetectionCoverageData {
    pub total_rules: usize,
    pub executed: usize,
    pub judged_clean: usize,
    pub detected: usize,
    pub partially_judged: usize,
    pub not_executed: usize,
    pub insufficient_data: usize,
    pub candidates: usize,
    pub findings: usize,
    pub duplicates: usize,
    /// Share of the rule set that reached a judgement.
    pub ratio: f64,
    pub statement: String,
    /// Types every rule watching them judged cleanly: the only absences claimed.
    pub proven_absent_types: Vec<String>,
    pub rules: Vec<RuleCoverageRow>,
}

/// `anomaly_detect` payload: the accepted task, and the report it will produce.
///
/// The detection has not finished when the task is accepted, so `anomalies`,
/// `summary` and `coverage` are `null` rather than empty: an empty list would
/// read as "no anomaly was found", which §18.2 forbids until rules judged.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct AnomalyData {
    pub task_id: String,
    pub status: String,
    pub kind: String,
    pub anomalies: Option<Vec<AnomalyRow>>,
    pub summary: Option<DetectionSummaryData>,
    pub coverage: Option<DetectionCoverageData>,
    pub limitations: Vec<String>,
}

/// `troubleshooting_analyze` arguments: the diagnosis judges the finished
/// detection over one scope (PCAP-REQ-006 §2, MCP-T12).
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct TroubleshootingArgs {
    #[schemars(description = "Capture identifier: a path relative to a configured capture root")]
    pub capture_id: String,
    #[schemars(description = "Wireshark display filter")]
    pub display_filter: Option<String>,
    #[schemars(description = "Left-closed, right-open time window")]
    pub time_range: Option<TimeRangeArgs>,
    #[schemars(description = "Restrict to one communication partner, ip[:port]")]
    pub endpoint: Option<String>,
    #[schemars(description = "How many records the caller agrees to have measured")]
    pub record_limit: Option<u64>,
}

/// One candidate hypothesis of a diagnosis, with the lifecycle state the
/// evidence verdict moved it to and the score context that ordered it
/// (PCAP-SD-006 §4.4, §7.5): a score orders candidates, it is never a
/// probability, and equal scores keep every candidate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HypothesisRow {
    pub hypothesis_id: String,
    /// The template that generated it, absent for manually built hypotheses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_rule: Option<String>,
    pub fault_domain: String,
    pub root_cause_category: String,
    pub title: String,
    pub description: String,
    /// `GENERATED`, `EVALUATING`, `SUPPORTED`, `WEAKENED`, `REJECTED`,
    /// `INCONCLUSIVE`, `SELECTED` or `SUPERSEDED`.
    pub status: String,
    /// `low`, `medium`, `high` or `unassessable`: a confidence band, never a
    /// probability (PCAP-SD-006 §9.1).
    pub confidence: String,
    pub supporting_evidence: Vec<String>,
    pub contradicting_evidence: Vec<String>,
    /// What the evaluation needed but could not observe.
    pub missing_evidence: Vec<String>,
    /// Assumptions the hypothesis rests on, stated explicitly.
    pub assumptions: Vec<String>,
    /// Position in the ranking, absent when the run never ranked it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rank: Option<u64>,
    /// `net_score = support − counter`: orders candidates, never a probability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_score: Option<i64>,
    /// Whether competition selected this hypothesis as the primary one.
    pub selected: bool,
}

/// One diagnostic conclusion. The SD vocabulary travels with the REQ-006
/// presentation names mapped beside it (PCAP-PLAN-001 §11.6): a client that
/// speaks REQ names reads `requirement_*`, a client that speaks SD names
/// reads the rest, and neither can mistake one for the other.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DiagnosticFindingRow {
    pub finding_id: String,
    pub title: String,
    pub symptom: String,
    pub conclusion: String,
    pub fault_domain: String,
    /// The REQ-006 §3.1.2 domain name this fault domain maps to.
    pub requirement_fault_domain: String,
    /// `CONFIRMED_WITHIN_CAPTURE`, `STRONGLY_SUPPORTED` or `INDETERMINATE`.
    pub finding_type: String,
    /// The REQ-006 §9.2 status this finding type maps to.
    pub requirement_status: String,
    pub severity: String,
    /// `low`, `medium`, `high` or `unassessable`.
    pub confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_hypothesis_id: Option<String>,
    pub alternative_hypotheses: Vec<String>,
    pub supporting_evidence: Vec<String>,
    pub contradicting_evidence: Vec<String>,
    /// Why the conclusion is INDETERMINATE, when it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indeterminate_reason: Option<String>,
}

/// One recommendation, stated in both vocabularies (§11.6): the SD kind it
/// was formed from, and the REQ-006 §8 kind a REQ-speaking client expects.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RecommendationRow {
    pub kind: String,
    pub requirement_kind: String,
    pub description: String,
    pub linked_evidence: Vec<String>,
}

/// One timeline event a diagnosis's claims point into. A diagnosis reserves
/// the reference; the timeline engine owns the event itself, so the row is
/// the pointer and never a re-telling of the event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TimelineEventRefRow {
    pub event_id: String,
}

/// One citation a diagnosis made, readable back through `evidence_get`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DiagnosisEvidenceRow {
    pub evidence_id: String,
    pub capture_id: String,
    pub packet_number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_range: Option<[u32; 2]>,
}

/// `troubleshooting_analyze` payload: the accepted task, and the diagnosis it
/// has not produced yet.
///
/// The seven report sections stay `null` rather than empty lists (the same
/// rule `anomaly_detect` follows): nothing has been judged, and an empty list
/// would claim the diagnosis found no hypothesis when it has not run at all.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct TroubleshootingData {
    pub task_id: String,
    pub status: String,
    pub kind: String,
    /// The detection findings the diagnosis judged.
    pub anomalies: Option<Vec<FindingRow>>,
    pub hypotheses: Option<Vec<HypothesisRow>>,
    pub findings: Option<Vec<DiagnosticFindingRow>>,
    pub timeline: Option<Vec<TimelineEventRefRow>>,
    pub evidence_refs: Option<Vec<DiagnosisEvidenceRow>>,
    pub recommendations: Option<Vec<RecommendationRow>>,
    pub limitations: Vec<String>,
}

/// What a stored evidence reference is, as the repository recorded it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EvidenceRow {
    pub evidence_id: String,
    pub capture_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub evidence_type: String,
    /// The object the evidence points at, by its own identifier.
    pub source_type: String,
    pub source_id: String,
    pub observed_at: Option<String>,
    pub description: String,
    pub quality: String,
    /// Invalid evidence is recorded but never stands behind a conclusion.
    pub admissible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation: Option<DerivationRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// How an evidence came to exist, cited by id rather than copied.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DerivationRow {
    pub producer: String,
    pub inputs: Vec<String>,
}

/// Whether the recorded reference still names its object (§3.4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TraceabilityRow {
    /// `resolves`, `invalid` or `unverifiable`: the last is stated, never
    /// silently promoted to the first.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One conclusion that cites this evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RelatedAnomalyRow {
    pub anomaly_id: u64,
    pub anomaly_type: String,
    pub severity: String,
    /// Which of that anomaly's findings cited this very frame.
    pub finding_ids: Vec<u64>,
    pub rule_ids: Vec<String>,
}

/// What produced the citation, so a re-read knows which judgement it rests on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ProvenanceRow {
    pub capture_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub rule_ids: Vec<String>,
    pub rule_set_version: String,
}

/// `evidence_get` payload: one citation read back.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct EvidenceData {
    pub evidence: EvidenceRow,
    pub traceability: TraceabilityRow,
    pub packet_references: Vec<EvidenceReferenceRow>,
    /// Re-read decode tree, present only when asked for and re-readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_details: Option<PacketDetailData>,
    pub protocol_fields: Vec<ProtocolFieldRow>,
    pub related_anomalies: Vec<RelatedAnomalyRow>,
    /// Hypotheses are the diagnosis layer's output; until a run records any,
    /// this is empty and `limitations` says why it is not a proven absence.
    pub related_hypotheses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ProvenanceRow>,
    pub limitations: Vec<String>,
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

    #[test]
    fn an_accepted_detection_reports_nothing_as_null_not_as_empty() {
        let data = AnomalyData {
            task_id: "task-0001".to_owned(),
            status: "running".to_owned(),
            kind: "anomalies".to_owned(),
            ..AnomalyData::default()
        };
        let value = serde_json::to_value(&data).expect("serializable");
        for field in ["anomalies", "summary", "coverage"] {
            assert!(
                value[field].is_null(),
                "{field} must stay null until rules judged: {value}"
            );
        }
    }

    #[test]
    fn a_detection_page_carries_the_sections_a_flow_page_never_had() {
        let page = TaskResultData {
            task_id: "task-0001".to_owned(),
            status: "completed".to_owned(),
            kind: "anomalies".to_owned(),
            items: Vec::new(),
            pagination: Pagination {
                offset: 0,
                limit: 20,
                returned: 0,
                has_more: false,
                continuation: None,
            },
            completeness: "complete".to_owned(),
            records_processed: 10,
            records_failed: 0,
            termination_reason: "exhausted".to_owned(),
            error: None,
            summary: None,
            coverage: None,
            relations: Vec::new(),
            findings: Vec::new(),
            limitations: Vec::new(),
            hypotheses: None,
            timeline: None,
            evidence_refs: None,
            recommendations: None,
            overall_status: None,
            requirement_status: None,
            requirement_fault_domain: None,
        };
        let value = serde_json::to_value(&page).expect("serializable");
        assert!(
            value.get("summary").is_none()
                && value.get("findings").is_none()
                && value.get("hypotheses").is_none()
                && value.get("requirement_status").is_none(),
            "an empty section is skipped, so older payloads keep their shape"
        );
    }

    #[test]
    fn a_pending_troubleshooting_reports_nothing_as_null_not_as_empty() {
        let data = TroubleshootingData {
            task_id: "task-0001".to_owned(),
            status: "running".to_owned(),
            kind: "diagnosis".to_owned(),
            ..TroubleshootingData::default()
        };
        let value = serde_json::to_value(&data).expect("serializable");
        for field in [
            "anomalies",
            "hypotheses",
            "findings",
            "timeline",
            "evidence_refs",
            "recommendations",
        ] {
            assert!(
                value[field].is_null(),
                "{field} must stay null until the diagnosis has judged: {value}"
            );
        }
        assert!(
            value["limitations"]
                .as_array()
                .expect("a list, even an empty one")
                .is_empty(),
            "the pending answer states no limitation yet; the tool fills the reading pointer"
        );
    }

    #[test]
    fn a_troubleshooting_request_carries_only_the_documented_narrowing() {
        let args: TroubleshootingArgs =
            serde_json::from_str(r#"{"capture_id":"a.pcap","record_limit":1000}"#)
                .expect("minimal");
        assert_eq!(args.capture_id, "a.pcap");
        assert_eq!(args.record_limit, Some(1_000));
        assert!(args.display_filter.is_none());
        assert!(args.time_range.is_none());
        assert!(args.endpoint.is_none());
    }

    #[test]
    fn an_evidence_request_defaults_to_reading_the_reference_only() {
        let args: EvidenceArgs =
            serde_json::from_str(r#"{"evidence_id":"evd-00001"}"#).expect("minimal");
        assert_eq!(args.evidence_id, "evd-00001");
        assert!(args.include_packet_details.is_none());
        assert!(args.include_protocol_fields.is_none());
        assert!(args.include_related_events.is_none());
    }

    #[test]
    fn an_anomaly_request_keeps_the_optional_narrowing_optional() {
        let args: AnomalyArgs =
            serde_json::from_str(r#"{"capture_id":"a.pcap","protocols":["dns"]}"#)
                .expect("minimal");
        assert_eq!(args.protocols.expect("one family"), vec!["dns".to_owned()]);
        assert!(args.anomaly_types.is_none());
        assert!(args.profile.is_none());
        assert!(args.display_filter.is_none());
    }
}
