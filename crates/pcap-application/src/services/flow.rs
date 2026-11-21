//! Flow analysis over one scope: `flow_analyze`, run as a task.
//!
//! Flows are the domain's bidirectional pairs, so a direction that was observed
//! is never folded away. The accumulator is bounded by the number of records the
//! analysis agreed to read; past its own tracking cap a record still contributes
//! to the totals, which keeps the reported traffic exact while the flow list
//! stays honest about not being exhaustive.
use crate::execution::registry::{ProgressReporter, TaskCompletion, TaskResult};
use crate::execution::scan::scan;
use crate::execution::transport::{
    analyse_transport, TransportAnalysisConfig, TransportAnalysisOutcome,
};
use crate::services::{observation_stream, record_stream, AggregateLimits, RequestScope};
use pcap_contracts::{FlowRequest, GROUP_BY_FIVE_TUPLE};
use pcap_domain::{
    flow_key, rank_flows, AnalysisResult, BidirectionalFlow, ByteCount, CategoryTotals,
    Completeness, FlowKey, PacketRecord, TaskProgress, TerminationReason,
};
use pcap_ports::{AnalysisError, PacketAnalyzer, PacketObservationAnalyzer};
use std::collections::HashMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Ranked flows over a scope, with the coverage their reading measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowAnalysis {
    pub result: AnalysisResult,
    /// Heaviest flows, ranked by the domain rule.
    pub flows: Vec<BidirectionalFlow>,
    /// Traffic attributed to a flow, overflow included.
    pub totals: CategoryTotals,
    /// Distinct flows tracked while reading.
    pub tracked_flows: usize,
    /// Records belonging to flows the tracking cap left out.
    pub unreported: CategoryTotals,
    /// Rows this analysis reports at most.
    pub top_n: usize,
    /// Behaviour facts, connection lifecycle and capture quality measured
    /// through the observation port, absent when the deployment disabled it
    /// (PCAP-PLAN-001 §4-A1.11 compatible extension).
    pub transport: Option<TransportAnalysisOutcome>,
}

impl FlowAnalysis {
    /// An analysis that measured nothing, used by the task tests.
    pub fn empty() -> Self {
        Self {
            result: AnalysisResult::unknown(
                pcap_domain::AnalysisScope::new("unknown"),
                TerminationReason::Unknown,
            ),
            flows: Vec::new(),
            totals: CategoryTotals::default(),
            tracked_flows: 0,
            unreported: CategoryTotals::default(),
            top_n: 0,
            transport: None,
        }
    }

    /// What the task body reports when it stops, so the registry can record the
    /// terminal state from the measured end of reading.
    pub fn completion(&self) -> TaskCompletion {
        TaskCompletion {
            termination: self.result.termination_reason,
            progress: TaskProgress::new(self.result.records_processed, self.result.records_failed),
            result: Some(TaskResult::Flows(Arc::new(self.clone()))),
        }
    }

    /// True when the reported rows cover every flow the scope contained.
    pub fn is_exhaustive(&self) -> bool {
        self.unreported.is_empty() && matches!(self.result.completeness, Completeness::Complete)
    }

    /// One page of ranked flows, so a large result can be read in slices.
    pub fn page(&self, offset: usize, limit: usize) -> (Vec<BidirectionalFlow>, bool) {
        let end = offset.saturating_add(limit);
        let has_more = self.flows.len() > end;
        let slice = self
            .flows
            .iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect::<Vec<_>>();
        (slice, has_more)
    }
}

/// Groups records into bidirectional flows with a bounded memory footprint.
#[derive(Clone, Debug)]
pub struct FlowAccumulator {
    max_tracked: usize,
    top_n: usize,
    flows: HashMap<FlowKey, BidirectionalFlow>,
    totals: CategoryTotals,
    unreported: CategoryTotals,
    /// Set once a flow could not be tracked because the cap was full.
    capped: bool,
}

impl FlowAccumulator {
    pub fn new(max_tracked: usize, top_n: usize) -> Self {
        Self {
            max_tracked: max_tracked.max(1),
            top_n: top_n.max(1),
            flows: HashMap::new(),
            totals: CategoryTotals::default(),
            unreported: CategoryTotals::default(),
            capped: false,
        }
    }

    /// Absorbs one record. Records that are not part of any flow (an endpoint is
    /// unknown, or a pair addresses itself) are simply not flow traffic.
    pub fn observe(&mut self, record: &PacketRecord) {
        let Ok(Some(key)) = flow_key(record) else {
            return;
        };
        self.totals.add(record.captured_length);
        let canonical = key.canonical();
        if let Some(flow) = self.flows.get_mut(&canonical) {
            flow.observe(key.direction, record.timestamp, record.captured_length);
            return;
        }
        if self.flows.len() >= self.max_tracked {
            self.unreported.add(record.captured_length);
            self.capped = true;
            return;
        }
        let mut flow = BidirectionalFlow::new(&canonical);
        flow.observe(key.direction, record.timestamp, record.captured_length);
        self.flows.insert(canonical, flow);
    }

    pub fn tracked_flows(&self) -> usize {
        self.flows.len()
    }

    /// A tracked cap makes the flow list partial whatever the stream did, so the
    /// scope is reported as having hit an output limit.
    pub fn termination_for(&self, measured: TerminationReason) -> TerminationReason {
        if self.capped
            && matches!(
                measured,
                TerminationReason::Exhausted | TerminationReason::RecordLimit
            )
        {
            TerminationReason::OutputLimit
        } else {
            measured
        }
    }

    pub fn report(self, result: AnalysisResult) -> FlowAnalysis {
        let tracked = self.flows.len();
        let flows: Vec<BidirectionalFlow> = self.flows.values().cloned().collect();
        FlowAnalysis {
            result,
            flows: rank_flows(&flows, self.top_n),
            totals: self.totals,
            tracked_flows: tracked,
            unreported: self.unreported,
            top_n: self.top_n,
            transport: None,
        }
    }
}

/// Flow use case over the packet port.
pub struct FlowService {
    analyzer: Arc<dyn PacketAnalyzer>,
    observation: Option<Arc<dyn PacketObservationAnalyzer>>,
    limits: AggregateLimits,
}

impl FlowService {
    pub fn new(analyzer: Arc<dyn PacketAnalyzer>) -> Self {
        Self {
            analyzer,
            observation: None,
            limits: AggregateLimits::default(),
        }
    }

    /// Adds the observation port the transport pipeline reads through.
    /// Without it the analysis reports the same fields as before, so a
    /// deployment that has not wired a tshark observation adapter stays
    /// byte-for-byte compatible with the pre-A1.11 output.
    #[must_use]
    pub fn with_observation(mut self, observation: Arc<dyn PacketObservationAnalyzer>) -> Self {
        self.observation = Some(observation);
        self
    }

    pub fn with_limits(mut self, limits: AggregateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Reads the whole scope in one go, for callers that wait for the answer.
    pub async fn execute(
        &self,
        request: &FlowRequest,
        cancel: CancellationToken,
    ) -> Result<FlowAnalysis, AnalysisError> {
        self.run(request, cancel, None).await
    }

    /// Runs the aggregation as a task body, publishing live progress.
    pub async fn run(
        &self,
        request: &FlowRequest,
        cancel: CancellationToken,
        progress: Option<&ProgressReporter>,
    ) -> Result<FlowAnalysis, AnalysisError> {
        let scope = RequestScope::from_parts(
            request.capture_id.clone(),
            request.display_filter.clone(),
            request.time_range.clone(),
            request.endpoint.clone(),
        );
        let filter = scope.engine_filter(None)?;
        validate_grouping(request.grouping.as_deref())?;
        let budget = self.limits.record_budget(request.record_limit);
        let top_n = self.limits.top_n(request.top_n, self.limits.max_top_flows);
        let mut accumulator = FlowAccumulator::new(self.limits.max_tracked_flows, top_n);
        let stream = record_stream(
            self.analyzer.as_ref(),
            &scope.source,
            filter.clone(),
            Some(budget.saturating_add(1)),
            cancel.clone(),
        );
        let report = scan(stream, Some(budget), progress, |record| {
            accumulator.observe(record)
        })
        .await?;
        // The transport pipeline reads the same scope through the observation
        // port; when no port is configured the analysis behaves exactly as it
        // did before A1.11 and reports the record-scan outcome alone.
        let transport = match self.observation.as_ref() {
            Some(port) => {
                let events = observation_stream(
                    port.as_ref(),
                    &scope.source,
                    filter.clone(),
                    Some(budget.saturating_add(1)),
                    cancel,
                );
                Some(analyse_transport(events, TransportAnalysisConfig::default()).await)
            }
            None => None,
        };
        let result = report
            .result(scope.scope(filter.as_deref(), Some(budget)))
            .with_termination(accumulator.termination_for(report.termination));
        let mut analysis = accumulator.report(result);
        analysis.transport = transport;
        Ok(analysis)
    }
}

/// Only the five-tuple rule is defined; anything else is refused, not guessed.
fn validate_grouping(value: Option<&str>) -> Result<(), AnalysisError> {
    match value.filter(|text| !text.trim().is_empty()) {
        Some(text) if text.eq_ignore_ascii_case(GROUP_BY_FIVE_TUPLE) => Ok(()),
        Some(text) => Err(AnalysisError::InvalidArgument(format!(
            "grouping {text:?} is not supported; use {GROUP_BY_FIVE_TUPLE}"
        ))),
        None => Ok(()),
    }
}

/// Bytes attributed to a flow, kept separate from the on-the-wire count.
pub fn flow_bytes(flow: &BidirectionalFlow) -> ByteCount {
    flow.aggregate().bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{
        loopback_record, record_between, stream_failure, unknown_endpoint_record, FakeAnalyzer,
        Recording,
    };
    use pcap_contracts::{EndpointSelector, TimeRange};
    use pcap_domain::{
        AnalysisScope, DirectionalComponent, Endpoint, FlowDirection, PacketCount, Timestamp,
    };
    use pcap_ports::AnalysisErrorKind;

    fn tcp(source: &str, sport: u16, destination: &str, dport: u16, bytes: u64) -> PacketRecord {
        record_between(
            1,
            Endpoint::network(source, Some(sport)),
            Endpoint::network(destination, Some(dport)),
            "frame:eth:ip:tcp",
            bytes,
            1_700_000_000_000_000,
        )
    }

    fn service(records: Vec<PacketRecord>, max_tracked: usize) -> (FlowService, Recording) {
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(
            FakeAnalyzer::replaying(records.into_iter().map(Ok).collect())
                .with_recording(recorder.clone()),
        );
        (
            FlowService::new(analyzer).with_limits(AggregateLimits {
                max_records: 100,
                max_top_flows: 2,
                max_tracked_flows: max_tracked,
                ..AggregateLimits::default()
            }),
            recorder,
        )
    }

    fn request() -> FlowRequest {
        FlowRequest::new("captures/a.pcap")
    }

    #[tokio::test]
    async fn both_directions_land_on_one_flow() {
        let records = vec![
            tcp("10.0.0.1", 1234, "10.0.0.2", 443, 100),
            tcp("10.0.0.2", 443, "10.0.0.1", 1234, 25),
        ];
        let (service, recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("flows");
        assert_eq!(
            analysis.flows.len(),
            1,
            "the pair is one bidirectional flow"
        );
        let flow = &analysis.flows[0];
        assert_eq!(flow.a_to_b.bytes, ByteCount(100));
        assert_eq!(flow.b_to_a.bytes, ByteCount(25));
        assert_eq!(
            flow.aggregate(),
            DirectionalComponent {
                packets: PacketCount(2),
                bytes: ByteCount(125),
                first_seen: Timestamp::micros(1_700_000_000_000_000),
                last_seen: Timestamp::micros(1_700_000_000_000_000),
                // The record path never states a payload length, so the
                // payload totals stay unmeasured rather than zero.
                payload_bytes: None,
                unique_payload_bytes: None,
            }
        );
        assert!(flow.is_bidirectional());
        assert!(analysis.is_exhaustive());
        assert_eq!(analysis.result.records_processed, PacketCount(2));
        assert_eq!(recorder.queries()[0].record_limit, Some(101));
    }

    #[tokio::test]
    async fn flows_are_ranked_and_capped_at_top_n() {
        let records = vec![
            tcp("10.0.0.1", 1, "10.0.0.2", 2, 10),
            tcp("10.0.0.3", 1, "10.0.0.4", 2, 500),
            tcp("10.0.0.5", 1, "10.0.0.6", 2, 50),
        ];
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("flows");
        assert_eq!(analysis.flows.len(), 2, "two rows of the three flows");
        assert_eq!(analysis.flows[0].aggregate().bytes, ByteCount(500));
        assert_eq!(analysis.tracked_flows, 3, "all three were measured");
        assert_eq!(
            analysis.totals.bytes,
            ByteCount(560),
            "the totals cover them all"
        );
        let top_one = service
            .execute(&request().with_top_n(Some(1)), CancellationToken::new())
            .await
            .expect("one row");
        assert_eq!(top_one.flows.len(), 1);
    }

    #[tokio::test]
    async fn records_outside_any_flow_are_not_invented_into_one() {
        let records = vec![
            unknown_endpoint_record(1),
            loopback_record(2),
            tcp("10.0.0.1", 1, "10.0.0.2", 2, 10),
        ];
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("flows");
        assert_eq!(analysis.flows.len(), 1);
        assert_eq!(
            analysis.totals.bytes,
            ByteCount(10),
            "only flow traffic counts"
        );
        assert_eq!(
            analysis.result.records_processed,
            PacketCount(3),
            "all three were read"
        );
    }

    #[tokio::test]
    async fn a_tracking_cap_makes_the_flow_list_partial() {
        let records: Vec<PacketRecord> = (0..5)
            .map(|index| tcp(&format!("10.0.0.{index}"), 1, "10.0.0.99", 2, 10))
            .collect();
        let (service, _recorder) = service(records, 2);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("flows");
        assert_eq!(analysis.tracked_flows, 2);
        assert_eq!(analysis.unreported.packets, PacketCount(3));
        assert!(!analysis.is_exhaustive());
        assert_eq!(
            analysis.result.termination_reason,
            TerminationReason::OutputLimit
        );
        assert_eq!(analysis.result.completeness, Completeness::Partial);
        assert_eq!(
            analysis.totals.packets,
            PacketCount(5),
            "no traffic is lost"
        );
    }

    #[tokio::test]
    async fn an_unsupported_grouping_is_refused() {
        let (service, recorder) = service(vec![tcp("10.0.0.1", 1, "10.0.0.2", 2, 1)], 5);
        let error = service
            .execute(
                &request().with_grouping(Some("application".into())),
                CancellationToken::new(),
            )
            .await
            .expect_err("not a grouping");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        assert!(service
            .execute(
                &request().with_grouping(Some("FIVE_TUPLE".into())),
                CancellationToken::new()
            )
            .await
            .is_ok());
        assert!(service
            .execute(&request().with_grouping(None), CancellationToken::new())
            .await
            .is_ok());
        assert_eq!(
            recorder.queries().len(),
            2,
            "only accepted requests reached the engine"
        );
    }

    #[tokio::test]
    async fn the_scope_reaches_the_engine_query() {
        let (service, recorder) = service(vec![tcp("10.0.0.1", 1, "10.0.0.2", 2, 10)], 5);
        let scoped = request()
            .with_filter(Some("tcp.len > 0".into()))
            .with_time_range(TimeRange::new("1795161600", None))
            .with_endpoint(Some(EndpointSelector::new("192.0.2.10")));
        let analysis = service
            .execute(&scoped, CancellationToken::new())
            .await
            .expect("flows");
        let filter = recorder.queries()[0].filter.clone().expect("composed");
        assert!(
            filter.contains("frame.time_epoch >= 1795161600"),
            "{filter}"
        );
        assert_eq!(
            analysis.result.scope.filter.as_deref(),
            Some(filter.as_str())
        );
        assert!(
            analysis.result.scope.time_range.is_none(),
            "an open window has no pair of bounds"
        );
        let invalid = request().with_filter(Some("x".repeat(2_100)));
        assert_eq!(
            service
                .execute(&invalid, CancellationToken::new())
                .await
                .expect_err("long filter")
                .kind(),
            AnalysisErrorKind::InvalidArgument
        );
    }

    #[tokio::test]
    async fn a_stop_reports_the_flows_measured_before_it() {
        let items = vec![
            Ok(tcp("10.0.0.1", 1, "10.0.0.2", 2, 10)),
            stream_failure(AnalysisError::Timeout),
        ];
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(items));
        let analysis = FlowService::new(analyzer)
            .execute(&request(), CancellationToken::new())
            .await
            .expect("partial flows");
        assert_eq!(analysis.flows.len(), 1);
        assert_eq!(
            analysis.result.termination_reason,
            TerminationReason::TimedOut
        );
        assert_eq!(
            analysis.completion().termination,
            TerminationReason::TimedOut
        );
    }

    #[tokio::test]
    async fn a_refused_request_is_not_reported_as_a_flow_result() {
        let items = vec![stream_failure(AnalysisError::AccessDenied(
            "outside".into(),
        ))];
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(items));
        let error = FlowService::new(analyzer)
            .execute(&request(), CancellationToken::new())
            .await
            .expect_err("denied");
        assert_eq!(error.kind(), AnalysisErrorKind::AccessDenied);
    }

    #[tokio::test]
    async fn a_task_body_reports_its_progress_and_result() {
        let records = vec![tcp("10.0.0.1", 1, "10.0.0.2", 2, 10)];
        let (service, _recorder) = service(records, 5);
        let reporter = ProgressReporter::default();
        let analysis = service
            .run(&request(), CancellationToken::new(), Some(&reporter))
            .await
            .expect("flows");
        assert_eq!(reporter.snapshot().records_processed(), 1);
        let completion = analysis.completion();
        assert_eq!(completion.progress, reporter.snapshot());
        assert!(matches!(completion.result, Some(TaskResult::Flows(_))));
    }

    #[test]
    fn ranked_pages_slice_without_losing_order() {
        let flow = |bytes: u64| {
            let mut flow = BidirectionalFlow::new(
                &FlowKey::observed(
                    Endpoint::network("10.0.0.1", Some(1)),
                    Endpoint::network("10.0.0.2", Some(2)),
                    "tcp",
                )
                .expect("distinct endpoints"),
            );
            flow.a_to_b = DirectionalComponent {
                packets: PacketCount(1),
                bytes: ByteCount(bytes),
                first_seen: Timestamp::micros(1),
                last_seen: Timestamp::micros(1),
                ..DirectionalComponent::empty()
            };
            flow
        };
        let flows = vec![flow(300), flow(200), flow(100)];
        let analysis = FlowAnalysis {
            result: AnalysisResult::unknown(
                AnalysisScope::new("a.pcap"),
                TerminationReason::Exhausted,
            ),
            flows,
            totals: CategoryTotals::default(),
            tracked_flows: 3,
            unreported: CategoryTotals::default(),
            top_n: 3,
            transport: None,
        };
        let (first, has_more) = analysis.page(0, 2);
        assert_eq!(first.len(), 2);
        assert!(has_more);
        assert_eq!(first[0].aggregate().bytes, ByteCount(300));
        let (last, has_more) = analysis.page(2, 2);
        assert_eq!(last.len(), 1);
        assert!(!has_more);
        assert_eq!(flow_bytes(&last[0]), ByteCount(100));
        assert_eq!(
            analysis.page(9, 2).0.len(),
            0,
            "a page past the end is empty, not an error"
        );
        assert_eq!(FlowDirection::Forward.as_str(), "a_to_b");
    }

    #[test]
    fn an_empty_analysis_claims_nothing() {
        let analysis = FlowAnalysis::empty();
        assert!(analysis.flows.is_empty());
        assert_eq!(analysis.result.completeness, Completeness::Unknown);
        assert!(
            !analysis.is_exhaustive(),
            "unknown coverage is not exhaustive"
        );
    }
}
