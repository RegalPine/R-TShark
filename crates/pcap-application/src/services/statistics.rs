//! Traffic statistics over one scope: `traffic_get_statistics`.
//!
//! The aggregation is a bounded accumulator fed by the record stream, so the
//! numbers describe every record that was read, not the first thousand. Ranked
//! rows are the heaviest categories; everything else is folded into one `other`
//! row whose totals keep the whole-scope figures exact.
use crate::execution::registry::ProgressReporter;
use crate::execution::scan::scan;
use crate::execution::transport::{
    analyse_transport, TransportAnalysisConfig, TransportAnalysisOutcome,
};
use crate::services::{observation_stream, record_stream, AggregateLimits, RequestScope};
use pcap_contracts::StatisticsRequest;
use pcap_domain::{
    AnalysisResult, ByteCount, CategoryTotals, PacketRecord, RankedCategory, RankedCounter,
    StatisticsGrouping, Timestamp,
};
use pcap_ports::{AnalysisError, PacketAnalyzer, PacketObservationAnalyzer};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Measured traffic of one scope, with the categories cut as requested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficStatistics {
    pub result: AnalysisResult,
    /// Grouping the client asked for, absent when none was requested.
    pub grouping: Option<StatisticsGrouping>,
    /// Packet and captured-byte totals over every record read.
    pub totals: CategoryTotals,
    /// Bytes on the wire, which a truncated capture leaves above `totals`.
    pub original_bytes: ByteCount,
    /// Rows of the requested grouping, heaviest first.
    pub groups: Vec<RankedCategory>,
    pub protocols: Vec<RankedCategory>,
    pub endpoints: Vec<RankedCategory>,
    pub ports: Vec<RankedCategory>,
    pub first_timestamp: Timestamp,
    pub last_timestamp: Timestamp,
    /// Categories tracked while reading, including those not reported.
    pub tracked_categories: usize,
    /// Capture quality and transport facts measured through the observation
    /// port; absent when the deployment did not wire one, in which case the
    /// statistics report keeps its pre-A1.11 shape exactly.
    pub transport: Option<TransportAnalysisOutcome>,
}

impl TrafficStatistics {
    /// True when the reported rows do not cover the whole scope alone.
    pub fn has_overflow(&self) -> bool {
        self.groups
            .iter()
            .any(|category| category.label == pcap_domain::OVERFLOW_CATEGORY)
    }
}

/// Folds records into the counters the statistics report is built from.
pub struct StatisticsAccumulator {
    grouping: Option<StatisticsGrouping>,
    protocols: RankedCounter,
    addresses: RankedCounter,
    ports: RankedCounter,
    totals: CategoryTotals,
    original_bytes: ByteCount,
    first_seen: Timestamp,
    last_seen: Timestamp,
}

impl StatisticsAccumulator {
    pub fn new(grouping: Option<StatisticsGrouping>, max_categories: usize) -> Self {
        Self {
            grouping,
            protocols: RankedCounter::new(max_categories),
            addresses: RankedCounter::new(max_categories),
            ports: RankedCounter::new(max_categories),
            totals: CategoryTotals::default(),
            original_bytes: ByteCount::zero(),
            first_seen: Timestamp::Unknown,
            last_seen: Timestamp::Unknown,
        }
    }

    /// Absorbs one record into every counter.
    pub fn observe(&mut self, record: &PacketRecord) {
        self.totals.add(record.captured_length);
        self.original_bytes = self.original_bytes.saturating_add(record.original_length);
        self.first_seen = Timestamp::earliest(Some(self.first_seen), record.timestamp);
        self.last_seen = Timestamp::latest(Some(self.last_seen), record.timestamp);
        self.protocols.count(
            &StatisticsGrouping::Protocol.label_of(record),
            record.captured_length,
        );
        self.addresses.count(
            &StatisticsGrouping::Address.label_of(record),
            record.captured_length,
        );
        self.ports.count(
            &StatisticsGrouping::Port.label_of(record),
            record.captured_length,
        );
    }

    pub const fn records_counted(&self) -> u64 {
        self.totals.packets.get()
    }

    /// Builds the report from what was measured and how the reading ended.
    pub fn report(self, result: AnalysisResult) -> TrafficStatistics {
        let groups = match self.grouping {
            Some(grouping) => match grouping {
                StatisticsGrouping::Protocol => self.protocols.report(),
                StatisticsGrouping::Address => self.addresses.report(),
                StatisticsGrouping::Port => self.ports.report(),
            },
            None => Vec::new(),
        };
        let tracked_categories = match self.grouping {
            Some(StatisticsGrouping::Protocol) => self.protocols.tracked(),
            Some(StatisticsGrouping::Address) => self.addresses.tracked(),
            Some(StatisticsGrouping::Port) => self.ports.tracked(),
            None => 0,
        };
        TrafficStatistics {
            result,
            grouping: self.grouping,
            totals: self.totals,
            original_bytes: self.original_bytes,
            groups,
            protocols: self.protocols.report(),
            endpoints: self.addresses.report(),
            ports: self.ports.report(),
            first_timestamp: self.first_seen,
            last_timestamp: self.last_seen,
            tracked_categories,
            transport: None,
        }
    }
}

/// Statistics use case over the packet port.
pub struct StatisticsService {
    analyzer: Arc<dyn PacketAnalyzer>,
    observation: Option<Arc<dyn PacketObservationAnalyzer>>,
    limits: AggregateLimits,
}

impl StatisticsService {
    pub fn new(analyzer: Arc<dyn PacketAnalyzer>) -> Self {
        Self {
            analyzer,
            observation: None,
            limits: AggregateLimits::default(),
        }
    }

    /// Adds the observation port the transport pipeline reads through; without
    /// it the statistics report keeps the pre-A1.11 byte-for-byte shape.
    #[must_use]
    pub fn with_observation(mut self, observation: Arc<dyn PacketObservationAnalyzer>) -> Self {
        self.observation = Some(observation);
        self
    }

    pub fn with_limits(mut self, limits: AggregateLimits) -> Self {
        self.limits = limits;
        self
    }

    pub async fn execute(
        &self,
        request: &StatisticsRequest,
        cancel: CancellationToken,
    ) -> Result<TrafficStatistics, AnalysisError> {
        self.run(request, cancel, None).await
    }

    /// Runs the aggregation, publishing live progress for a task body.
    pub async fn run(
        &self,
        request: &StatisticsRequest,
        cancel: CancellationToken,
        progress: Option<&ProgressReporter>,
    ) -> Result<TrafficStatistics, AnalysisError> {
        let scope = RequestScope::from_parts(
            request.capture_id.clone(),
            request.display_filter.clone(),
            request.time_range.clone(),
            request.endpoint.clone(),
        );
        let filter = scope.engine_filter(None)?;
        let grouping = parse_grouping(request.group_by.as_deref())?;
        let budget = self.limits.record_budget(request.record_limit);
        let max_categories = self
            .limits
            .top_n(request.top_n, self.limits.max_top_categories);
        let mut accumulator = StatisticsAccumulator::new(grouping, max_categories);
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
        let mut stats =
            accumulator.report(report.result(scope.scope(filter.as_deref(), Some(budget))));
        stats.transport = transport;
        Ok(stats)
    }
}

/// Reads the `group_by` value, refusing anything the protocol does not define.
fn parse_grouping(value: Option<&str>) -> Result<Option<StatisticsGrouping>, AnalysisError> {
    let Some(text) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    StatisticsGrouping::parse(text.trim())
        .map(Some)
        .ok_or_else(|| {
            AnalysisError::InvalidArgument(format!(
                "group_by {text:?} is not one of protocol, ip or port"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{FakeAnalyzer, Recording};
    use pcap_contracts::{EndpointSelector, TimeRange};
    use pcap_domain::{
        Completeness, DissectionStatus, Endpoint, EndpointKind, PacketCount, PacketNumber,
        TerminationReason,
    };
    use pcap_ports::AnalysisErrorKind;

    fn tcp_record(source: &str, port: u16, bytes: u64) -> PacketRecord {
        PacketRecord {
            number: PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::micros(1_700_000_000_000_000),
            source: Endpoint::network(source, Some(port)),
            destination: Endpoint::network("10.0.0.2", Some(443)),
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(bytes),
            original_length: ByteCount(bytes),
            tcp_flags: None,
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: None,
        }
    }

    fn udp_record(source: &str) -> PacketRecord {
        PacketRecord {
            protocols: Some("frame:eth:ip:udp".into()),
            ..tcp_record(source, 53, 40)
        }
    }

    fn service(records: Vec<PacketRecord>, budget: u64) -> (StatisticsService, Recording) {
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(
            FakeAnalyzer::replaying(records.into_iter().map(Ok).collect())
                .with_recording(recorder.clone()),
        );
        (
            StatisticsService::new(analyzer).with_limits(AggregateLimits {
                max_records: budget,
                ..AggregateLimits::default()
            }),
            recorder,
        )
    }

    fn request() -> StatisticsRequest {
        StatisticsRequest::new("captures/a.pcap")
    }

    #[tokio::test]
    async fn every_record_read_reaches_the_totals() {
        let (service, recorder) = service(
            vec![tcp_record("10.0.0.1", 1, 100), udp_record("10.0.0.9")],
            10,
        );
        let stats = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("stats");
        assert_eq!(stats.totals.packets, PacketCount(2));
        assert_eq!(stats.totals.bytes, ByteCount(140));
        assert_eq!(stats.original_bytes, ByteCount(140));
        assert_eq!(stats.result.completeness, Completeness::Complete);
        // One record above the budget is read so a cap becomes a measured fact.
        assert_eq!(recorder.queries()[0].record_limit, Some(11));
    }

    #[tokio::test]
    async fn protocols_endpoints_and_ports_are_ranked_separately() {
        let records = vec![
            tcp_record("10.0.0.1", 443, 100),
            tcp_record("10.0.0.1", 443, 100),
            udp_record("10.0.0.9"),
        ];
        let (service, _recorder) = service(records, 10);
        let stats = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("stats");
        assert_eq!(stats.protocols[0].label, "tcp");
        assert_eq!(stats.protocols[0].totals.packets, PacketCount(2));
        assert_eq!(stats.protocols[1].label, "udp");
        assert_eq!(
            stats.endpoints[0].label, "10.0.0.1",
            "ip grouping drops the port"
        );
        assert_eq!(
            stats.ports[0].label, "10.0.0.1:443",
            "port grouping keeps it"
        );
        assert!(stats
            .groups
            .iter()
            .any(|row| row.label == stats.protocols[0].label));
        assert_eq!(stats.grouping, Some(StatisticsGrouping::Protocol));
    }

    #[tokio::test]
    async fn a_grouping_selection_moves_the_rows_without_losing_totals() {
        let records = vec![
            tcp_record("10.0.0.1", 443, 100),
            tcp_record("10.0.0.2", 443, 100),
            udp_record("10.0.0.9"),
        ];
        let (service, _recorder) = service(records, 10);
        let by_port = service
            .execute(
                &request().with_group_by(Some("port".into())),
                CancellationToken::new(),
            )
            .await
            .expect("port rows");
        assert_eq!(by_port.grouping, Some(StatisticsGrouping::Port));
        assert_eq!(by_port.groups.len(), 3);
        assert_eq!(
            by_port.totals.bytes,
            ByteCount(240),
            "totals do not depend on the grouping"
        );
        let no_grouping = service
            .execute(
                &request().with_group_by(Some("   ".into())),
                CancellationToken::new(),
            )
            .await
            .expect("un-grouped");
        assert!(no_grouping.groups.is_empty());
        assert_eq!(no_grouping.grouping, None);
        assert!(
            !no_grouping.protocols.is_empty(),
            "fixed breakdowns stay reported"
        );
    }

    #[tokio::test]
    async fn an_unknown_grouping_is_refused_before_the_engine_runs() {
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::replaying(vec![]).with_recording(recorder.clone()));
        let error = StatisticsService::new(analyzer)
            .execute(
                &request().with_group_by(Some("bytes".into())),
                CancellationToken::new(),
            )
            .await
            .expect_err("not a grouping");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        assert!(recorder.queries().is_empty());
    }

    #[tokio::test]
    async fn the_ranking_folds_the_cold_categories_into_other() {
        let records: Vec<PacketRecord> = (0..12)
            .map(|index| tcp_record(&format!("10.0.0.{index}"), 1, 10))
            .collect();
        let (service, _recorder) = service(records, 100);
        let stats = service
            .execute(
                &request()
                    .with_group_by(Some("ip".into()))
                    .with_top_n(Some(3)),
                CancellationToken::new(),
            )
            .await
            .expect("stats");
        let rows = &stats.groups;
        assert_eq!(rows.len(), 4, "three rows plus the overflow bucket");
        assert_eq!(
            rows.last().expect("overflow").label,
            pcap_domain::OVERFLOW_CATEGORY
        );
        assert!(stats.has_overflow());
        let reported: u64 = rows.iter().map(|row| row.totals.packets.get()).sum();
        assert_eq!(reported, 12, "no occurrence is dropped from the report");
        assert_eq!(stats.totals.packets, PacketCount(12));
    }

    #[tokio::test]
    async fn a_record_cap_is_reported_as_partial_coverage() {
        let records: Vec<PacketRecord> = (0..5).map(|_| tcp_record("10.0.0.1", 1, 10)).collect();
        let (service, _recorder) = service(records, 3);
        let stats = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("stats");
        assert_eq!(
            stats.totals.packets,
            PacketCount(3),
            "the probe is not counted"
        );
        assert_eq!(
            stats.result.termination_reason,
            TerminationReason::RecordLimit
        );
        assert_eq!(stats.result.completeness, Completeness::Partial);
        assert_eq!(stats.result.scope.record_limit, Some(3));
    }

    #[tokio::test]
    async fn an_empty_scope_measures_nothing_and_stays_complete() {
        let (service, _recorder) = service(vec![], 10);
        let stats = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("stats");
        assert!(stats.totals.is_empty());
        assert!(stats.groups.is_empty());
        assert_eq!(stats.first_timestamp, Timestamp::Unknown);
        assert_eq!(stats.result.completeness, Completeness::Complete);
    }

    #[tokio::test]
    async fn filters_windows_and_partners_narrow_the_engine_query() {
        let (service, recorder) = service(vec![tcp_record("10.0.0.1", 1, 10)], 10);
        let scoped = request()
            .with_filter(Some("tcp".into()))
            .with_time_range(TimeRange::new("1795161600", Some("1795162200".into())))
            .with_endpoint(Some(EndpointSelector::new("192.0.2.10:443")));
        let stats = service
            .execute(&scoped, CancellationToken::new())
            .await
            .expect("stats");
        let filter = recorder.queries()[0].filter.clone().expect("composed");
        assert!(filter.starts_with("tcp && "), "{filter}");
        assert!(filter.contains("ip.addr == 192.0.2.10"), "{filter}");
        assert_eq!(stats.result.scope.filter.as_deref(), Some(filter.as_str()));
        let invalid = request().with_endpoint(Some(EndpointSelector::new("host.example.com")));
        let error = service
            .execute(&invalid, CancellationToken::new())
            .await
            .expect_err("not an address");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
    }

    #[tokio::test]
    async fn a_stop_reports_what_was_measured_before_it() {
        let items = vec![
            Ok(tcp_record("10.0.0.1", 1, 10)),
            Ok(tcp_record("10.0.0.1", 1, 10)),
            crate::support::stream_failure(AnalysisError::Cancelled),
        ];
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::replaying(items).with_recording(recorder.clone()));
        let stats = StatisticsService::new(analyzer)
            .execute(&request(), CancellationToken::new())
            .await
            .expect("partial statistics");
        assert_eq!(stats.totals.packets, PacketCount(2));
        assert_eq!(
            stats.result.termination_reason,
            TerminationReason::Cancelled
        );
        assert_eq!(stats.result.completeness, Completeness::Partial);
    }

    #[tokio::test]
    async fn an_engine_refusal_is_not_reported_as_statistics() {
        let items = vec![crate::support::stream_failure(
            AnalysisError::TsharkUnavailable("missing".into()),
        )];
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(items));
        let error = StatisticsService::new(analyzer)
            .execute(&request(), CancellationToken::new())
            .await
            .expect_err("no engine");
        assert_eq!(error.kind(), AnalysisErrorKind::TsharkUnavailable);
    }

    #[tokio::test]
    async fn progress_is_published_for_the_task_body() {
        let reporter = ProgressReporter::default();
        let items = vec![
            Ok(tcp_record("10.0.0.1", 1, 10)),
            Ok(udp_record("10.0.0.9")),
        ];
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(items));
        let stats = StatisticsService::new(analyzer)
            .run(&request(), CancellationToken::new(), Some(&reporter))
            .await
            .expect("stats");
        assert_eq!(reporter.snapshot().records_processed(), 2);
        assert_eq!(stats.result.records_processed, PacketCount(2));
    }

    #[test]
    fn labels_come_from_the_typed_record() {
        let record = tcp_record("10.0.0.1", 443, 1);
        assert_eq!(record.source.kind, EndpointKind::Network);
        assert_eq!(
            StatisticsGrouping::Protocol.label_of(&record),
            "tcp".to_owned()
        );
        assert_eq!(
            StatisticsGrouping::Port.label_of(&record),
            "10.0.0.1:443".to_owned()
        );
        assert_eq!(
            parse_grouping(Some("ip")).expect("parsed"),
            Some(StatisticsGrouping::Address)
        );
        assert_eq!(parse_grouping(None).expect("absent"), None);
    }
}
