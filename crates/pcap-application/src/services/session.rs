//! TCP session analysis over one scope: `session_analyze`.
//!
//! Only recorded evidence is reported: a handshake that the capture never shows
//! stays `not_observed`, and a session whose close was never captured stays
//! `incomplete`. Sessions are ranked by the traffic they carry so a bounded
//! report still names the heaviest conversations.
use crate::execution::exchange::{analyse_exchanges, ExchangeAnalysisOutcome, ExchangeConfig};
use crate::execution::registry::{ProgressReporter, TaskCompletion, TaskResult};
use crate::execution::scan::scan;
use crate::execution::transport::{
    analyse_transport, TransportAnalysisConfig, TransportAnalysisOutcome,
};
use crate::services::{observation_stream, record_stream, AggregateLimits, RequestScope};
use pcap_contracts::SessionRequest;
use pcap_domain::{
    observe_session_record, session_of, AnalysisResult, AnalysisScope, ByteCount, CategoryTotals,
    Completeness, HandshakeStatus, LifecycleStatus, PacketCount, PacketRecord, TaskProgress,
    TcpSessionKey, TcpSessionObservation, TerminationReason,
};
use pcap_ports::{AnalysisError, PacketAnalyzer, PacketObservationAnalyzer};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Counts of observed session states over one scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionBreakdown {
    /// Sessions the analysis tracked.
    pub sessions: usize,
    pub handshake_observed: usize,
    pub handshake_incomplete: usize,
    pub handshake_not_observed: usize,
    pub closed_observed: usize,
    pub reset: usize,
    pub retransmission_packets: PacketCount,
    pub out_of_order_packets: PacketCount,
    /// Records stored shorter than they were on the wire.
    pub truncated_packets: PacketCount,
}

/// Observed TCP conversations with the coverage their reading measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionAnalysis {
    pub result: AnalysisResult,
    /// Heaviest sessions, at most `top_n` of them.
    pub sessions: Vec<TcpSessionObservation>,
    /// Traffic attributed to a session, untracked sessions included.
    pub totals: CategoryTotals,
    /// Records that carried no TCP session evidence to attribute.
    pub unattributed: PacketCount,
    /// Sessions the tracking cap left out.
    pub unreported: CategoryTotals,
    /// Counts of sessions by observed state.
    pub breakdown: SessionBreakdown,
    pub top_n: usize,
    /// Behaviour facts and UDP pseudo-session activity measured through the
    /// observation port; absent when the deployment did not wire one.
    pub transport: Option<TransportAnalysisOutcome>,
    /// Protocol exchange analysis; absent when the deployment did not wire
    /// exchange support.
    pub exchanges: Option<ExchangeAnalysisOutcome>,
}

impl SessionAnalysis {
    /// An analysis that measured nothing, used by the task tests.
    pub fn empty() -> Self {
        Self {
            result: AnalysisResult::unknown(
                AnalysisScope::new("unknown"),
                TerminationReason::Unknown,
            ),
            sessions: Vec::new(),
            totals: CategoryTotals::default(),
            unattributed: PacketCount::zero(),
            unreported: CategoryTotals::default(),
            breakdown: SessionBreakdown::default(),
            top_n: 0,
            transport: None,
            exchanges: None,
        }
    }

    /// Terminal facts for the task registry.
    pub fn completion(&self) -> TaskCompletion {
        TaskCompletion {
            termination: self.result.termination_reason,
            progress: TaskProgress::new(self.result.records_processed, self.result.records_failed),
            result: Some(TaskResult::Sessions(Arc::new(self.clone()))),
        }
    }

    /// True when every session of the scope is reported.
    pub fn is_exhaustive(&self) -> bool {
        self.unreported.is_empty()
            && self.sessions.len() == self.breakdown.sessions
            && matches!(self.result.completeness, Completeness::Complete)
    }

    /// One page of ranked sessions.
    pub fn page(&self, offset: usize, limit: usize) -> (Vec<TcpSessionObservation>, bool) {
        let end = offset.saturating_add(limit);
        let has_more = self.sessions.len() > end;
        (
            self.sessions
                .iter()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect(),
            has_more,
        )
    }
}

/// Folds records into session observations with bounded memory.
#[derive(Clone, Debug, Default)]
pub struct SessionAccumulator {
    max_tracked: usize,
    top_n: usize,
    sessions: BTreeMap<TcpSessionKey, TcpSessionObservation>,
    totals: CategoryTotals,
    unattributed: PacketCount,
    unreported: CategoryTotals,
    truncated_packets: PacketCount,
    capped: bool,
}

impl SessionAccumulator {
    pub fn new(max_tracked: usize, top_n: usize) -> Self {
        Self {
            max_tracked: max_tracked.max(1),
            top_n: top_n.max(1),
            ..Self::default()
        }
    }

    /// Absorbs one record. A record without TCP session evidence is counted, not
    /// guessed into a session.
    pub fn observe(&mut self, record: &PacketRecord) {
        let Ok(Some((key, _))) = session_of(record) else {
            self.unattributed = bump(self.unattributed);
            return;
        };
        if record.is_truncated() {
            self.truncated_packets = bump(self.truncated_packets);
        }
        if !self.sessions.contains_key(&key) && self.sessions.len() >= self.max_tracked {
            // The traffic keeps counting, the session does not get tracked.
            self.totals.add(record.captured_length);
            self.unreported.add(record.captured_length);
            self.capped = true;
            return;
        }
        match observe_session_record(&mut self.sessions, record) {
            Ok(true) => self.totals.add(record.captured_length),
            // The domain rule attributed this record just above, so a refusal
            // here cannot happen; it is counted instead of silently dropped.
            Ok(false) | Err(_) => self.unattributed = bump(self.unattributed),
        }
    }

    pub fn tracked_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// A tracking cap makes the session list partial whatever the stream did.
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

    /// Turns the measured observations into the reported ranking.
    pub fn report(self, result: AnalysisResult) -> SessionAnalysis {
        let mut breakdown = breakdown(self.sessions.values());
        breakdown.truncated_packets = self.truncated_packets;
        let mut ranked: Vec<TcpSessionObservation> = self.sessions.into_values().collect();
        ranked.sort_by(|left, right| {
            right
                .captured_bytes
                .get()
                .cmp(&left.captured_bytes.get())
                .then_with(|| right.packets.get().cmp(&left.packets.get()))
                .then_with(|| left.key.session_id().cmp(&right.key.session_id()))
        });
        ranked.truncate(self.top_n);
        SessionAnalysis {
            result,
            top_n: self.top_n,
            sessions: ranked,
            totals: self.totals,
            unattributed: self.unattributed,
            unreported: self.unreported,
            breakdown,
            transport: None,
            exchanges: None,
        }
    }
}

/// Counts sessions by the evidence they carry.
fn breakdown<'a>(sessions: impl Iterator<Item = &'a TcpSessionObservation>) -> SessionBreakdown {
    let mut summary = SessionBreakdown::default();
    for session in sessions {
        summary.sessions = summary.sessions.saturating_add(1);
        match session.handshake_status() {
            HandshakeStatus::SynSynAckObserved => summary.handshake_observed += 1,
            HandshakeStatus::Incomplete => summary.handshake_incomplete += 1,
            HandshakeStatus::NotObserved => summary.handshake_not_observed += 1,
        }
        match session.lifecycle_status() {
            LifecycleStatus::ClosedObserved => summary.closed_observed += 1,
            LifecycleStatus::Reset => summary.reset += 1,
            LifecycleStatus::Incomplete | LifecycleStatus::NotObserved => {}
        }
        summary.retransmission_packets = PacketCount(
            summary
                .retransmission_packets
                .get()
                .saturating_add(session.retransmission_packets.get()),
        );
        summary.out_of_order_packets = PacketCount(
            summary
                .out_of_order_packets
                .get()
                .saturating_add(session.out_of_order_packets.get()),
        );
    }
    summary
}

/// Counts one more observation without ever wrapping.
const fn bump(count: PacketCount) -> PacketCount {
    PacketCount(count.get().saturating_add(1))
}

/// Session use case over the packet port.
pub struct SessionService {
    analyzer: Arc<dyn PacketAnalyzer>,
    observation: Option<Arc<dyn PacketObservationAnalyzer>>,
    exchange_config: Option<ExchangeConfig>,
    limits: AggregateLimits,
}

impl SessionService {
    pub fn new(analyzer: Arc<dyn PacketAnalyzer>) -> Self {
        Self {
            analyzer,
            observation: None,
            exchange_config: None,
            limits: AggregateLimits::default(),
        }
    }

    /// Adds the observation port the transport pipeline reads through; without
    /// it the analysis behaves exactly as before PCAP-PLAN-001 §4-A1.11.
    #[must_use]
    pub fn with_observation(mut self, observation: Arc<dyn PacketObservationAnalyzer>) -> Self {
        self.observation = Some(observation);
        self
    }

    /// Enables protocol exchange analysis (A2.7). Requires `with_observation`.
    #[must_use]
    pub fn with_exchanges(mut self, config: ExchangeConfig) -> Self {
        self.exchange_config = Some(config);
        self
    }

    pub fn with_limits(mut self, limits: AggregateLimits) -> Self {
        self.limits = limits;
        self
    }

    pub async fn execute(
        &self,
        request: &SessionRequest,
        cancel: CancellationToken,
    ) -> Result<SessionAnalysis, AnalysisError> {
        self.run(request, cancel, None).await
    }

    /// Runs the aggregation as a task body, publishing live progress.
    pub async fn run(
        &self,
        request: &SessionRequest,
        cancel: CancellationToken,
        progress: Option<&ProgressReporter>,
    ) -> Result<SessionAnalysis, AnalysisError> {
        let scope = RequestScope::from_parts(
            request.capture_id.clone(),
            request.display_filter.clone(),
            request.time_range.clone(),
            request.endpoint.clone(),
        );
        // Sessions only exist inside TCP, so the engine is asked for TCP records
        // whether or not the client named a filter of its own.
        let filter = scope.engine_filter(Some("tcp"))?;
        let budget = self.limits.record_budget(request.record_limit);
        let top_n = self.limits.top_n(request.top_n, self.limits.max_top_flows);
        let mut accumulator = SessionAccumulator::new(self.limits.max_sessions, top_n);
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
                    cancel.clone(),
                );
                Some(analyse_transport(events, TransportAnalysisConfig::default()).await)
            }
            None => None,
        };
        let exchanges = match (&self.observation, &self.exchange_config) {
            (Some(port), Some(config)) => {
                let events = observation_stream(
                    port.as_ref(),
                    &scope.source,
                    filter.clone(),
                    Some(budget.saturating_add(1)),
                    cancel,
                );
                Some(analyse_exchanges(events, config).await)
            }
            _ => None,
        };
        let result = report
            .result(scope.scope(filter.as_deref(), Some(budget)))
            .with_termination(accumulator.termination_for(report.termination));
        let mut analysis = accumulator.report(result);
        analysis.transport = transport;
        analysis.exchanges = exchanges;
        Ok(analysis)
    }
}

/// Bytes of one session, kept apart from the wire count.
pub fn session_bytes(session: &TcpSessionObservation) -> ByteCount {
    session.captured_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{record_between, stream_failure, FakeAnalyzer, Recording};
    use pcap_contracts::{EndpointSelector, TimeRange};
    use pcap_domain::{Completeness, DissectionStatus, Endpoint, Timestamp};
    use pcap_ports::AnalysisErrorKind;

    const SYN: u16 = 0x02;
    const SYN_ACK: u16 = 0x12;
    const FIN: u16 = 0x01;
    const RST: u16 = 0x04;

    fn tcp(
        source: &str,
        sport: u16,
        destination: &str,
        dport: u16,
        flags: u16,
        bytes: u64,
    ) -> PacketRecord {
        let mut record = record_between(
            1,
            Endpoint::network(source, Some(sport)),
            Endpoint::network(destination, Some(dport)),
            "frame:eth:ip:tcp",
            bytes,
            1_700_000_000_000_000,
        );
        record.tcp_flags = Some(flags);
        record
    }

    fn handshake() -> Vec<PacketRecord> {
        vec![
            tcp("10.0.0.1", 1234, "10.0.0.2", 443, SYN, 60),
            tcp("10.0.0.2", 443, "10.0.0.1", 1234, SYN_ACK, 60),
            tcp("10.0.0.1", 1234, "10.0.0.2", 443, FIN, 60),
            tcp("10.0.0.2", 443, "10.0.0.1", 1234, FIN, 60),
        ]
    }

    fn service(records: Vec<PacketRecord>, max_sessions: usize) -> (SessionService, Recording) {
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(
            FakeAnalyzer::replaying(records.into_iter().map(Ok).collect())
                .with_recording(recorder.clone()),
        );
        (
            SessionService::new(analyzer).with_limits(AggregateLimits {
                max_records: 50,
                max_sessions,
                max_top_flows: 10,
                ..AggregateLimits::default()
            }),
            recorder,
        )
    }

    fn request() -> SessionRequest {
        SessionRequest::new("captures/a.pcap")
    }

    #[tokio::test]
    async fn a_recorded_handshake_is_reported_as_observed() {
        let (service, recorder) = service(handshake(), 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(analysis.sessions.len(), 1);
        let session = &analysis.sessions[0];
        assert_eq!(
            session.handshake_status(),
            HandshakeStatus::SynSynAckObserved
        );
        assert_eq!(session.lifecycle_status(), LifecycleStatus::ClosedObserved);
        assert_eq!(session.packets, PacketCount(4));
        assert_eq!(analysis.breakdown.handshake_observed, 1);
        assert_eq!(analysis.breakdown.closed_observed, 1);
        assert_eq!(analysis.totals.bytes, ByteCount(240));
        assert_eq!(analysis.result.completeness, Completeness::Complete);
        // The session scope is TCP, composed by the server.
        assert_eq!(recorder.queries()[0].filter.as_deref(), Some("tcp"));
        assert_eq!(recorder.queries()[0].record_limit, Some(51));
    }

    #[tokio::test]
    async fn a_client_filter_narrows_tcp_without_replacing_it() {
        let (service, recorder) = service(handshake(), 10);
        service
            .execute(
                &request().with_filter(Some("ip.addr == 10.0.0.1".into())),
                CancellationToken::new(),
            )
            .await
            .expect("sessions");
        assert_eq!(
            recorder.queries()[0].filter.as_deref(),
            Some("tcp && ip.addr == 10.0.0.1")
        );
    }

    #[tokio::test]
    async fn evidence_that_is_absent_stays_incomplete() {
        let records = vec![tcp("10.0.0.1", 1234, "10.0.0.2", 443, SYN, 60)];
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        let session = &analysis.sessions[0];
        assert_eq!(session.handshake_status(), HandshakeStatus::Incomplete);
        assert_eq!(
            session.lifecycle_status(),
            LifecycleStatus::Incomplete,
            "no close was recorded"
        );
        assert_eq!(analysis.breakdown.handshake_incomplete, 1);
        assert_eq!(analysis.breakdown.sessions, 1);
    }

    #[tokio::test]
    async fn a_session_without_a_syn_is_not_observed() {
        const ACK: u16 = 0x10;
        let records = vec![tcp("10.0.0.1", 1234, "10.0.0.2", 443, ACK, 60)];
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(
            analysis.sessions[0].handshake_status(),
            HandshakeStatus::NotObserved,
            "the capture never showed a SYN"
        );
        assert_eq!(analysis.breakdown.handshake_not_observed, 1);
        assert_eq!(analysis.breakdown.handshake_observed, 0);
    }

    #[tokio::test]
    async fn a_reset_outweighs_a_recorded_close() {
        let mut records = handshake();
        records.push(tcp("10.0.0.1", 1234, "10.0.0.2", 443, RST, 60));
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(
            analysis.sessions[0].lifecycle_status(),
            LifecycleStatus::Reset
        );
        assert_eq!(analysis.breakdown.reset, 1);
    }

    #[tokio::test]
    async fn records_without_session_evidence_are_counted_not_attributed() {
        let udp = PacketRecord {
            protocols: Some("frame:eth:ip:udp".into()),
            ..tcp("10.0.0.1", 1234, "10.0.0.2", 443, 0, 40)
        };
        let portless = PacketRecord {
            destination: Endpoint::network("10.0.0.2", None),
            ..tcp("10.0.0.1", 1234, "10.0.0.2", 443, SYN, 60)
        };
        let records = vec![udp, portless, tcp("10.0.0.1", 1, "10.0.0.2", 2, SYN, 60)];
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(analysis.unattributed, PacketCount(2));
        assert_eq!(analysis.sessions.len(), 1);
        assert_eq!(
            analysis.totals.packets,
            PacketCount(1),
            "only session traffic counts"
        );
        assert_eq!(analysis.result.records_processed, PacketCount(3));
    }

    #[tokio::test]
    async fn a_tracking_cap_reports_partial_coverage() {
        let records: Vec<PacketRecord> = (0..4)
            .map(|index| tcp(&format!("10.0.0.{index}"), 1, "10.0.0.99", 2, SYN, 60))
            .collect();
        let (service, _recorder) = service(records, 2);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(
            analysis.sessions.len(),
            2,
            "the cap held at two tracked sessions"
        );
        assert_eq!(analysis.breakdown.sessions, 2);
        assert_eq!(analysis.unreported.packets, PacketCount(2));
        assert_eq!(
            analysis.result.termination_reason,
            TerminationReason::OutputLimit
        );
        assert!(!analysis.is_exhaustive());
        assert_eq!(
            analysis.totals.packets,
            PacketCount(4),
            "no traffic is lost"
        );
    }

    #[tokio::test]
    async fn sessions_are_ranked_by_traffic_and_paged() {
        let mut records = handshake();
        records.extend([
            tcp("10.0.0.9", 1, "10.0.0.8", 2, SYN, 500),
            tcp("10.0.0.9", 1, "10.0.0.8", 2, SYN, 500),
        ]);
        let (service, _recorder) = service(records, 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(analysis.sessions[0].captured_bytes, ByteCount(1_000));
        assert_eq!(analysis.sessions.len(), 2);
        let (page, has_more) = analysis.page(0, 1);
        assert_eq!(page.len(), 1);
        assert!(has_more);
        assert_eq!(page[0].captured_bytes, session_bytes(&analysis.sessions[0]));
    }

    #[tokio::test]
    async fn a_stop_reports_the_sessions_measured_before_it() {
        let items = vec![
            Ok(tcp("10.0.0.1", 1, "10.0.0.2", 2, SYN, 60)),
            stream_failure(AnalysisError::Cancelled),
        ];
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(items));
        let analysis = SessionService::new(analyzer)
            .execute(&request(), CancellationToken::new())
            .await
            .expect("partial sessions");
        assert_eq!(analysis.sessions.len(), 1);
        assert_eq!(
            analysis.result.termination_reason,
            TerminationReason::Cancelled
        );
        assert_eq!(
            analysis.completion().termination,
            TerminationReason::Cancelled
        );
    }

    #[tokio::test]
    async fn an_engine_refusal_propagates() {
        let items = vec![stream_failure(AnalysisError::TsharkUnavailable(
            "missing".into(),
        ))];
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(items));
        let error = SessionService::new(analyzer)
            .execute(&request(), CancellationToken::new())
            .await
            .expect_err("no engine");
        assert_eq!(error.kind(), AnalysisErrorKind::TsharkUnavailable);
    }

    #[tokio::test]
    async fn the_scope_reaches_the_engine_and_the_result() {
        let (service, recorder) = service(handshake(), 10);
        let scoped = request()
            .with_time_range(TimeRange::new("1795161600", Some("1795162200".into())))
            .with_endpoint(Some(EndpointSelector::new("192.0.2.10:443")))
            .with_top_n(Some(4));
        let analysis = service
            .execute(&scoped, CancellationToken::new())
            .await
            .expect("sessions");
        let filter = recorder.queries()[0].filter.clone().expect("composed");
        assert!(filter.starts_with("tcp && "), "{filter}");
        assert!(filter.contains("ip.addr == 192.0.2.10"), "{filter}");
        assert_eq!(
            analysis.result.scope.filter.as_deref(),
            Some(filter.as_str())
        );
        assert_eq!(analysis.top_n, 4);
        let invalid = request().with_endpoint(Some(EndpointSelector::new("router01")));
        assert_eq!(
            service
                .execute(&invalid, CancellationToken::new())
                .await
                .expect_err("not an address")
                .kind(),
            AnalysisErrorKind::InvalidArgument
        );
    }

    #[tokio::test]
    async fn progress_is_published_for_the_task_body() {
        let reporter = ProgressReporter::default();
        let (service, _recorder) = service(handshake(), 10);
        let analysis = service
            .run(&request(), CancellationToken::new(), Some(&reporter))
            .await
            .expect("sessions");
        assert_eq!(reporter.snapshot().records_processed(), 4);
        assert_eq!(analysis.completion().progress, reporter.snapshot());
        assert!(matches!(
            analysis.completion().result,
            Some(TaskResult::Sessions(_))
        ));
    }

    #[tokio::test]
    async fn truncated_records_are_counted_in_the_breakdown() {
        let mut short = tcp("10.0.0.1", 1234, "10.0.0.2", 443, SYN, 60);
        short.original_length = ByteCount(120);
        let (service, _recorder) = service(vec![short], 10);
        let analysis = service
            .execute(&request(), CancellationToken::new())
            .await
            .expect("sessions");
        assert_eq!(analysis.breakdown.truncated_packets, PacketCount(1));
        assert_eq!(analysis.totals.bytes, ByteCount(60), "captured bytes only");
    }

    #[test]
    fn an_empty_analysis_claims_nothing() {
        let analysis = SessionAnalysis::empty();
        assert!(analysis.sessions.is_empty());
        assert_eq!(analysis.breakdown, SessionBreakdown::default());
        assert_eq!(analysis.result.completeness, Completeness::Unknown);
        assert!(!analysis.is_exhaustive());
    }

    #[test]
    fn truncated_evidence_is_measured_not_assumed() {
        let mut record = tcp("10.0.0.1", 1, "10.0.0.2", 2, SYN, 60);
        record.original_length = ByteCount(120);
        record.dissection = DissectionStatus::Truncated;
        assert!(record.is_truncated());
        assert_eq!(record.timestamp, Timestamp::micros(1_700_000_000_000_000));
    }
}
