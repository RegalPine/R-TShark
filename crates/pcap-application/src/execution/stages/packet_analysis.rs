//! STG-002: packet analysis, the one engine reading every later stage consumes
//! (PCAP-SD-008 §6.1 STG-002, PCAP-PLAN-001 A5.1).
//!
//! The pipeline reads the capture exactly once per decode (§10.2): one pass
//! through the record port files the records and the coverage they measured,
//! one pass through the observation port files the events in the observation
//! decode. Both artifacts keep the stream's stop in place — a cancellation or
//! timeout travels to the transport and exchange pipelines as the same `Err`
//! tail the engine emitted, so a stopped run is reported as stopped, never as
//! exhausted.
//!
//! When the deployment wired no observation adapter, the observation artifact
//! is simply absent: consumers tell absent from empty (§18.2), and the stage
//! says so in its own note rather than substituting an empty reading.
use crate::detection::service::Reading;
use crate::execution::artifacts::{keys, take, RunParameters};
use crate::execution::scan::{scan, ScanReport};
use crate::execution::stages::{coverage_outcome, memory_handle, run_parameters_input};
use crate::services::{observation_stream, record_stream, AggregateLimits, RequestScope};
use futures::StreamExt;
use pcap_domain::{
    AnalysisResult, AnalysisScope, ArtifactKind, PacketObservation, PacketRecord, StageKind,
};
use pcap_infrastructure::observability::metrics;
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, ObservationEvent, PacketAnalyzer,
    PacketObservationAnalyzer, StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// The records one engine reading absorbed, with the coverage it measured.
#[derive(Clone, Debug)]
/// Crate-internal vocabulary: the record set flows between the stages of
/// one run, never out of the application crate.
pub(crate) struct RecordSet {
    /// Records in capture order.
    pub(crate) records: Vec<PacketRecord>,
    /// The measured outcome of the consumption.
    pub(crate) report: ScanReport,
    /// The scope the reading covered, as a result reports it (filter and
    /// budget included).
    pub(crate) scope: AnalysisScope,
    /// The instants the reading saw, for the window the detection judges and
    /// the range the report's capture assessment states.
    pub(crate) reading: Reading,
}

impl RecordSet {
    /// The coverage report the aggregations carry on (§18).
    pub(crate) fn result(&self) -> AnalysisResult {
        self.report.result(self.scope.clone())
    }
}

/// The same reading in the observation decode. The `Err` tail is kept whole:
/// a stop reason travels to the transport and exchange pipelines so a
/// cancelled run reports cancellation, not exhaustion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ObservationSet {
    pub(crate) events: Vec<Result<ObservationEvent, AnalysisError>>,
}

impl ObservationSet {
    /// Rebuilds the stream the pipelines fold; order and the error tail are
    /// exactly what the engine emitted.
    pub(crate) fn stream(
        &self,
    ) -> futures::stream::BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
        futures::stream::iter(self.events.clone()).boxed()
    }

    /// The packet observations the reading decoded, issues and stops aside.
    pub(crate) fn packets(&self) -> Vec<PacketObservation> {
        self.events
            .iter()
            .filter_map(|event| match event {
                Ok(ObservationEvent::Packet(observation)) => Some((**observation).clone()),
                _ => None,
            })
            .collect()
    }
}

/// The pipeline's single reading stage: every downstream artifact folds one
/// of these two sets, so the engine is asked once per decode, not once per
/// use case (§10.4's memory rule).
pub struct PacketAnalysisStage {
    analyzer: Arc<dyn PacketAnalyzer>,
    observation: Option<Arc<dyn PacketObservationAnalyzer>>,
    limits: AggregateLimits,
}

impl PacketAnalysisStage {
    pub fn new(analyzer: Arc<dyn PacketAnalyzer>) -> Self {
        Self {
            analyzer,
            observation: None,
            limits: AggregateLimits::default(),
        }
    }

    /// Wires the observation port. Without it the observation artifact is
    /// absent and every observation consumer states the gap (§18.2).
    #[must_use]
    pub fn with_observation(mut self, observation: Arc<dyn PacketObservationAnalyzer>) -> Self {
        self.observation = Some(observation);
        self
    }

    #[must_use]
    pub fn with_limits(mut self, limits: AggregateLimits) -> Self {
        self.limits = limits;
        self
    }
}

#[async_trait::async_trait]
impl AnalysisStage for PacketAnalysisStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::PacketAnalysis)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::PacketObservationStream]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![run_parameters_input()]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let parameters = take::<RunParameters>(context.values.as_ref(), keys::RUN_PARAMETERS)?;
        let request = &parameters.detection;
        let scope = RequestScope::from_parts(
            request.capture_id.clone(),
            request.display_filter.clone(),
            request.time_range.clone(),
            request.endpoint.clone(),
        );
        // Detection judges every protocol the capture carries, so no engine
        // side filter is imposed beyond what the client asked for.
        let filter = scope.engine_filter(None)?;
        let budget = self.limits.record_budget(request.record_limit);

        let mut records = Vec::new();
        let mut reading = Reading::default();
        let stream = record_stream(
            self.analyzer.as_ref(),
            &scope.source,
            filter.clone(),
            Some(budget.saturating_add(1)),
            context.cancellation.clone(),
        );
        let report = scan(stream, Some(budget), None, |record| {
            reading.observe(record.timestamp);
            records.push(record.clone());
        })
        .await?;
        let record_set = RecordSet {
            scope: scope.scope(filter.as_deref(), Some(budget)),
            records,
            report,
            reading,
        };
        let result = record_set.result();
        // Parse and normalization share the one reading this stage absorbed
        // (SD-012 §15.2): the counters move on the records actually read.
        metrics::record_stage(StageKind::PacketAnalysis, result.records_processed.get(), 0);
        context.values.put(keys::RECORDS, Arc::new(record_set));
        let mut handles = vec![memory_handle(
            &context,
            keys::RECORDS,
            ArtifactKind::PacketObservationStream,
        )];

        // The observation decode reads the same scope through the same
        // authorization boundary (A1.11's two-report rule), buffered so the
        // later stages fold it without asking the engine again.
        let observation_read = match self.observation.as_ref() {
            Some(port) => {
                let events = observation_stream(
                    port.as_ref(),
                    &scope.source,
                    filter.clone(),
                    Some(budget.saturating_add(1)),
                    context.cancellation.clone(),
                );
                let set = ObservationSet {
                    events: events.collect().await,
                };
                context.values.put(keys::OBSERVATIONS, Arc::new(set));
                handles.push(memory_handle(
                    &context,
                    keys::OBSERVATIONS,
                    ArtifactKind::PacketObservationStream,
                ));
                true
            }
            None => false,
        };
        if observation_read {
            Ok(coverage_outcome(handles, &result, None))
        } else {
            // The observation decode is half the reading the stage was given;
            // skipping it is a stated gap whatever the record pass measured
            // (§14), so the coverage facts and the gap share one note.
            Ok(StageOutcome::partial(
                handles,
                format!(
                    "no observation port is wired, so the observation decode was not read; \
                     the transport, exchange and timeline stages report the gap instead of an \
                     empty reading; the record pass ended in {} after {} records ({} failed to decode)",
                    result.termination_reason.as_str(),
                    result.records_processed.get(),
                    result.records_failed.get(),
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionRequest;
    use crate::execution::artifacts::RunArtifacts;
    use crate::support::{record_between, stream_failure, FakeAnalyzer};
    use pcap_domain::{Endpoint, PacketCount, TerminationReason};
    use tokio_util::sync::CancellationToken;

    fn record(number: u64) -> PacketRecord {
        record_between(
            number,
            Endpoint::network("10.0.0.1", Some(1)),
            Endpoint::network("10.0.0.2", Some(2)),
            "frame:eth:ip:tcp",
            60,
            1_700_000_000_000_000 + i64::try_from(number).unwrap_or_default(),
        )
    }

    /// A context whose workspace is returned, so a test can read what the
    /// stage filed.
    fn context() -> (StageContext, Arc<RunArtifacts>) {
        let values = Arc::new(RunArtifacts::new());
        values.put(
            keys::RUN_PARAMETERS,
            Arc::new(RunParameters {
                detection: DetectionRequest::new("captures/a.pcap"),
                flow_top_n: 10,
                session_top_n: 10,
                file_format: None,
            }),
        );
        let context = StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values.clone());
        (context, values)
    }

    #[tokio::test]
    async fn one_reading_files_records_and_their_coverage() {
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::records(vec![record(1), record(2)]));
        let stage = PacketAnalysisStage::new(analyzer);
        let (context, values) = context();
        let outcome = stage.execute(context).await.expect("the reading");
        assert!(
            outcome.is_partial(),
            "the unwired observation decode is stated, never silent"
        );
        assert_eq!(outcome.artifacts.len(), 1, "no observation artifact");
        let records = values
            .take::<RecordSet>(keys::RECORDS)
            .expect("the record set");
        assert_eq!(records.records.len(), 2);
        assert_eq!(records.result().records_processed, PacketCount(2));
        assert_eq!(
            records.result().termination_reason,
            TerminationReason::Exhausted
        );
    }

    #[tokio::test]
    async fn a_stopped_reading_states_its_stop_instead_of_exhaustion() {
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(vec![
            Ok(record(1)),
            stream_failure(AnalysisError::Timeout),
        ]));
        let stage = PacketAnalysisStage::new(analyzer);
        let (context, values) = context();
        let outcome = stage.execute(context).await.expect("a partial reading");
        assert!(outcome.is_partial(), "a timeout is stated, not absorbed");
        let note = outcome.note.expect("the stop is explained");
        assert!(note.contains("timed_out"), "{note}");
        let records = values.take::<RecordSet>(keys::RECORDS).expect("filed");
        assert_eq!(
            records.result().termination_reason,
            TerminationReason::TimedOut
        );
    }

    #[tokio::test]
    async fn an_unwired_observation_port_is_a_stated_gap_not_an_empty_reading() {
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::records(vec![record(1)]));
        let stage = PacketAnalysisStage::new(analyzer);
        let (context, values) = context();
        let outcome = stage.execute(context).await.expect("the reading");
        assert!(outcome.is_partial());
        assert!(
            values.find::<ObservationSet>(keys::OBSERVATIONS).is_none(),
            "absent is not empty: no observation artifact is filed"
        );
    }

    #[test]
    fn an_observation_set_replays_in_order_with_its_error_tail() {
        let observation = pcap_domain::PacketObservation {
            packet_number: 1,
            timestamp: None,
            frame: pcap_domain::FrameObservation {
                captured_length: 60,
                original_length: Some(60),
                interface_id: None,
            },
            link: None,
            network: None,
            transport: None,
            application: Vec::new(),
            raw_protocols: Vec::new(),
        };
        let set = ObservationSet {
            events: vec![
                Ok(ObservationEvent::Packet(Box::new(observation))),
                Err(AnalysisError::Cancelled),
            ],
        };
        let stream = set.stream();
        let replayed: Vec<Result<ObservationEvent, AnalysisError>> =
            futures::executor::block_on(stream.collect());
        assert_eq!(replayed.len(), 2, "order and the error tail survive");
        assert!(matches!(replayed[1], Err(AnalysisError::Cancelled)));
        assert_eq!(set.packets().len(), 1, "packets only, issues aside");
    }
}
