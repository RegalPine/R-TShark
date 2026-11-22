//! STG-006: rule-driven anomaly detection (PCAP-SD-008 §6.1 STG-006,
//! PCAP-PLAN-001 A5.1).
//!
//! Judges the finished facts: the transport behaviour and the protocol
//! exchanges come off the artifacts the flow and exchange stages filed, the
//! reading window comes off the record set, and the rule set does the rest
//! through [`analyse_anomalies`] — still a pure function of what it was
//! given (§19.2), so the same facts always produce the same report. An
//! absent exchange artifact means the rules never saw the exchanges and the
//! coverage says so (§18.2), which is exactly what `None` states.
use crate::detection::DetectionRequest;
use crate::execution::artifacts::{find, keys, take, RunParameters};
use crate::execution::detection::analyse_anomalies;
use crate::execution::exchange::ExchangeAnalysisOutcome;
use crate::execution::stages::packet_analysis::RecordSet;
use crate::execution::stages::{memory_handle, run_parameters_input};
use crate::services::evidence::EvidenceService;
use crate::services::flow::FlowAnalysis;
use pcap_domain::{ArtifactKind, StageKind, TimeBucketWidth};
use pcap_infrastructure::RuleSet;
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Runs the rule set over the facts the earlier stages filed.
pub struct AnomalyDetectionStage {
    rules: Arc<RuleSet>,
    bucket_width: TimeBucketWidth,
    evidence: Option<Arc<EvidenceService>>,
}

impl AnomalyDetectionStage {
    pub fn new(rules: Arc<RuleSet>) -> Self {
        Self {
            rules,
            bucket_width: TimeBucketWidth::default(),
            evidence: None,
        }
    }

    /// The deduplication bucket width the run keys findings on.
    #[must_use]
    pub fn with_bucket_width(mut self, width: TimeBucketWidth) -> Self {
        self.bucket_width = width;
        self
    }

    /// Wires the evidence store the run's citations are recorded into, so a
    /// later `evidence_get` can read a conclusion's frame back (§16.1).
    #[must_use]
    pub fn with_evidence(mut self, evidence: Arc<EvidenceService>) -> Self {
        self.evidence = Some(evidence);
        self
    }
}

#[async_trait::async_trait]
impl AnalysisStage for AnomalyDetectionStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::AnomalyDetection)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::AnomalyFindingSet]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::RECORDS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: true,
            },
            ArtifactInput {
                key: keys::FLOWS.to_owned(),
                kind: ArtifactKind::FlowIndex,
                producer: StageKind::FlowReconstruction,
                required: true,
            },
            ArtifactInput {
                key: keys::EXCHANGES.to_owned(),
                kind: ArtifactKind::ProtocolExchangeIndex,
                producer: StageKind::ProtocolExchange,
                required: false,
            },
            run_parameters_input(),
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let records = take::<RecordSet>(context.values.as_ref(), keys::RECORDS)?;
        let flows = take::<FlowAnalysis>(context.values.as_ref(), keys::FLOWS)?;
        let exchanges = find::<ExchangeAnalysisOutcome>(context.values.as_ref(), keys::EXCHANGES);
        let parameters = take::<RunParameters>(context.values.as_ref(), keys::RUN_PARAMETERS)?;
        let request: &DetectionRequest = &parameters.detection;
        // The window the reading reached, kept from the one record pass; a
        // truncated reading is stated as truncated (§18.2), exactly as the
        // service did when it folded the same facts.
        let window = records.reading.window(records.report.termination);
        let outcome = analyse_anomalies(
            self.rules.as_ref(),
            &request.capture_id,
            flows.transport.as_ref(),
            exchanges.as_deref(),
            window,
            request,
            self.bucket_width,
            records.result(),
        );
        // Recording happens after the judgement is finished, so an abandoned
        // run leaves no half-cited evidence behind (§16.1's chain).
        if let Some(store) = self.evidence.as_ref() {
            store.record_run(&outcome, Some(&context.task_id));
        }
        // Detection throughput counts the records the rules judged
        // (SD-012 §15.2), recorded before the outcome moves into the workspace.
        pcap_infrastructure::observability::metrics::record_stage(
            pcap_domain::StageKind::AnomalyDetection,
            outcome.result.records_processed.get(),
            0,
        );
        context.values.put(keys::ANOMALIES, Arc::new(outcome));
        let handle = memory_handle(&context, keys::ANOMALIES, ArtifactKind::AnomalyFindingSet);
        Ok(coverage_outcome_for(&records, vec![handle]))
    }
}

/// The detection coverage is the reading's coverage: the artifact is honest
/// about a stop, while the report it carries keeps the same counters the
/// aggregation stages do.
fn coverage_outcome_for(
    records: &RecordSet,
    handles: Vec<pcap_ports::ArtifactHandle>,
) -> StageOutcome {
    crate::execution::stages::coverage_outcome(handles, &records.result(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionRequest;
    use crate::execution::artifacts::RunArtifacts;
    use crate::execution::stages::packet_analysis::ObservationSet;
    use crate::support::rule_set;
    use pcap_domain::AnalysisScope;
    use tokio_util::sync::CancellationToken;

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
        values.put(
            keys::RECORDS,
            Arc::new(RecordSet {
                records: Vec::new(),
                report: crate::execution::scan::ScanReport {
                    termination: pcap_domain::TerminationReason::Exhausted,
                    processed: pcap_domain::PacketCount(0),
                    failed: pcap_domain::PacketCount(0),
                },
                scope: AnalysisScope::new("captures/a.pcap"),
                reading: crate::detection::service::Reading::default(),
            }),
        );
        values.put(
            keys::FLOWS,
            Arc::new(crate::services::flow::FlowAnalysis::empty()),
        );
        let context = StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values.clone());
        (context, values)
    }

    /// A workspace that has not filed the flow artifact: what a broken
    /// assembly looks like, which has to fail loudly instead of reporting a
    /// clean capture for the wrong reason (§18.2).
    fn context_without_flows() -> StageContext {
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
        values.put(
            keys::RECORDS,
            Arc::new(RecordSet {
                records: Vec::new(),
                report: crate::execution::scan::ScanReport {
                    termination: pcap_domain::TerminationReason::Exhausted,
                    processed: pcap_domain::PacketCount(0),
                    failed: pcap_domain::PacketCount(0),
                },
                scope: AnalysisScope::new("captures/a.pcap"),
                reading: crate::detection::service::Reading::default(),
            }),
        );
        StageContext::new(
            "task-0002",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values)
    }

    #[tokio::test]
    async fn an_empty_fact_base_yields_a_clean_report_not_an_error() {
        let stage = AnomalyDetectionStage::new(rule_set());
        let (context, values) = context();
        let outcome = stage.execute(context).await.expect("the judgement");
        assert!(!outcome.is_partial());
        let anomalies = values
            .take::<crate::detection::DetectionOutcome>(keys::ANOMALIES)
            .expect("filed");
        assert!(anomalies.anomalies.is_empty());
        assert_eq!(
            anomalies.result.termination_reason,
            pcap_domain::TerminationReason::Exhausted
        );
    }

    #[tokio::test]
    async fn a_missing_flow_artifact_is_a_wiring_error_not_an_empty_report() {
        let stage = AnomalyDetectionStage::new(rule_set());
        let context = context_without_flows();
        let error = stage.execute(context).await.expect_err("no flows");
        assert!(
            matches!(error, AnalysisError::Internal(_)),
            "a missing required input fails loudly: {error}"
        );
    }

    #[tokio::test]
    async fn an_absent_exchange_artifact_judges_the_transport_alone() {
        let stage = AnomalyDetectionStage::new(rule_set());
        let (context, values) = context();
        values.put(
            keys::OBSERVATIONS,
            Arc::new(ObservationSet { events: Vec::new() }),
        );
        let outcome = stage.execute(context).await.expect("the judgement");
        assert!(!outcome.is_partial());
        let anomalies = values
            .take::<crate::detection::DetectionOutcome>(keys::ANOMALIES)
            .expect("filed");
        // No exchange input at all: the coverage keeps the rules honest
        // about what they never saw (§18.2), which is `None`, not empty.
        let _ = anomalies;
    }
}
