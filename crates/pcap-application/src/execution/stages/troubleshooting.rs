//! STG-007: troubleshooting diagnosis (PCAP-SD-008 §6.1 STG-007,
//! PCAP-PLAN-001 A5.1).
//!
//! Runs the six-layer diagnostic pipeline over what detection already
//! produced (PCAP-SD-006 §3.1): one immutable snapshot enters as the four
//! read-only port views, exactly as the task body assembled it before the
//! stages existed — the stage is the same judgement, fed from artifacts
//! instead of two use-case closures (§10.2). The capture quality the
//! diagnosis inherits comes off the transport facts, so a real diagnosis now
//! states it where the closure path left it absent; the capture metadata is
//! synthesized from the detection coverage, as before (§5.1).
use crate::diagnosis::{DiagnosticRequest, DiagnosticService, SnapshotFacts};
use crate::execution::artifacts::{find, keys, take, RunParameters};
use crate::execution::exchange::ExchangeAnalysisOutcome;
use crate::execution::stages::{memory_handle, run_parameters_input};
use crate::services::flow::FlowAnalysis;
use crate::services::session::SessionAnalysis;
use pcap_domain::{ArtifactKind, CaptureMetadata, StageKind};
use pcap_ports::{
    AnalysisError, AnalysisStage, AnomalyFindingProvider, ArtifactInput, DiagnosticPolicyProvider,
    EvidenceProvider, HypothesisRuleProvider, ProtocolExchangeProvider, SessionProvider,
    StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Runs the diagnostic intelligence over the detection artifact.
pub struct TroubleshootingStage {
    rules: Arc<dyn HypothesisRuleProvider>,
    policy: Arc<dyn DiagnosticPolicyProvider>,
}

impl TroubleshootingStage {
    pub fn new(
        rules: Arc<dyn HypothesisRuleProvider>,
        policy: Arc<dyn DiagnosticPolicyProvider>,
    ) -> Self {
        Self { rules, policy }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for TroubleshootingStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::Troubleshooting)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::DiagnosticResult]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::ANOMALIES.to_owned(),
                kind: ArtifactKind::AnomalyFindingSet,
                producer: StageKind::AnomalyDetection,
                required: true,
            },
            ArtifactInput {
                key: keys::SESSIONS.to_owned(),
                kind: ArtifactKind::SessionIndex,
                producer: StageKind::SessionReconstruction,
                required: true,
            },
            ArtifactInput {
                key: keys::EXCHANGES.to_owned(),
                kind: ArtifactKind::ProtocolExchangeIndex,
                producer: StageKind::ProtocolExchange,
                required: false,
            },
            ArtifactInput {
                // The capture quality rides the transport facts; without
                // them the diagnosis states no quality claim (§5.1).
                key: keys::FLOWS.to_owned(),
                kind: ArtifactKind::FlowIndex,
                producer: StageKind::FlowReconstruction,
                required: false,
            },
            run_parameters_input(),
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let detection =
            take::<crate::detection::DetectionOutcome>(context.values.as_ref(), keys::ANOMALIES)?;
        let sessions = take::<SessionAnalysis>(context.values.as_ref(), keys::SESSIONS)?;
        let exchanges = find::<ExchangeAnalysisOutcome>(context.values.as_ref(), keys::EXCHANGES);
        let flows = find::<FlowAnalysis>(context.values.as_ref(), keys::FLOWS);
        let parameters = take::<RunParameters>(context.values.as_ref(), keys::RUN_PARAMETERS)?;

        let capture_quality = flows
            .as_ref()
            .and_then(|flows| flows.transport.as_ref())
            .map(|transport| transport.quality.clone());
        let snapshot = SnapshotFacts::from_detection(&detection)
            .with_sessions(&sessions.sessions)
            .with_exchanges(exchanges.as_deref())
            .with_capture_quality(capture_quality);
        // 每次任务一个新管线：两次诊断不共享状态（§3.2）。同一条快照以四
        // 个端口视图进入管线，与授权引擎的共享模式一致。
        let snapshot = Arc::new(snapshot);
        let service = DiagnosticService::new(
            Arc::clone(&snapshot) as Arc<dyn AnomalyFindingProvider>,
            Arc::clone(&snapshot) as Arc<dyn EvidenceProvider>,
            Arc::clone(&self.rules),
            Arc::clone(&self.policy),
        )
        .with_sessions(Arc::clone(&snapshot) as Arc<dyn SessionProvider>)
        .with_exchanges(Arc::clone(&snapshot) as Arc<dyn ProtocolExchangeProvider>);

        // 检测跑全量规则（诊断要看见全部异常）；元数据从检测覆盖合成。
        let metadata = CaptureMetadata {
            records_total: detection
                .result
                .records_processed
                .get()
                .saturating_add(detection.result.records_failed.get()),
            records_failed: detection.result.records_failed.get(),
            completeness: detection.result.completeness,
            termination_reason: detection.result.termination_reason,
        };
        let request = DiagnosticRequest {
            capture_id: parameters.detection.capture_id.clone(),
            capture_metadata: metadata,
        };
        let outcome = service
            .run(request)
            .map_err(|failure| AnalysisError::Internal(failure.to_string()))?;
        context.values.put(keys::DIAGNOSIS, Arc::new(outcome));
        let handle = memory_handle(&context, keys::DIAGNOSIS, ArtifactKind::DiagnosticResult);
        Ok(StageOutcome::completed(vec![handle]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionRequest;
    use crate::execution::artifacts::RunArtifacts;
    use crate::execution::diagnosis::DiagnosisOutcome;
    use crate::execution::stages::packet_analysis::RecordSet;
    use crate::services::flow::FlowAnalysis;
    use crate::services::session::SessionAnalysis;
    use crate::support::rule_set;
    use pcap_domain::{AnalysisScope, Completeness, TerminationReason};
    use tokio_util::sync::CancellationToken;

    fn detection_outcome() -> crate::detection::DetectionOutcome {
        use crate::detection::service::DetectionOutcome;
        DetectionOutcome {
            result: crate::execution::scan::ScanReport::default()
                .result(AnalysisScope::new("captures/a.pcap")),
            anomalies: Vec::new(),
            findings: Vec::new(),
            relations: Vec::new(),
            citations: Vec::new(),
            coverage: crate::detection::coverage::CoverageReport {
                rules: Vec::new(),
                candidates: 0,
                findings: 0,
                duplicates: 0,
            },
            summary: crate::detection::service::DetectionSummary::default(),
            limitations: Vec::new(),
            rule_versions: Vec::new(),
            settings: crate::detection::service::ConfigurationSnapshot {
                rule_set_version: "test".into(),
                settings: Vec::new(),
                resource: rule_set().resource(),
            },
        }
    }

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
        values.put(keys::ANOMALIES, Arc::new(detection_outcome()));
        values.put(keys::SESSIONS, Arc::new(SessionAnalysis::empty()));
        values.put(keys::FLOWS, Arc::new(FlowAnalysis::empty()));
        values.put(
            keys::RECORDS,
            Arc::new(RecordSet {
                records: Vec::new(),
                report: crate::execution::scan::ScanReport::default(),
                scope: AnalysisScope::new("captures/a.pcap"),
                reading: crate::detection::service::Reading::default(),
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

    fn stage() -> TroubleshootingStage {
        // The composition root wires the built-in templates and the weighted
        // policy; a test uses the same pair under the specification's bounds.
        let rules: Arc<dyn HypothesisRuleProvider> =
            Arc::new(pcap_infrastructure::diagnosis::BuiltinHypothesisRules);
        let policy: Arc<dyn DiagnosticPolicyProvider> =
            Arc::new(pcap_infrastructure::diagnosis::WeightedScoringPolicy::with_spec_limits());
        TroubleshootingStage::new(rules, policy)
    }

    #[tokio::test]
    async fn a_diagnosis_runs_to_a_filed_outcome_with_a_stated_coverage() {
        let diagnosis = stage();
        let (context, values) = context();
        let outcome = diagnosis.execute(context).await.expect("the diagnosis");
        assert!(!outcome.is_partial());
        let filed = values
            .take::<DiagnosisOutcome>(keys::DIAGNOSIS)
            .expect("filed");
        assert_eq!(
            filed.result.overall_status,
            pcap_domain::DiagnosisStatus::NoAnomalyObserved,
            "an empty fact base observes no anomaly, not silence"
        );
    }

    #[tokio::test]
    async fn the_capture_metadata_speaks_the_detection_coverage() {
        let diagnosis = stage();
        let (context, values) = context();
        let _ = diagnosis.execute(context).await;
        let filed = values
            .take::<DiagnosisOutcome>(keys::DIAGNOSIS)
            .expect("filed");
        let metadata = &filed.context.capture_metadata;
        assert_eq!(
            metadata.completeness,
            Completeness::Partial,
            "an unknown termination never claims completeness"
        );
        assert_eq!(metadata.termination_reason, TerminationReason::Unknown);
        assert_eq!(metadata.records_total, 0);
    }

    #[tokio::test]
    async fn a_missing_session_artifact_is_a_wiring_error() {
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
        values.put(keys::ANOMALIES, Arc::new(detection_outcome()));
        let context = StageContext::new(
            "task-0003",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values);
        let error = stage().execute(context).await.expect_err("no sessions");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }
}
