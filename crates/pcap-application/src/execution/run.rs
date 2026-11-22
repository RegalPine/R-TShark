//! One pipeline run: plan, schedule, aggregate (PCAP-PLAN-001 A5.4,
//! PCAP-SD-008 §8, §14, §15).
//!
//! [`PipelineRun::execute`] is the whole engine in one call: it builds the
//! validated execution plan for the caller's targets, drives the stage
//! scheduler over one run workspace, and harvests the task result from the
//! artifact the caller's stage filed. The failure rules live in exactly one
//! place: a `FailTask` stage's error travels verbatim (a client's own
//! message, not a scheduler's paraphrase), a failed harvest is located by
//! stage, and a usable artifact is reported with the coverage its stages
//! measured — a truncated reading is partial, never dressed up as complete.
//!
//! [`StageWiring`] is the assembly vocabulary: it names the nine
//! implementations one deployment runs, so the composition root and the
//! tests build the same registry from the same words. Nothing here knows a
//! wire protocol; the tools hand in a request-shaped [`RunParameters`] and
//! take the typed result back.
use crate::detection::{DetectionOutcome, DetectionRequest};
use crate::execution::artifacts::{find, keys, RunArtifacts, RunParameters};
use crate::execution::diagnosis::DiagnosisOutcome;
use crate::execution::exchange::ExchangeAnalysisOutcome;
use crate::execution::pipeline::StageCatalog;
use crate::execution::plan::ExecutionPlan;
use crate::execution::registry::{TaskCompletion, TaskOutcome, TaskResult};
use crate::execution::stages::{
    AnomalyDetectionStage, CaptureValidationStage, FlowReconstructionStage, PacketAnalysisStage,
    ProtocolExchangeStage, RegistryError, ReportGenerationStage, SessionReconstructionStage,
    StageRegistry, TimelineBuildingStage, TroubleshootingStage,
};
use crate::report::ReportLimits;
use crate::services::evidence::EvidenceService;
use crate::services::flow::FlowAnalysis;
use crate::services::session::SessionAnalysis;
use crate::services::AggregateLimits;
use pcap_contracts::{FlowRequest, SessionRequest};
use pcap_domain::{AnalysisScope, PacketCount, StageAttempt, StageKind, StageState, TaskProgress};
use pcap_infrastructure::orchestration::{
    StageDisposition, StageExecution, StageFailurePolicy, StageScheduler,
};
use pcap_infrastructure::RuleSet;
use pcap_ports::{
    AnalysisError, AnalysisStage, CaptureMetadataReader, DiagnosticLimits,
    DiagnosticPolicyProvider, HypothesisRuleProvider, PacketAnalyzer, PacketObservationAnalyzer,
    StageContext,
};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// The stage set a flow analysis schedules (A5.4). `targets[0]` is the
/// harvest — the artifact the caller's result is read from — and the plan
/// schedules the whole closure in chain order whatever the listing says.
pub const FLOW_TARGETS: &[StageKind] = &[StageKind::FlowReconstruction];

/// The stage set a session analysis schedules: the session fold is the
/// harvest, the flow stage produces the transport facts it reports beside
/// the sessions, and the exchange stage the correlated protocol section.
pub const SESSION_TARGETS: &[StageKind] = &[
    StageKind::SessionReconstruction,
    StageKind::FlowReconstruction,
    StageKind::ProtocolExchange,
];

/// The stage set an anomaly detection schedules (the chain feeds it whole).
pub const ANOMALY_TARGETS: &[StageKind] = &[StageKind::AnomalyDetection];

/// The stage set a troubleshooting diagnosis schedules.
pub const DIAGNOSIS_TARGETS: &[StageKind] = &[StageKind::Troubleshooting];

/// The nine implementations one deployment runs, named once (A5.4).
///
/// Every field is the wiring decision the composition root makes; the
/// registry builder turns them into the stage set every run schedules
/// against. Diagnosis rules and policy moved here from the task service so
/// the stage carries them, not the closure that used to assemble it.
pub struct StageWiring {
    /// STG-001 reads the capture facts through this port.
    pub metadata: Arc<dyn CaptureMetadataReader>,
    /// STG-002 reads the one record pass through this port.
    pub analyzer: Arc<dyn PacketAnalyzer>,
    /// STG-002 additionally files the observation decode; without it the
    /// observation artifact is absent and its consumers state the gap (§18.2).
    pub observation: Option<Arc<dyn PacketObservationAnalyzer>>,
    /// The rule set STG-006 judges with, resolved from `[detection]`.
    pub rules: Arc<RuleSet>,
    /// The exchange correlation STG-005 runs (A2.7's configuration).
    pub exchanges: crate::execution::exchange::ExchangeConfig,
    /// The hypothesis templates STG-007 arms (DR-020).
    pub diagnosis_rules: Arc<dyn HypothesisRuleProvider>,
    /// The scoring policy STG-007 weighs with (DR-020).
    pub diagnosis_policy: Arc<dyn DiagnosticPolicyProvider>,
    /// The aggregation budgets the folding stages honour.
    pub limits: AggregateLimits,
    /// Where STG-006 records the citations it issues, when the deployment
    /// wired an evidence store.
    pub evidence: Option<Arc<EvidenceService>>,
    /// The `[report]` bounds STG-009 fills within.
    pub report_limits: ReportLimits,
    /// The `[diagnostic]` bounds STG-008 orders within.
    pub timeline_limits: DiagnosticLimits,
    /// How wide one run may dispatch its stages in parallel (A5.7,
    /// PCAP-SD-012 §14's per-task stage cap).
    pub stage_width: usize,
}

impl StageWiring {
    /// The stage registry these wiring decisions produce (PCAP-SD-008 §6.1).
    pub fn registry(&self) -> Result<StageRegistry, RegistryError> {
        let mut packet = PacketAnalysisStage::new(Arc::clone(&self.analyzer));
        if let Some(observation) = self.observation.as_ref() {
            packet = packet.with_observation(Arc::clone(observation));
        }
        let packet = packet.with_limits(self.limits);
        let mut detection = AnomalyDetectionStage::new(Arc::clone(&self.rules));
        if let Some(evidence) = self.evidence.as_ref() {
            detection = detection.with_evidence(Arc::clone(evidence));
        }
        let stages: Vec<Box<dyn AnalysisStage>> = vec![
            Box::new(CaptureValidationStage::new(Arc::clone(&self.metadata))),
            Box::new(packet),
            Box::new(FlowReconstructionStage::new(self.limits)),
            Box::new(SessionReconstructionStage::new(self.limits)),
            Box::new(ProtocolExchangeStage::new(self.exchanges.clone())),
            Box::new(detection),
            Box::new(TroubleshootingStage::new(
                Arc::clone(&self.diagnosis_rules),
                Arc::clone(&self.diagnosis_policy),
            )),
            Box::new(TimelineBuildingStage::new(self.timeline_limits)),
            Box::new(ReportGenerationStage::new(self.report_limits)),
        ];
        let mut registry = StageRegistry::empty();
        for stage in stages {
            registry.register_boxed(stage)?;
        }
        Ok(registry)
    }

    /// The run engine these wiring decisions produce: the registry is
    /// validated once, at assembly, so a wiring bug stops the deployment
    /// instead of the first client that names a target.
    pub fn pipeline(&self) -> Result<PipelineRun, RegistryError> {
        let registry = Arc::new(self.registry()?);
        registry.validate()?;
        Ok(
            PipelineRun::new(registry, StageCatalog::with_standard_stages(), self.limits)
                .with_stage_width(self.stage_width),
        )
    }
}

/// One run's engine: the validated plan, the bounded scheduler and the
/// budgets the folding stages keep (PCAP-SD-008 §8, §15).
pub struct PipelineRun {
    registry: Arc<StageRegistry>,
    catalog: StageCatalog,
    scheduler: Arc<StageScheduler>,
    limits: AggregateLimits,
}

/// One finished run: what the task reports and how every stage ended
/// (A5.5, PCAP-SD-009 §7.2). The attempts are the run's stage history —
/// they are appended to the task's record once, never rewritten.
#[derive(Debug)]
pub struct RunOutcome {
    /// What the run reported: a completion, or the located failure the
    /// registry records (§14.2/§14.3). A `FailTask` failure is the stage's
    /// own error, verbatim.
    pub completion: TaskOutcome,
    /// Every stage attempt of the run, in chain order. A stage that never
    /// ran is in here too, with the state the run ended it in.
    pub attempts: Vec<StageAttempt>,
}

impl PipelineRun {
    /// Caps every stage attempt at `timeout` (PCAP-SD-009 §6.2): a stage
    /// that has not answered when the cap runs out is recorded timed out
    /// and the failure policy judges it. The task's own deadline stays the
    /// outer bound, so no stage cap widens what the task may spend.
    pub fn with_stage_timeout(mut self, timeout: Duration) -> Self {
        self.scheduler = Arc::new(StageScheduler::standard().with_stage_budget(Some(timeout)));
        self
    }

    /// Widths the scheduler's parallel dispatch (A5.7): the deployment's
    /// `max_concurrent_stages` replaces the specification default, and a
    /// stage budget set earlier survives the re-width.
    pub fn with_stage_width(mut self, width: usize) -> Self {
        let scheduler = StageScheduler::clone(&self.scheduler);
        self.scheduler = Arc::new(scheduler.with_max_parallel(width));
        self
    }

    /// An engine over an explicit registry and catalog, at the
    /// specification default parallel width; `with_stage_width` names the
    /// configured one.
    pub fn new(
        registry: Arc<StageRegistry>,
        catalog: StageCatalog,
        limits: AggregateLimits,
    ) -> Self {
        Self {
            registry,
            catalog,
            scheduler: Arc::new(StageScheduler::standard()),
            limits,
        }
    }

    /// The registry the runs schedule against, for callers that assert on
    /// the assembly itself.
    pub fn registry(&self) -> &StageRegistry {
        &self.registry
    }

    /// The budgets the folding stages honour, so a caller resolves a
    /// client's `top_n` against the same ceilings the stages use.
    pub fn limits(&self) -> &AggregateLimits {
        &self.limits
    }

    /// The run parameters a flow request becomes (A5.2): the record pass
    /// names the scope the flow stage folds, and the ranking width is the
    /// client's choice under the deployment ceiling.
    pub fn flow_parameters(&self, request: &FlowRequest) -> RunParameters {
        RunParameters {
            detection: DetectionRequest::new(request.capture_id.clone())
                .with_filter(request.display_filter.clone())
                .with_time_range(request.time_range.clone())
                .with_endpoint(request.endpoint.clone())
                .with_record_limit(request.record_limit),
            flow_top_n: self.limits.top_n(request.top_n, self.limits.max_top_flows),
            session_top_n: self.limits.top_n(None, self.limits.max_top_flows),
            file_format: None,
        }
    }

    /// The run parameters a session request becomes. The record pass reads
    /// every protocol — the stage decides TCP membership with the domain's
    /// own rule — so the scope the client named rides the detection request.
    pub fn session_parameters(&self, request: &SessionRequest) -> RunParameters {
        RunParameters {
            detection: DetectionRequest::new(request.capture_id.clone())
                .with_filter(request.display_filter.clone())
                .with_time_range(request.time_range.clone())
                .with_endpoint(request.endpoint.clone())
                .with_record_limit(request.record_limit),
            flow_top_n: self.limits.top_n(None, self.limits.max_top_flows),
            session_top_n: self.limits.top_n(request.top_n, self.limits.max_top_flows),
            file_format: None,
        }
    }

    /// The run parameters an already resolved detection request becomes
    /// (anomaly detection and diagnosis both judge under it).
    pub fn detection_parameters(&self, detection: &DetectionRequest) -> RunParameters {
        RunParameters {
            detection: detection.clone(),
            flow_top_n: self.limits.top_n(None, self.limits.max_top_flows),
            session_top_n: self.limits.top_n(None, self.limits.max_top_flows),
            file_format: None,
        }
    }

    /// Plans, schedules and harvests one run (A5.4, A5.5).
    ///
    /// `targets[0]` names the harvest: the stage whose artifact the caller's
    /// result is read from. Everything the plan's closure needs is scheduled
    /// before or beside it, under the failure policy of PCAP-SD-008 §14.2.
    /// The returned [`RunOutcome`] carries every stage attempt, so the
    /// caller's task record keeps the stage history even when the run fails.
    /// Only a run that never scheduled (no harvest, an invalid plan) fails
    /// without attempts: there are no stages to report.
    pub async fn execute(
        &self,
        targets: &[StageKind],
        parameters: RunParameters,
        task_id: &str,
        cancel: CancellationToken,
    ) -> Result<RunOutcome, AnalysisError> {
        let harvest = *targets.first().ok_or_else(|| {
            AnalysisError::Internal("a run has to name the stage its caller consumes".into())
        })?;
        let scope = AnalysisScope::new(&parameters.detection.capture_id);
        let plan = ExecutionPlan::build(&self.registry, &self.catalog, &scope, targets)
            .map_err(|error| AnalysisError::Internal(error.to_string()))?;
        let values = Arc::new(RunArtifacts::new());
        values.put(keys::RUN_PARAMETERS, Arc::new(parameters));
        let context =
            StageContext::new(task_id, plan.scope().clone(), cancel).with_values(values.clone());
        let stages: Vec<Arc<dyn AnalysisStage>> = plan
            .stage_kinds()
            .iter()
            .filter_map(|kind| self.registry.get(*kind))
            .collect();
        let executions = self.scheduler.run(stages, context).await;
        let attempts = attempts_of(&executions);
        // A FailTask failure is the task's own failure, in the words the
        // stage used (§14.2): no paraphrase, no wrapping. A stage that
        // outlived its deadline fails the task the same way, as a timeout.
        for execution in &executions {
            let failure_of_task = match &execution.disposition {
                StageDisposition::Failed { error }
                    if StageFailurePolicy::for_stage(execution.kind)
                        == StageFailurePolicy::FailTask =>
                {
                    Some(error.clone())
                }
                StageDisposition::TimedOut { .. }
                    if StageFailurePolicy::for_stage(execution.kind)
                        == StageFailurePolicy::FailTask =>
                {
                    Some(AnalysisError::Timeout)
                }
                _ => None,
            };
            if let Some(error) = failure_of_task {
                return Ok(RunOutcome {
                    completion: Err(error),
                    attempts,
                });
            }
        }
        let execution = executions
            .iter()
            .find(|execution| execution.kind == harvest)
            .ok_or_else(|| {
                AnalysisError::Internal(format!("stage {harvest} was never scheduled"))
            })?;
        let completion = match &execution.disposition {
            StageDisposition::Completed { .. } => aggregate(harvest, values.as_ref()),
            // A failed, timed-out or skipped harvest is located by stage
            // (§14.3): the client reads which stage could not answer, and why.
            StageDisposition::Failed { error } => {
                Err(AnalysisError::Internal(format!("stage {harvest}: {error}")))
            }
            StageDisposition::TimedOut { after } => Err(AnalysisError::Internal(format!(
                "stage {harvest}: stage deadline exceeded after {after:?}"
            ))),
            StageDisposition::Skipped { because } => Err(AnalysisError::Internal(format!(
                "stage {harvest}: {because}"
            ))),
            StageDisposition::Cancelled => Err(AnalysisError::Cancelled),
        };
        Ok(RunOutcome {
            completion,
            attempts,
        })
    }
}

/// The stage history of one run (PCAP-SD-009 §7.2): every scheduled stage
/// becomes one attempt, numbered in chain order. A stage's own gap stays
/// with its artifact; only the states that stopped work carry a reason.
fn attempts_of(executions: &[StageExecution]) -> Vec<StageAttempt> {
    let mut attempts: Vec<StageAttempt> = executions
        .iter()
        .enumerate()
        .map(|(index, execution)| {
            let (state, failure) = match &execution.disposition {
                StageDisposition::Completed { partial: false, .. } => (StageState::Succeeded, None),
                StageDisposition::Completed {
                    partial: true,
                    note: _,
                } => (StageState::SucceededWithWarnings, None),
                StageDisposition::Failed { error } => (StageState::Failed, Some(error.to_string())),
                StageDisposition::Skipped { because } => {
                    (StageState::Skipped, Some(because.clone()))
                }
                StageDisposition::TimedOut { after } => (
                    StageState::TimedOut,
                    Some(format!("stage deadline exceeded after {after:?}")),
                ),
                StageDisposition::Cancelled => (
                    StageState::Cancelled,
                    Some("the run was cancelled".to_owned()),
                ),
            };
            let mut attempt = StageAttempt::started(
                u32::try_from(index + 1).unwrap_or(u32::MAX),
                execution.kind,
                execution.started_at,
            );
            attempt.finish(execution.finished_at, state, failure);
            attempt
        })
        .collect();
    attempts.sort_by_key(|attempt| attempt.stage.order());
    attempts
}

/// The task result of one finished run (§15): the harvest stage's artifact,
/// carried whole, with the coverage the stages measured. A failed or skipped
/// harvest never reaches here — the caller turns it into a located error
/// first — so a result is only ever built from a stage that answered.
fn aggregate(harvest: StageKind, values: &RunArtifacts) -> Result<TaskCompletion, AnalysisError> {
    match harvest {
        StageKind::FlowReconstruction => {
            let flows = values.take::<FlowAnalysis>(keys::FLOWS)?;
            Ok(TaskCompletion {
                termination: flows.result.termination_reason,
                progress: TaskProgress::new(
                    flows.result.records_processed,
                    flows.result.records_failed,
                ),
                result: Some(TaskResult::Flows(flows)),
            })
        }
        StageKind::SessionReconstruction => {
            let mut sessions = (*values.take::<SessionAnalysis>(keys::SESSIONS)?).clone();
            // The joins STG-004 left to run assembly (§10.2: one producer per
            // kind): transport facts come off the flow artifact, exchanges
            // off the exchange artifact. An absent producer stays absent —
            // the consumer's own `None` carries the gap (§18.2).
            sessions.transport =
                find::<FlowAnalysis>(values, keys::FLOWS).and_then(|flows| flows.transport.clone());
            sessions.exchanges = find::<ExchangeAnalysisOutcome>(values, keys::EXCHANGES)
                .map(|exchange| (*exchange).clone());
            Ok(TaskCompletion {
                termination: sessions.result.termination_reason,
                progress: TaskProgress::new(
                    sessions.result.records_processed,
                    sessions.result.records_failed,
                ),
                result: Some(TaskResult::Sessions(Arc::new(sessions))),
            })
        }
        StageKind::AnomalyDetection => {
            let anomalies = values.take::<DetectionOutcome>(keys::ANOMALIES)?;
            Ok(TaskCompletion {
                termination: anomalies.result.termination_reason,
                progress: TaskProgress::new(
                    anomalies.result.records_processed,
                    anomalies.result.records_failed,
                ),
                result: Some(TaskResult::Anomalies(anomalies)),
            })
        }
        StageKind::Troubleshooting => {
            let diagnosis = values.take::<DiagnosisOutcome>(keys::DIAGNOSIS)?;
            Ok(TaskCompletion {
                termination: diagnosis.context.capture_metadata.termination_reason,
                progress: TaskProgress::new(
                    PacketCount(diagnosis.context.capture_metadata.records_total),
                    PacketCount(diagnosis.context.capture_metadata.records_failed),
                ),
                result: Some(TaskResult::Diagnosis(diagnosis)),
            })
        }
        other => Err(AnalysisError::Internal(format!(
            "stage {other} files no result a task reports"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::exchange::ExchangeConfig;
    use crate::support::{record_between, FakeAnalyzer, FakeReader, Recording};
    use pcap_domain::{ArtifactKind, Endpoint, PacketRecord, TerminationReason};
    use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
    use pcap_ports::{
        AnalysisErrorKind, ArtifactInput, ObservationEvent, PacketStreamQuery, StageDescriptor,
        StageOutcome,
    };
    use std::time::Duration;

    /// One record of the test conversation, TCP both ways.
    fn tcp(number: u64) -> PacketRecord {
        record_between(
            number,
            Endpoint::network("10.0.0.1", Some(1234)),
            Endpoint::network("10.0.0.2", Some(443)),
            "frame:eth:ip:tcp",
            100,
            1_700_000_000_000_000 + i64::try_from(number).unwrap_or_default(),
        )
    }

    /// The assembly the composition root builds, over a fake engine: the
    /// same words, no engine behind them.
    fn wiring(analyzer: Arc<dyn PacketAnalyzer>) -> StageWiring {
        StageWiring {
            metadata: Arc::new(FakeReader::new(Recording::default()))
                as Arc<dyn CaptureMetadataReader>,
            analyzer,
            observation: None,
            rules: crate::support::rule_set(),
            exchanges: ExchangeConfig::default(),
            diagnosis_rules: Arc::new(BuiltinHypothesisRules),
            diagnosis_policy: Arc::new(WeightedScoringPolicy::with_spec_limits()),
            limits: AggregateLimits::default(),
            evidence: None,
            report_limits: ReportLimits {
                max_timeline_events: 1_000,
                max_observations: 100,
                max_anomalies: 100,
                max_findings: 100,
                max_evidence_references: 100,
            },
            timeline_limits: DiagnosticLimits::spec(),
            // The specification default width (PCAP-SD-012 §14's per-task
            // stage cap is what composition names).
            stage_width: 4,
        }
    }

    /// A stage that answers in one scripted shape, used to build a registry
    /// whose harvest fails while the plan around it stays consistent. A
    /// nonzero `hold` makes the attempt outlive a stage timeout.
    type ScriptedAnswer = fn() -> Result<StageOutcome, AnalysisError>;

    struct Scripted {
        kind: StageKind,
        answer: ScriptedAnswer,
        hold: Duration,
    }

    #[async_trait::async_trait]
    impl AnalysisStage for Scripted {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind)
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            Vec::new()
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            Vec::new()
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            tokio::time::sleep(self.hold).await;
            (self.answer)()
        }
    }

    fn answered() -> Result<StageOutcome, AnalysisError> {
        Ok(StageOutcome::completed(Vec::new()))
    }

    fn broken_fold() -> Result<StageOutcome, AnalysisError> {
        Err(AnalysisError::Internal("the fold exploded".into()))
    }

    #[test]
    fn the_wiring_assembles_the_nine_stage_registry() {
        let run = wiring(Arc::new(FakeAnalyzer::records(Vec::new())))
            .pipeline()
            .expect("the assembly validates");
        assert_eq!(run.registry().len(), StageKind::ALL.len());
        run.registry()
            .validate()
            .expect("every stage of the vocabulary is registered");
    }

    #[tokio::test]
    async fn a_flow_run_reports_the_flow_aggregation() {
        let run = wiring(Arc::new(FakeAnalyzer::records(vec![
            tcp(1),
            tcp(2),
            tcp(3),
        ])))
        .pipeline()
        .expect("the assembly validates");
        let request = FlowRequest::new("captures/a.pcap").with_top_n(Some(5));
        let parameters = run.flow_parameters(&request);
        assert_eq!(parameters.flow_top_n, 5, "the client's width survives");
        let outcome = run
            .execute(
                FLOW_TARGETS,
                parameters,
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run answers");
        let completion = outcome.completion.expect("the harvest answers");
        assert_eq!(completion.termination, TerminationReason::Exhausted);
        assert_eq!(completion.progress.records_processed(), 3);
        // §7.2: the run's stage history is in the outcome, one attempt per
        // scheduled stage, all terminal — the whole chain a flow run folds
        // (capture validation, the record pass, the flow fold). Without an
        // observation adapter the record pass carries the stated gap (§18.2),
        // which is a warning, not a failure.
        assert_eq!(outcome.attempts.len(), 3, "the chain runs for a flow run");
        for (index, attempt) in outcome.attempts.iter().enumerate() {
            assert_eq!(attempt.attempt_number, u32::try_from(index + 1).unwrap());
            assert!(attempt.is_terminal(), "{attempt:?}");
        }
        let validation = outcome
            .attempts
            .iter()
            .find(|attempt| attempt.stage == StageKind::CaptureValidation)
            .expect("the validation reports");
        assert_eq!(validation.state, StageState::Succeeded, "{validation:?}");
        let packet = outcome
            .attempts
            .iter()
            .find(|attempt| attempt.stage == StageKind::PacketAnalysis)
            .expect("the record pass reports");
        assert_eq!(
            packet.state,
            StageState::SucceededWithWarnings,
            "the missing observation port is a stated gap, {packet:?}"
        );
        let TaskResult::Flows(flows) = completion.result.expect("a flow result") else {
            panic!("the harvest is the flow artifact");
        };
        assert_eq!(flows.result.records_processed, PacketCount(3));
        assert_eq!(flows.flows.len(), 1, "one bidirectional pair");
    }

    /// An observation port that emits nothing: its purpose is wiring, not
    /// facts. An empty decode still files the observation artifact, so the
    /// transport and exchange joins land outcomes instead of absences.
    struct NoObservations;

    impl PacketObservationAnalyzer for NoObservations {
        fn observe_stream(
            &self,
            _query: PacketStreamQuery,
            _cancel: CancellationToken,
        ) -> futures::stream::BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
            Box::pin(futures::stream::empty())
        }
    }

    #[tokio::test]
    async fn a_session_run_joins_the_transport_and_exchange_artifacts() {
        let mut wiring = wiring(Arc::new(FakeAnalyzer::records(vec![tcp(1)])));
        wiring.observation = Some(Arc::new(NoObservations));
        let run = wiring.pipeline().expect("the assembly validates");
        let outcome = run
            .execute(
                SESSION_TARGETS,
                run.session_parameters(&SessionRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run answers");
        let completion = outcome.completion.expect("the harvest answers");
        let TaskResult::Sessions(sessions) = completion.result.expect("a session result") else {
            panic!("the harvest is the session artifact");
        };
        assert_eq!(sessions.sessions.len(), 1);
        assert!(
            sessions.transport.is_some(),
            "the flow stage's transport facts are joined at run assembly"
        );
        assert!(
            sessions.exchanges.is_some(),
            "the exchange stage's index is joined at run assembly"
        );
    }

    #[tokio::test]
    async fn a_refused_first_stage_fails_the_task_verbatim() {
        let run = wiring(Arc::new(FakeAnalyzer::failing(
            AnalysisError::CaptureNotFound("no such file".into()),
        )))
        .pipeline()
        .expect("the assembly validates");
        let error = run
            .execute(
                FLOW_TARGETS,
                run.flow_parameters(&FlowRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run schedules, then fails")
            .completion
            .expect_err("the refusal travels");
        assert_eq!(
            error.to_string(),
            "capture not found: no such file",
            "a FailTask failure is the stage's own words, not a paraphrase"
        );
    }

    #[tokio::test]
    async fn a_timed_out_fail_task_stage_ends_the_task_timed_out() {
        // PCAP-SD-009 §6.2 + §14.2: a FailTask stage that outlived its
        // deadline stops the task, reported as a timeout, with the stage
        // history recording who timed out and who never ran.
        let run = wiring(Arc::new(FakeAnalyzer::waiting_for_cancel(Vec::new())))
            .pipeline()
            .expect("the assembly validates")
            .with_stage_timeout(Duration::from_millis(80));
        let outcome = run
            .execute(
                FLOW_TARGETS,
                run.flow_parameters(&FlowRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run schedules, then stops");
        let error = outcome.completion.expect_err("the deadline stops the task");
        assert_eq!(error.kind(), AnalysisErrorKind::Timeout, "{error}");
        let packet = outcome
            .attempts
            .iter()
            .find(|attempt| attempt.stage == StageKind::PacketAnalysis)
            .expect("the run's stage history reports every stage");
        assert_eq!(packet.state, StageState::TimedOut, "{packet:?}");
        assert_eq!(
            packet.failure.as_deref(),
            Some("stage deadline exceeded after 80ms")
        );
    }

    #[tokio::test]
    async fn a_timed_out_harvest_is_located_not_dressed_up() {
        // PCAP-SD-009 §6.2 + §14.3: a harvest that outlived its deadline is
        // a located failure, never a silent complete result; §4.1: its own
        // attempt sits in TIMED_OUT with the reason recorded.
        let mut registry = StageRegistry::empty();
        let answers: &[(StageKind, ScriptedAnswer)] = &[
            (StageKind::CaptureValidation, answered),
            (StageKind::PacketAnalysis, answered),
            (StageKind::FlowReconstruction, answered),
        ];
        for &(kind, answer) in answers {
            let hold = if kind == StageKind::FlowReconstruction {
                Duration::from_millis(200)
            } else {
                Duration::ZERO
            };
            registry
                .register_boxed(Box::new(Scripted { kind, answer, hold }))
                .expect("one stage each");
        }
        let run = PipelineRun::new(
            Arc::new(registry),
            StageCatalog::with_standard_stages(),
            AggregateLimits::default(),
        )
        .with_stage_timeout(Duration::from_millis(60));
        let outcome = run
            .execute(
                FLOW_TARGETS,
                run.flow_parameters(&FlowRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run schedules, then stops");
        let error = outcome
            .completion
            .expect_err("a timed-out harvest is located, not dressed up");
        assert!(
            error.to_string().contains("STG-003")
                && error.to_string().contains("stage deadline exceeded"),
            "the harvest is located by stage, {error}"
        );
        let flow = outcome
            .attempts
            .iter()
            .find(|attempt| attempt.stage == StageKind::FlowReconstruction)
            .expect("the run's stage history reports every stage");
        assert_eq!(flow.state, StageState::TimedOut, "{flow:?}");
        assert_eq!(
            flow.failure.as_deref(),
            Some("stage deadline exceeded after 60ms")
        );
    }

    #[test]
    fn a_partial_stage_maps_to_succeeded_with_warnings() {
        // PCAP-SD-009 §4.1: a stage that answered with a stated gap ended
        // SUCCEEDED_WITH_WARNINGS; §5.4: the gap travels with the artifact,
        // so the attempt itself names no failure.
        let execution = StageExecution {
            kind: StageKind::AnomalyDetection,
            disposition: StageDisposition::Completed {
                partial: true,
                note: Some("detection input absent".into()),
            },
            elapsed: Duration::from_millis(5),
            started_at: pcap_domain::Timestamp::micros(10),
            finished_at: pcap_domain::Timestamp::micros(15),
        };
        let attempts = attempts_of(&[execution]);
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].state, StageState::SucceededWithWarnings);
        assert_eq!(attempts[0].failure, None, "a warning is not a failure");
        assert_eq!(attempts[0].elapsed_micros(), Some(5));
        assert!(attempts[0].is_terminal());
    }

    #[tokio::test]
    async fn a_failed_harvest_is_located_by_stage() {
        let mut registry = StageRegistry::empty();
        let answers: &[(StageKind, ScriptedAnswer)] = &[
            (StageKind::CaptureValidation, answered),
            (StageKind::PacketAnalysis, answered),
            (StageKind::FlowReconstruction, broken_fold),
        ];
        for &(kind, answer) in answers {
            registry
                .register_boxed(Box::new(Scripted {
                    kind,
                    answer,
                    hold: Duration::ZERO,
                }))
                .expect("one stage each");
        }
        let run = PipelineRun::new(
            Arc::new(registry),
            StageCatalog::with_standard_stages(),
            AggregateLimits::default(),
        );
        let error = run
            .execute(
                FLOW_TARGETS,
                run.flow_parameters(&FlowRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run schedules, then fails")
            .completion
            .expect_err("the failed harvest is located");
        assert!(
            error
                .to_string()
                .contains("stage STG-003 FLOW_RECONSTRUCTION")
                && error.to_string().contains("the fold exploded"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_truncated_reading_reports_partial_not_complete() {
        let run = wiring(Arc::new(FakeAnalyzer::records((1..=5).map(tcp).collect())))
            .pipeline()
            .expect("the assembly validates");
        let request = FlowRequest::new("captures/a.pcap").with_record_limit(Some(2));
        let outcome = run
            .execute(
                FLOW_TARGETS,
                run.flow_parameters(&request),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the measured part is reported");
        let completion = outcome.completion.expect("the measured part is reported");
        assert_eq!(
            completion.termination,
            TerminationReason::RecordLimit,
            "a truncated reading says so"
        );
        let TaskResult::Flows(flows) = completion.result.expect("the measured part") else {
            panic!("the harvest is the flow artifact");
        };
        assert_eq!(flows.result.records_processed, PacketCount(2));
    }

    #[tokio::test]
    async fn a_cancelled_reading_keeps_what_it_measured() {
        let token = CancellationToken::new();
        let run = Arc::new(
            wiring(Arc::new(FakeAnalyzer::waiting_for_cancel(vec![
                Ok(tcp(1)),
                Ok(tcp(2)),
            ])))
            .pipeline()
            .expect("the assembly validates"),
        );
        let spawned = Arc::clone(&run);
        let cancel = token.clone();
        let run_task = tokio::spawn(async move {
            spawned
                .execute(
                    FLOW_TARGETS,
                    spawned.flow_parameters(&FlowRequest::new("captures/a.pcap")),
                    "task-0001",
                    cancel,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
        let completion = run_task
            .await
            .expect("the run stops with the token")
            .expect("the measured part survives")
            .completion
            .expect("the measured part is reported");
        assert_eq!(
            completion.termination,
            TerminationReason::Cancelled,
            "a stop is reported as a stop"
        );
        let TaskResult::Flows(flows) = completion.result.expect("the records read survive") else {
            panic!("the harvest is the flow artifact");
        };
        assert_eq!(flows.result.records_processed, PacketCount(2));
    }

    #[tokio::test]
    async fn a_diagnosis_run_reports_the_diagnosis() {
        let run = wiring(Arc::new(FakeAnalyzer::records(vec![tcp(1)])))
            .pipeline()
            .expect("the assembly validates");
        let outcome = run
            .execute(
                DIAGNOSIS_TARGETS,
                run.detection_parameters(&DetectionRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect("the run answers");
        let completion = outcome.completion.expect("the harvest answers");
        assert_eq!(completion.termination, TerminationReason::Exhausted);
        assert!(
            matches!(completion.result, Some(TaskResult::Diagnosis(_))),
            "the harvest is the diagnosis artifact"
        );
    }

    #[tokio::test]
    async fn a_run_without_a_harvest_is_refused() {
        let run = wiring(Arc::new(FakeAnalyzer::records(Vec::new())))
            .pipeline()
            .expect("the assembly validates");
        let error = run
            .execute(
                &[],
                run.flow_parameters(&FlowRequest::new("captures/a.pcap")),
                "task-0001",
                CancellationToken::new(),
            )
            .await
            .expect_err("no target, no run");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }
}
