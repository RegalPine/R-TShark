//! Asynchronous analyses: `flow_analyze` and `session_analyze` run here,
//! `troubleshooting_analyze` joins them (A4.11), and `task_get_status` and
//! `task_cancel` read and stop them.
//!
//! Every task body drives one [`PipelineRun`] (PCAP-PLAN-001 A5.4): the stages
//! schedule and fold, the registry owns the state machine and the cancellation
//! token. Because the body passes that token into the run's stage contexts,
//! cancelling a task is what makes the engine's child process be terminated
//! and reaped rather than abandoned. There is no second assembly path (R-07):
//! a synchronous tool answer and a task answer come out of the same run engine.
use crate::execution::registry::{TaskRegistry, TaskReport, TaskResult};
use crate::execution::run::{
    PipelineRun, ANOMALY_TARGETS, DIAGNOSIS_TARGETS, FLOW_TARGETS, SESSION_TARGETS,
};
use crate::services::flow::FlowAnalysis;
use crate::services::session::SessionAnalysis;
use pcap_contracts::{AnomalyRequest, FlowRequest, SessionRequest, TroubleshootingRequest};
use pcap_ports::AnalysisError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Accepted work, as a client sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskAccepted {
    pub task_id: String,
}

/// Lifecycle of the long-running analyses.
pub struct TaskService {
    registry: Arc<TaskRegistry>,
    /// The one run engine every task body drives (A5.4): plan, schedule,
    /// aggregate. Its wiring names the nine stage implementations; this
    /// service only picks the target set a request means.
    pipeline: Arc<PipelineRun>,
    /// Diagnoses admitted at once (PCAP-SD-006 §16.2); the composition root
    /// sets it from `[diagnostic] max_concurrent_diagnostics`.
    max_concurrent_diagnostics: usize,
    active_diagnoses: Arc<AtomicU64>,
}

impl TaskService {
    pub fn new(registry: Arc<TaskRegistry>, pipeline: Arc<PipelineRun>) -> Self {
        Self {
            registry,
            pipeline,
            max_concurrent_diagnostics: 0,
            active_diagnoses: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Sets the diagnosis admission cap (PCAP-SD-006 §16.2). The diagnosis
    /// intelligence itself rides the wiring of the pipeline: a deployment
    /// without it cannot build the run engine at all.
    pub fn with_diagnosis(mut self, max_concurrent_diagnostics: usize) -> Self {
        self.max_concurrent_diagnostics = max_concurrent_diagnostics;
        self
    }

    pub fn registry(&self) -> &Arc<TaskRegistry> {
        &self.registry
    }

    /// The run engine the task bodies drive, for callers that read the
    /// assembly itself.
    pub fn pipeline(&self) -> &Arc<PipelineRun> {
        &self.pipeline
    }

    /// Accepts a flow analysis and starts it.
    pub fn start_flows(&self, request: FlowRequest) -> Result<TaskAccepted, AnalysisError> {
        let pipeline = Arc::clone(&self.pipeline);
        let registry = Arc::clone(&self.registry);
        let task_id = self
            .registry
            .start(move |cancel, _progress, id| async move {
                let parameters = pipeline.flow_parameters(&request);
                let outcome = pipeline
                    .execute(FLOW_TARGETS, parameters, &id, cancel)
                    .await?;
                // PCAP-SD-009 §7.2: the run's stage attempts are appended to
                // the task's record once the run has ended, never rewritten.
                registry.record_stage_attempts(&id, &outcome.attempts);
                outcome.completion
            })?;
        Ok(TaskAccepted { task_id })
    }

    /// Accepts a TCP session analysis and starts it.
    pub fn start_sessions(&self, request: SessionRequest) -> Result<TaskAccepted, AnalysisError> {
        let pipeline = Arc::clone(&self.pipeline);
        let registry = Arc::clone(&self.registry);
        let task_id = self
            .registry
            .start(move |cancel, _progress, id| async move {
                let parameters = pipeline.session_parameters(&request);
                let outcome = pipeline
                    .execute(SESSION_TARGETS, parameters, &id, cancel)
                    .await?;
                registry.record_stage_attempts(&id, &outcome.attempts);
                outcome.completion
            })?;
        Ok(TaskAccepted { task_id })
    }

    /// Accepts an anomaly detection run and starts it.
    ///
    /// Detection is a task like the aggregations are: it reads the whole scope
    /// before it can state anything, and a client that cancels it mid-flight
    /// leaves the reading's partial facts behind rather than a verdict (§6.4).
    pub fn start_anomalies(&self, request: AnomalyRequest) -> Result<TaskAccepted, AnalysisError> {
        // The names a client sent are resolved here, so an unknown protocol or
        // anomaly type is refused at once instead of after a whole reading.
        let request = crate::detection::DetectionRequest::from_request(&request)?;
        let pipeline = Arc::clone(&self.pipeline);
        let registry = Arc::clone(&self.registry);
        let task_id = self
            .registry
            .start(move |cancel, _progress, id| async move {
                let parameters = pipeline.detection_parameters(&request);
                let outcome = pipeline
                    .execute(ANOMALY_TARGETS, parameters, &id, cancel)
                    .await?;
                registry.record_stage_attempts(&id, &outcome.attempts);
                outcome.completion
            })?;
        Ok(TaskAccepted { task_id })
    }

    /// Accepts a troubleshooting diagnosis and starts it (PCAP-PLAN-001 A4.11).
    ///
    /// The run engine judges the detection first and reasons over its finished
    /// facts (PCAP-SD-006 §3.1): the diagnosis never re-reads the capture, so a
    /// client that cancels mid-flight stops the reading and the diagnosis never
    /// starts on partial facts. Admission takes the stricter of
    /// `[diagnostic] max_concurrent_diagnostics` and the registry's own bound.
    pub fn start_diagnosis(
        &self,
        request: TroubleshootingRequest,
    ) -> Result<TaskAccepted, AnalysisError> {
        if request.capture_id.trim().is_empty() {
            return Err(AnalysisError::InvalidArgument(
                "capture_id must not be empty".into(),
            ));
        }
        let cap = self.max_concurrent_diagnostics.max(1);
        if self.active_diagnoses.load(Ordering::SeqCst) >= cap as u64 {
            return Err(AnalysisError::ResourceLimit(format!(
                "concurrent diagnostics at the cap of {cap}"
            )));
        }
        // 检测跑全量规则（诊断要看见全部异常）；会话与交换的关联维度由
        // 诊断 stage 自己从运行产物里取。
        let detection_request = crate::detection::DetectionRequest::from_request(
            &AnomalyRequest::new(request.capture_id.clone())
                .with_filter(request.display_filter.clone())
                .with_time_range(request.time_range.clone())
                .with_endpoint(request.endpoint.clone())
                .with_record_limit(request.record_limit),
        )?;
        let pipeline = Arc::clone(&self.pipeline);
        let registry = Arc::clone(&self.registry);
        let active = Arc::clone(&self.active_diagnoses);
        active.fetch_add(1, Ordering::SeqCst);
        let task_id = self
            .registry
            .start(move |cancel, _progress, id| async move {
                let parameters = pipeline.detection_parameters(&detection_request);
                let run = pipeline
                    .execute(DIAGNOSIS_TARGETS, parameters, &id, cancel)
                    .await;
                if let Ok(outcome) = &run {
                    registry.record_stage_attempts(&id, &outcome.attempts);
                }
                // 无论成败都释放一个诊断名额。
                active.fetch_sub(1, Ordering::SeqCst);
                run.and_then(|outcome| outcome.completion)
            })?;
        Ok(TaskAccepted { task_id })
    }

    /// Runs a session analysis to completion in the caller's context (A5.4).
    ///
    /// `session_analyze` answers synchronously with the same run engine the
    /// task-based path uses — one assembly, two admission shapes — so the
    /// wire answer of a synchronous session is the fold a task would report.
    pub async fn run_sessions(
        &self,
        request: &SessionRequest,
    ) -> Result<SessionAnalysis, AnalysisError> {
        let outcome = self
            .pipeline
            .execute(
                SESSION_TARGETS,
                self.pipeline.session_parameters(request),
                "session-analyze",
                CancellationToken::new(),
            )
            .await?;
        let completion = outcome.completion?;
        match completion.result {
            Some(TaskResult::Sessions(sessions)) => Ok((*sessions).clone()),
            Some(_) => Err(AnalysisError::Internal(
                "the session run harvested another result kind".into(),
            )),
            None => Err(AnalysisError::Internal(
                "the session run reported no result".into(),
            )),
        }
    }

    /// Current state of one task, collecting its result once the body is done.
    pub async fn status(&self, task_id: &str) -> Result<TaskReport, AnalysisError> {
        self.registry.report(task_id).await
    }

    /// Requests cancellation and waits for the task to stop its own work.
    pub async fn cancel(&self, task_id: &str) -> Result<TaskReport, AnalysisError> {
        self.registry.cancel(task_id).await
    }

    /// Ids of every tracked task, oldest first.
    pub fn task_ids(&self) -> Result<Vec<String>, AnalysisError> {
        self.registry.task_ids()
    }

    /// Cancels every active task and waits for it, so a shutdown leaves no
    /// engine process behind.
    pub async fn shutdown(&self, grace: Duration) -> Result<usize, AnalysisError> {
        self.registry.shutdown(grace).await
    }
}

/// Flow rows of a finished task, used by the protocol layer to page a result.
pub fn flows_of(report: &TaskReport) -> Option<Arc<FlowAnalysis>> {
    match report.result.as_ref() {
        Some(TaskResult::Flows(analysis)) => Some(Arc::clone(analysis)),
        _ => None,
    }
}

/// Session rows of a finished task.
pub fn sessions_of(report: &TaskReport) -> Option<Arc<SessionAnalysis>> {
    match report.result.as_ref() {
        Some(TaskResult::Sessions(analysis)) => Some(Arc::clone(analysis)),
        _ => None,
    }
}

/// Anomalies of a finished detection task.
pub fn anomalies_of(report: &TaskReport) -> Option<Arc<crate::detection::DetectionOutcome>> {
    match report.result.as_ref() {
        Some(TaskResult::Anomalies(outcome)) => Some(Arc::clone(outcome)),
        _ => None,
    }
}

/// The diagnosis outcome of a finished diagnosis task (PCAP-PLAN-001 A4.6).
pub fn diagnosis_of(
    report: &TaskReport,
) -> Option<Arc<crate::execution::diagnosis::DiagnosisOutcome>> {
    match report.result.as_ref() {
        Some(TaskResult::Diagnosis(outcome)) => Some(Arc::clone(outcome)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::exchange::ExchangeConfig;
    use crate::execution::run::StageWiring;
    use crate::report::ReportLimits;
    use crate::services::AggregateLimits;
    use crate::support::{record_between, FakeAnalyzer, FakeReader, Recording};
    use pcap_domain::{Endpoint, PacketCount, TaskStatus, TerminationReason};
    use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
    use pcap_ports::{CaptureMetadataReader, DiagnosticLimits, PacketAnalyzer};

    fn flow_record(index: u64) -> pcap_domain::PacketRecord {
        record_between(
            index,
            Endpoint::network("10.0.0.1", Some(1234)),
            Endpoint::network("10.0.0.2", Some(443)),
            "frame:eth:ip:tcp",
            100,
            1_700_000_000_000_000 + i64::try_from(index).unwrap_or_default(),
        )
    }

    /// The assembly the composition root builds, over a fake engine: the
    /// task service rides the one run engine, never a second path.
    fn service(analyzer: Arc<dyn PacketAnalyzer>) -> TaskService {
        let wiring = StageWiring {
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
        };
        TaskService::new(
            Arc::new(TaskRegistry::new()),
            Arc::new(wiring.pipeline().expect("the assembly validates")),
        )
        .with_diagnosis(2)
    }

    fn flow_request() -> FlowRequest {
        FlowRequest::new("captures/a.pcap")
    }

    /// Reading a status never waits for a running task, so a test that wants the
    /// finished state lets the runtime run the body first.
    async fn settled(service: &TaskService, id: &str) -> TaskReport {
        for _ in 0..100 {
            let report = service.status(id).await.expect("report");
            if !report.is_active() {
                return report;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the task never finished");
    }

    #[tokio::test]
    async fn an_accepted_flow_task_reports_its_result_when_it_ends() {
        let records: Vec<pcap_domain::PacketRecord> = (1..=3).map(flow_record).collect();
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::records(records));
        let service = service(analyzer);
        let accepted = service.start_flows(flow_request()).expect("accepted");
        assert_eq!(accepted.task_id, "task-0001");
        let report = settled(&service, &accepted.task_id).await;
        assert_eq!(report.status, TaskStatus::Completed);
        assert_eq!(report.termination, TerminationReason::Exhausted);
        let flows = flows_of(&report).expect("a flow result");
        assert_eq!(flows.flows.len(), 1, "one bidirectional pair");
        assert_eq!(flows.result.records_processed, PacketCount(3));
        assert!(
            sessions_of(&report).is_none(),
            "the task ran a flow analysis"
        );
    }

    #[tokio::test]
    async fn cancelling_a_task_cancels_the_engine_and_keeps_the_records_read() {
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::waiting_for_cancel(vec![
            Ok(flow_record(1)),
            Ok(flow_record(2)),
        ]));
        let service = service(analyzer);
        let accepted = service.start_flows(flow_request()).expect("accepted");
        let report = service.cancel(&accepted.task_id).await.expect("cancelled");
        assert_eq!(report.status, TaskStatus::Cancelled, "{}", report.status);
        assert_eq!(report.termination, TerminationReason::Cancelled);
        let flows = flows_of(&report).expect("a partial result survives");
        assert_eq!(flows.result.records_processed, PacketCount(2));
        assert_eq!(flows.flows.len(), 1);
    }

    #[tokio::test]
    async fn a_session_task_stores_its_own_result_kind() {
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::records(vec![flow_record(1)]));
        let service = service(analyzer);
        let accepted = service
            .start_sessions(SessionRequest::new("captures/a.pcap"))
            .expect("accepted");
        let report = settled(&service, &accepted.task_id).await;
        let sessions = sessions_of(&report).expect("a session result");
        assert_eq!(sessions.sessions.len(), 1);
        assert!(flows_of(&report).is_none());
    }

    #[tokio::test]
    async fn a_synchronous_session_answer_is_the_task_result_kind() {
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::records(vec![flow_record(1)]));
        let service = service(analyzer);
        let analysis = service
            .run_sessions(&SessionRequest::new("captures/a.pcap"))
            .await
            .expect("the synchronous answer");
        assert_eq!(analysis.sessions.len(), 1);
        // The transport/exchange joins ride the observation wiring (§18.2);
        // this assembly wires none, so the fold's own answer is the whole
        // story — exactly what the task path would report.
    }

    #[tokio::test]
    async fn an_unreachable_scope_fails_the_task_instead_of_passing_it_off() {
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::failing(
            AnalysisError::CaptureNotFound("no such file".into()),
        ));
        let service = service(analyzer);
        let accepted = service.start_flows(flow_request()).expect("accepted");
        let report = settled(&service, &accepted.task_id).await;
        assert_eq!(report.status, TaskStatus::Failed);
        assert!(
            report.result.is_none(),
            "a failed task has no usable result"
        );
        assert_eq!(
            report.error.as_deref(),
            Some("capture not found: no such file")
        );
    }

    #[tokio::test]
    async fn an_invalid_request_is_refused_inside_the_task() {
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::records(vec![]));
        let service = service(analyzer);
        let accepted = service
            .start_flows(flow_request().with_filter(Some("x".repeat(2_100))))
            .expect("accepted");
        let report = settled(&service, &accepted.task_id).await;
        assert_eq!(report.status, TaskStatus::Failed);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|note| note.contains("display filter")));
    }

    #[tokio::test]
    async fn unknown_tasks_are_reported_and_cancelling_twice_is_refused() {
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::records(vec![]));
        let service = service(analyzer);
        let error = service.status("task-9999").await.expect_err("no such task");
        assert!(matches!(error, AnalysisError::TaskNotFound));
        let accepted = service.start_flows(flow_request()).expect("accepted");
        let _ = service.cancel(&accepted.task_id).await.expect("cancelled");
        let error = service
            .cancel(&accepted.task_id)
            .await
            .expect_err("already terminal");
        assert!(
            matches!(error, AnalysisError::TaskNotCancellable(_)),
            "{error}"
        );
    }

    #[tokio::test]
    async fn shutdown_stops_every_active_task() {
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::waiting_for_cancel(vec![Ok(flow_record(1))]));
        let service = service(analyzer);
        let first = service.start_flows(flow_request()).expect("accepted");
        let second = service
            .start_sessions(SessionRequest::new("captures/a.pcap"))
            .expect("accepted");
        assert_eq!(service.task_ids().expect("ids").len(), 2);
        let stopped = service
            .shutdown(Duration::from_millis(500))
            .await
            .expect("shutdown");
        assert_eq!(stopped, 2);
        for id in [first.task_id, second.task_id] {
            let report = service.status(&id).await.expect("report");
            assert_eq!(report.status, TaskStatus::Cancelled, "{id}");
        }
    }

    #[tokio::test]
    async fn the_task_hands_its_token_to_the_engine() {
        let token = CancellationToken::new();
        let recorder = crate::support::Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(
            FakeAnalyzer::waiting_for_cancel(vec![Ok(flow_record(1))])
                .with_recording(recorder.clone()),
        );
        let service = service(analyzer);
        let accepted = service.start_flows(flow_request()).expect("accepted");
        let report = service.cancel(&accepted.task_id).await.expect("cancelled");
        assert_eq!(report.status, TaskStatus::Cancelled);
        assert!(
            recorder
                .tokens()
                .first()
                .is_some_and(|issued| issued.is_cancelled()),
            "the engine received the task's own token"
        );
        token.cancel();
    }
}
