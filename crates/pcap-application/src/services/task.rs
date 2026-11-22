//! Asynchronous analyses: `flow_analyze` and `session_analyze` run here,
//! `troubleshooting_analyze` joins them (A4.11), and `task_get_status` and
//! `task_cancel` read and stop them.
//!
//! The service only hands a task body to the registry; the registry owns the
//! state machine and the cancellation token. Because the body passes that token
//! to the engine port, cancelling a task is what makes the engine's child
//! process be terminated and reaped rather than abandoned.
use crate::detection::AnomalyService;
use crate::diagnosis::{DiagnosticService, SnapshotFacts};
use crate::execution::registry::{TaskRegistry, TaskReport, TaskResult};
use crate::services::flow::{FlowAnalysis, FlowService};
use crate::services::session::{SessionAnalysis, SessionService};
use pcap_contracts::{AnomalyRequest, FlowRequest, SessionRequest, TroubleshootingRequest};
use pcap_domain::CaptureMetadata;
use pcap_ports::{AnalysisError, DiagnosticPolicyProvider, HypothesisRuleProvider};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Accepted work, as a client sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskAccepted {
    pub task_id: String,
}

/// Lifecycle of the long-running analyses.
pub struct TaskService {
    registry: Arc<TaskRegistry>,
    flows: Arc<FlowService>,
    sessions: Arc<SessionService>,
    anomalies: Arc<AnomalyService>,
    /// The generation rules the diagnosis arms (DR-020: infrastructure owns
    /// the registration, application only calls it through the port).
    diagnosis_rules: Option<Arc<dyn HypothesisRuleProvider>>,
    /// The scoring policy the diagnosis weighs with (DR-020).
    diagnosis_policy: Option<Arc<dyn DiagnosticPolicyProvider>>,
    /// Diagnoses admitted at once (PCAP-SD-006 §16.2); the composition root
    /// sets it from `[diagnostic] max_concurrent_diagnostics`.
    max_concurrent_diagnostics: usize,
    active_diagnoses: Arc<AtomicU64>,
}

impl TaskService {
    pub fn new(
        registry: Arc<TaskRegistry>,
        flows: Arc<FlowService>,
        sessions: Arc<SessionService>,
        anomalies: Arc<AnomalyService>,
    ) -> Self {
        Self {
            registry,
            flows,
            sessions,
            anomalies,
            diagnosis_rules: None,
            diagnosis_policy: None,
            max_concurrent_diagnostics: 0,
            active_diagnoses: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Wires the diagnosis intelligence in (PCAP-SD-006 §14.3, DR-020). A
    /// service without it refuses `start_diagnosis` instead of silently
    /// degrading: a wiring omission is an error, not a weaker answer.
    pub fn with_diagnosis(
        mut self,
        rules: Arc<dyn HypothesisRuleProvider>,
        policy: Arc<dyn DiagnosticPolicyProvider>,
        max_concurrent_diagnostics: usize,
    ) -> Self {
        self.diagnosis_rules = Some(rules);
        self.diagnosis_policy = Some(policy);
        self.max_concurrent_diagnostics = max_concurrent_diagnostics;
        self
    }

    pub fn registry(&self) -> &Arc<TaskRegistry> {
        &self.registry
    }

    /// Accepts a flow analysis and starts it.
    pub fn start_flows(&self, request: FlowRequest) -> Result<TaskAccepted, AnalysisError> {
        let flows = Arc::clone(&self.flows);
        let task_id = self.registry.start(move |cancel, progress| async move {
            let analysis = flows.run(&request, cancel, Some(&progress)).await?;
            Ok(analysis.completion())
        })?;
        Ok(TaskAccepted { task_id })
    }

    /// Accepts a TCP session analysis and starts it.
    pub fn start_sessions(&self, request: SessionRequest) -> Result<TaskAccepted, AnalysisError> {
        let sessions = Arc::clone(&self.sessions);
        let task_id = self.registry.start(move |cancel, progress| async move {
            let analysis = sessions.run(&request, cancel, Some(&progress)).await?;
            Ok(analysis.completion())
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
        let anomalies = Arc::clone(&self.anomalies);
        let task_id = self.registry.start(move |cancel, progress| async move {
            let detection = anomalies.run(&request, cancel, Some(&progress)).await?;
            Ok(detection.completion())
        })?;
        Ok(TaskAccepted { task_id })
    }

    /// Accepts a troubleshooting diagnosis and starts it (PCAP-PLAN-001 A4.11).
    ///
    /// The task body judges the detection first, then reasons over its finished
    /// facts (PCAP-SD-006 §3.1): the diagnosis never re-reads the capture, so a
    /// client that cancels mid-flight stops the reading and the diagnosis never
    /// starts on partial facts. Admission takes the stricter of
    /// `[diagnostic] max_concurrent_diagnostics` and the registry's own bound.
    pub fn start_diagnosis(
        &self,
        request: TroubleshootingRequest,
    ) -> Result<TaskAccepted, AnalysisError> {
        let (rules, policy) = match (&self.diagnosis_rules, &self.diagnosis_policy) {
            (Some(rules), Some(policy)) => (Arc::clone(rules), Arc::clone(policy)),
            _ => {
                return Err(AnalysisError::Internal(
                    "diagnosis is not assembled in this deployment".into(),
                ))
            }
        };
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
        // 检测跑全量规则（诊断要看见全部异常）；会话分析提供关联维度。
        let detection_request = crate::detection::DetectionRequest::from_request(
            &AnomalyRequest::new(request.capture_id.clone())
                .with_filter(request.display_filter.clone())
                .with_time_range(request.time_range.clone())
                .with_endpoint(request.endpoint.clone())
                .with_record_limit(request.record_limit),
        )?;
        let session_request = SessionRequest::new(request.capture_id.clone())
            .with_filter(request.display_filter.clone())
            .with_time_range(request.time_range.clone())
            .with_endpoint(request.endpoint.clone())
            .with_record_limit(request.record_limit);
        let anomalies = Arc::clone(&self.anomalies);
        let sessions = Arc::clone(&self.sessions);
        let active = Arc::clone(&self.active_diagnoses);
        active.fetch_add(1, Ordering::SeqCst);
        let task_id = self.registry.start(move |cancel, progress| async move {
            let run = async {
                let detection = anomalies
                    .run(&detection_request, cancel.clone(), Some(&progress))
                    .await?;
                let analysis = sessions
                    .run(&session_request, cancel.clone(), Some(&progress))
                    .await?;
                let snapshot = SnapshotFacts::from_detection(&detection)
                    .with_sessions(&analysis.sessions)
                    .with_exchanges(analysis.exchanges.as_ref());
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
                // 每次任务一个新管线：两次诊断不共享状态（§3.2）。同一条
                // 快照以四个端口视图进入管线，与授权引擎的共享模式一致。
                let snapshot = Arc::new(snapshot);
                let service = DiagnosticService::new(
                    Arc::clone(&snapshot) as Arc<dyn pcap_ports::AnomalyFindingProvider>,
                    Arc::clone(&snapshot) as Arc<dyn pcap_ports::EvidenceProvider>,
                    rules,
                    policy,
                )
                .with_sessions(Arc::clone(&snapshot) as Arc<dyn pcap_ports::SessionProvider>)
                .with_exchanges(
                    Arc::clone(&snapshot) as Arc<dyn pcap_ports::ProtocolExchangeProvider>
                );
                let request = crate::diagnosis::DiagnosticRequest {
                    capture_id: request.capture_id,
                    capture_metadata: metadata,
                };
                service
                    .run(request)
                    .map_err(|failure| AnalysisError::Internal(failure.to_string()))
            }
            .await;
            // 无论成败都释放一个诊断名额。
            active.fetch_sub(1, Ordering::SeqCst);
            let outcome = run?;
            Ok(outcome.completion())
        })?;
        Ok(TaskAccepted { task_id })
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
    use crate::support::{record_between, FakeAnalyzer};
    use pcap_domain::{Endpoint, PacketCount, TaskStatus, TerminationReason};
    use pcap_ports::PacketAnalyzer;
    use tokio_util::sync::CancellationToken;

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

    fn service(analyzer: Arc<dyn PacketAnalyzer>) -> TaskService {
        TaskService::new(
            Arc::new(TaskRegistry::new()),
            Arc::new(FlowService::new(analyzer.clone())),
            Arc::new(SessionService::new(analyzer.clone())),
            Arc::new(AnomalyService::new(analyzer, crate::support::rule_set())),
        )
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
