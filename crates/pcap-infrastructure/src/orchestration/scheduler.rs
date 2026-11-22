//! The stage scheduler: dependency-ready launching under a bounded width
//! (PCAP-SD-008 §8), with the specification's failure policy (§14.2).
//!
//! The loop is event-driven (§8.4): it launches every stage whose
//! dependencies have finished usable, then waits on the running set's own
//! completion events — no polling, no fixed tick. A stage is scheduled at
//! most once per run, so a stage's internal order — the record order a
//! flow or session fold relies on — is never split across parallel
//! attempts: parallelism lives *between* independent stages, never inside
//! one (§8.2's same-flow ordering rule as the stages implement it).
//!
//! Failure policy (§14.2): a `FailTask` stage stops the run from launching
//! further stages and the failure travels to the caller verbatim; a
//! `SkipDependents` stage leaves its dependents unscheduled and named; a
//! `ContinueWithPartialInput` stage lets its dependents run, which then
//! state the missing input themselves (§18.2). Retries are not a scheduler
//! concern (§14.4: no automatic re-run).
//!
//! Cancellation (PCAP-SD-009 §6.1): once the run's token is cancelled no
//! new stage launches, the stages still queued end CANCELLED — never
//! skipped, which would read as a policy verdict — and the stages already
//! running receive the token through their context.
use pcap_domain::{StageKind, Timestamp};
use pcap_ports::{AnalysisStage, StageContext};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

use super::executor::{execute_stage, StageDisposition, StageExecution};

/// How a stage's failure reaches the run around it (PCAP-SD-008 §14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageFailurePolicy {
    /// The task cannot answer without this stage; the run stops.
    FailTask,
    /// The dependents that need this stage are skipped, by name.
    SkipDependents,
    /// The dependents run on what exists and state the gap themselves.
    ContinueWithPartialInput,
}

impl StageFailurePolicy {
    /// The specification's per-stage policy (§14.2): the two stages every
    /// answer is built on fail the task, the aggregates cut their dependents
    /// off, and everything downstream of a producer degrades to partial
    /// input it will name.
    pub const fn for_stage(kind: StageKind) -> Self {
        match kind {
            StageKind::CaptureValidation | StageKind::PacketAnalysis => Self::FailTask,
            StageKind::FlowReconstruction
            | StageKind::SessionReconstruction
            | StageKind::Troubleshooting => Self::SkipDependents,
            StageKind::ProtocolExchange
            | StageKind::AnomalyDetection
            | StageKind::TimelineBuilding
            | StageKind::ReportGeneration => Self::ContinueWithPartialInput,
        }
    }
}

/// Stages run in parallel inside one task until the budget names otherwise
/// (A5.7 narrows this from configuration; the constant is the ceiling a
/// deployment that said nothing gets).
pub const DEFAULT_MAX_PARALLEL_STAGES: usize = 4;

/// Launches stages as their dependencies finish, never wider than the
/// parallel bound (PCAP-SD-008 §8.3).
#[derive(Clone)]
pub struct StageScheduler {
    max_parallel: usize,
    /// Per-stage execution ceiling (PCAP-SD-009 §6.2's Stage Deadline row);
    /// `None` leaves stages bounded only by the task's own deadline.
    stage_budget: Option<Duration>,
}

impl StageScheduler {
    /// A scheduler over an explicit width; zero or less collapses to one.
    pub fn new(max_parallel: usize) -> Self {
        Self {
            max_parallel: max_parallel.max(1),
            stage_budget: None,
        }
    }

    /// The specification default width.
    pub fn standard() -> Self {
        Self::new(DEFAULT_MAX_PARALLEL_STAGES)
    }

    /// Caps every stage attempt at `budget` (§6.2: a stage deadline never
    /// exceeds the task's, so callers pass no more than what is left).
    pub fn with_stage_budget(mut self, budget: Option<Duration>) -> Self {
        self.stage_budget = budget;
        self
    }

    /// Re-widths the parallel dispatch (A5.7): the deployment's
    /// `max_concurrent_stages` replaces the specification default.
    pub fn with_max_parallel(mut self, max_parallel: usize) -> Self {
        self.max_parallel = max_parallel.max(1);
        self
    }

    /// The bound the scheduler launches under.
    pub fn max_parallel(&self) -> usize {
        self.max_parallel
    }

    /// Runs the given stages over one context and returns every stage's
    /// recorded attempt, in chain order.
    ///
    /// Every stage of the input appears exactly once in the output: the ones
    /// that ran carry their disposition, the ones the run stopped before
    /// carry [`StageDisposition::Skipped`] naming the blocking failure, or
    /// [`StageDisposition::Cancelled`] when a stage reported itself cancelled
    /// (PCAP-SD-009 §6.1 steps 5 and 10). The token rides each stage's own
    /// context, so the dispatch stops where a stage stops: one that ends
    /// gracefully with its partial reading kept lets its dependents fold
    /// what exists (PCAP-SD-008 §15), one that reports cancelled does not.
    pub async fn run(
        &self,
        stages: Vec<Arc<dyn AnalysisStage>>,
        context: StageContext,
    ) -> Vec<StageExecution> {
        // One implementation per kind, in chain order; a duplicate is a
        // wiring bug the registry already refuses, and keeping the first
        // keeps the run deterministic anyway.
        let mut seen: HashSet<StageKind> = HashSet::new();
        let mut pending: Vec<Arc<dyn AnalysisStage>> = stages
            .into_iter()
            .filter(|stage| seen.insert(stage.descriptor().kind))
            .collect();
        pending.sort_by_key(|stage| stage.descriptor().kind.order());

        let mut finished: HashMap<StageKind, StageExecution> = HashMap::new();
        let mut running: JoinSet<StageExecution> = JoinSet::new();
        let mut blocked: Option<String> = None;
        let mut stop_launching = false;
        let mut cancelled = false;

        loop {
            // PCAP-SD-009 §6.1 steps 5-6: the token rides each stage's own
            // context, so the dispatch stops where a stage stops. A stage
            // that reports itself cancelled ends the launching (step 5) and
            // the queued stages are archived cancelled (step 10); a stage
            // that ends gracefully with its partial reading kept lets its
            // dependents fold what exists (PCAP-SD-008 §15).
            if !stop_launching {
                let mut still_pending = Vec::with_capacity(pending.len());
                for stage in pending.drain(..) {
                    if running.len() < self.max_parallel && Self::ready(&stage, &finished) {
                        let stage_context = context.clone().with_budget(self.stage_budget);
                        running.spawn(async move { execute_stage(stage, stage_context).await });
                    } else {
                        still_pending.push(stage);
                    }
                }
                pending = still_pending;
            }
            // Event wait, not a tick: the loop resumes when one attempt
            // actually finished (§8.4).
            let Some(ended) = running.join_next().await else {
                break;
            };
            let execution =
                ended.expect("a stage future is never aborted and catches its own panics");
            match &execution.disposition {
                StageDisposition::Failed { error } => {
                    match StageFailurePolicy::for_stage(execution.kind) {
                        StageFailurePolicy::FailTask => {
                            tracing::warn!(
                                stage = execution.kind.as_str(),
                                error = %error,
                                "analysis.stage.failed_task"
                            );
                            stop_launching = true;
                        }
                        StageFailurePolicy::SkipDependents => {
                            let because = format!("stage {}: {error}", execution.kind);
                            tracing::warn!(stage = execution.kind.as_str(), %because, "analysis.stage.skips_dependents");
                            blocked.get_or_insert(because);
                        }
                        StageFailurePolicy::ContinueWithPartialInput => {}
                    }
                }
                // §6.2: a stage that outlived its deadline is a failure the
                // policy table judges, exactly as a failed one is.
                StageDisposition::TimedOut { after } => {
                    tracing::warn!(
                        stage = execution.kind.as_str(),
                        after_ms = after.as_millis() as u64,
                        "analysis.stage.timed_out_policy"
                    );
                    match StageFailurePolicy::for_stage(execution.kind) {
                        StageFailurePolicy::FailTask => stop_launching = true,
                        StageFailurePolicy::SkipDependents => {
                            blocked.get_or_insert(format!(
                                "stage {}: stage deadline exceeded after {after:?}",
                                execution.kind
                            ));
                        }
                        StageFailurePolicy::ContinueWithPartialInput => {}
                    }
                }
                // §6.1 step 5: a stage that reported itself cancelled stops
                // the launching for the rest of the run.
                StageDisposition::Cancelled => {
                    cancelled = true;
                    stop_launching = true;
                }
                StageDisposition::Completed { .. } | StageDisposition::Skipped { .. } => {}
            }
            finished.insert(execution.kind, execution);
        }

        // Whatever the run never reached is named after what stopped it: a
        // cancelled run ends its queued stages cancelled (§6.1 step 10), a
        // failed one skips them with the blocking failure named (§14.2).
        let mut executions: Vec<StageExecution> = finished.into_values().collect();
        if cancelled {
            for stage in pending {
                executions.push(StageExecution {
                    kind: stage.descriptor().kind,
                    disposition: StageDisposition::Cancelled,
                    elapsed: Duration::ZERO,
                    started_at: Timestamp::unknown(),
                    finished_at: Timestamp::unknown(),
                });
            }
        } else {
            let because = blocked
                .clone()
                .unwrap_or_else(|| "the run stopped before this stage was scheduled".to_owned());
            for stage in pending {
                executions.push(StageExecution {
                    kind: stage.descriptor().kind,
                    disposition: StageDisposition::Skipped {
                        because: because.clone(),
                    },
                    elapsed: Duration::ZERO,
                    started_at: Timestamp::unknown(),
                    finished_at: Timestamp::unknown(),
                });
            }
        }
        executions.sort_by_key(|execution| execution.kind.order());
        executions
    }

    /// A stage launches when every dependency of its descriptor finished
    /// usable: completed (gap or not), or failed or timed out under the
    /// continue policy, where the consumer states the missing input itself
    /// (§18.2). A skipped, cancelled or otherwise-blocked dependency leaves
    /// the stage unscheduled for the rest of the run.
    fn ready(
        stage: &Arc<dyn AnalysisStage>,
        finished: &HashMap<StageKind, StageExecution>,
    ) -> bool {
        stage.descriptor().depends_on.iter().all(|dependency| {
            finished
                .get(dependency)
                .is_some_and(|execution| match &execution.disposition {
                    StageDisposition::Completed { .. } => true,
                    StageDisposition::Failed { .. } | StageDisposition::TimedOut { .. } => {
                        StageFailurePolicy::for_stage(execution.kind)
                            == StageFailurePolicy::ContinueWithPartialInput
                    }
                    StageDisposition::Skipped { .. } | StageDisposition::Cancelled => false,
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{AnalysisScope, ArtifactKind};
    use pcap_ports::{AnalysisError, ArtifactInput, StageDescriptor, StageOutcome};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::sync::CancellationToken;

    /// A stage that can be told what to answer, and that records the peak
    /// number of stage attempts in flight — the bound a scheduler owes.
    struct Scripted {
        kind: StageKind,
        depends_on: Vec<StageKind>,
        answer: fn() -> Result<StageOutcome, AnalysisError>,
        flights: Arc<FlightMeter>,
    }

    /// Counts how many stage attempts run at once, keeping the peak.
    struct FlightMeter {
        current: AtomicUsize,
        peak: AtomicUsize,
    }

    impl FlightMeter {
        fn shared() -> Arc<Self> {
            Arc::new(Self {
                current: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
            })
        }

        fn enter(&self) {
            let current = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(current, Ordering::SeqCst);
        }

        fn leave(&self) {
            self.current.fetch_sub(1, Ordering::SeqCst);
        }

        fn peak(&self) -> usize {
            self.peak.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl AnalysisStage for Scripted {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind).with_dependencies(self.depends_on.clone())
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            vec![ArtifactKind::FlowIndex]
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            Vec::new()
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            // A stage attempt never overlaps itself: the scheduler launches a
            // stage kind at most once per run, so the same-flow record order
            // a fold relies on is never split across parallel attempts.
            self.flights.enter();
            // Awaiting a moment makes overlapped scheduling observable: while
            // this attempt sleeps, the loop launches the next ready stage.
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.flights.leave();
            (self.answer)()
        }
    }

    fn scripted(
        kind: StageKind,
        depends_on: Vec<StageKind>,
        answer: fn() -> Result<StageOutcome, AnalysisError>,
        flights: &Arc<FlightMeter>,
    ) -> Arc<Scripted> {
        Arc::new(Scripted {
            kind,
            depends_on,
            answer,
            flights: Arc::clone(flights),
        })
    }

    fn ok() -> Result<StageOutcome, AnalysisError> {
        Ok(StageOutcome::completed(Vec::new()))
    }

    fn fail() -> Result<StageOutcome, AnalysisError> {
        Err(AnalysisError::CaptureNotFound("gone".into()))
    }

    fn context() -> StageContext {
        StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
    }

    /// A stage that holds its slot without answering, so a cancellation can
    /// land mid-flight and a budget can run out on a real future. Its
    /// dependencies are declared empty on purpose: `StageDescriptor::new`
    /// wires the chain predecessor, which these tests do not schedule.
    struct Slow {
        kind: StageKind,
        hold: Duration,
    }

    #[async_trait::async_trait]
    impl AnalysisStage for Slow {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind).with_dependencies(Vec::new())
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            vec![ArtifactKind::FlowIndex]
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            Vec::new()
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            tokio::time::sleep(self.hold).await;
            Ok(StageOutcome::completed(Vec::new()))
        }
    }

    /// A stage that answers cancelled as soon as the run's token fires —
    /// the shape a real scan has when its consumer stops it mid-read.
    struct Cancelling {
        kind: StageKind,
    }

    #[async_trait::async_trait]
    impl AnalysisStage for Cancelling {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind).with_dependencies(Vec::new())
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            vec![ArtifactKind::FlowIndex]
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            Vec::new()
        }

        async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
            context.cancellation.cancelled().await;
            Err(AnalysisError::Cancelled)
        }
    }

    fn chain() -> Vec<Arc<dyn AnalysisStage>> {
        let flights = FlightMeter::shared();
        vec![
            scripted(StageKind::CaptureValidation, Vec::new(), ok, &flights),
            scripted(
                StageKind::PacketAnalysis,
                vec![StageKind::CaptureValidation],
                ok,
                &flights,
            ),
            scripted(
                StageKind::FlowReconstruction,
                vec![StageKind::PacketAnalysis],
                ok,
                &flights,
            ),
            scripted(
                StageKind::SessionReconstruction,
                vec![StageKind::FlowReconstruction],
                ok,
                &flights,
            ),
        ]
    }

    #[tokio::test]
    async fn the_chain_schedules_in_dependency_order() {
        let scheduler = StageScheduler::standard();
        let executions = scheduler.run(chain(), context()).await;
        let kinds: Vec<StageKind> = executions.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                StageKind::CaptureValidation,
                StageKind::PacketAnalysis,
                StageKind::FlowReconstruction,
                StageKind::SessionReconstruction,
            ],
            "chain order, whatever the input listing was"
        );
        for execution in &executions {
            assert!(execution.is_completed(), "{execution:?}");
            assert!(execution.elapsed > Duration::ZERO, "{execution:?}");
        }
    }

    #[tokio::test]
    async fn a_stage_never_starts_before_its_dependency_finished() {
        // The flow stage fails, so the session stage — its dependent — must
        // stay unscheduled for the whole run and be named as skipped.
        let flights = FlightMeter::shared();
        let stages: Vec<Arc<dyn AnalysisStage>> = vec![
            scripted(StageKind::CaptureValidation, Vec::new(), ok, &flights),
            scripted(
                StageKind::PacketAnalysis,
                vec![StageKind::CaptureValidation],
                ok,
                &flights,
            ),
            scripted(
                StageKind::FlowReconstruction,
                vec![StageKind::PacketAnalysis],
                fail,
                &flights,
            ),
            scripted(
                StageKind::SessionReconstruction,
                vec![StageKind::FlowReconstruction],
                ok,
                &flights,
            ),
        ];
        let executions = StageScheduler::standard().run(stages, context()).await;
        let session = executions
            .iter()
            .find(|e| e.kind == StageKind::SessionReconstruction)
            .expect("every stage reports");
        let StageDisposition::Skipped { because } = &session.disposition else {
            panic!("a failed dependency skips its dependent, {session:?}");
        };
        assert!(
            because.contains("STG-003") && because.contains("capture not found"),
            "{because}"
        );
    }

    #[tokio::test]
    async fn a_continue_policy_failure_lets_the_dependent_run() {
        let flights = FlightMeter::shared();
        let stages: Vec<Arc<dyn AnalysisStage>> = vec![
            scripted(StageKind::CaptureValidation, Vec::new(), ok, &flights),
            scripted(
                StageKind::PacketAnalysis,
                vec![StageKind::CaptureValidation],
                ok,
                &flights,
            ),
            scripted(
                // Only the continue policy under test matters here: the
                // exchange stage answers on its own so the failure lands in
                // this run.
                StageKind::ProtocolExchange,
                Vec::new(),
                fail,
                &flights,
            ),
            scripted(
                StageKind::AnomalyDetection,
                vec![StageKind::ProtocolExchange],
                ok,
                &flights,
            ),
        ];
        // The exchange stage is wired as the continue policy in §14.2, so its
        // dependent runs and states the missing input itself.
        let executions = StageScheduler::standard().run(stages, context()).await;
        let detection = executions
            .iter()
            .find(|e| e.kind == StageKind::AnomalyDetection)
            .expect("the dependent reports");
        assert!(detection.is_completed(), "{detection:?}");
    }

    #[tokio::test]
    async fn a_fail_task_failure_stops_the_run_from_launching() {
        let flights = FlightMeter::shared();
        let stages: Vec<Arc<dyn AnalysisStage>> = vec![
            scripted(StageKind::CaptureValidation, Vec::new(), ok, &flights),
            scripted(
                StageKind::PacketAnalysis,
                vec![StageKind::CaptureValidation],
                fail,
                &flights,
            ),
            scripted(
                StageKind::FlowReconstruction,
                vec![StageKind::PacketAnalysis],
                ok,
                &flights,
            ),
        ];
        let executions = StageScheduler::standard().run(stages, context()).await;
        let packet = executions
            .iter()
            .find(|e| e.kind == StageKind::PacketAnalysis)
            .expect("the failing stage reports");
        let StageDisposition::Failed { error } = &packet.disposition else {
            panic!("the failure travels, {packet:?}");
        };
        assert_eq!(error.to_string(), "capture not found: gone");
        let flow = executions
            .iter()
            .find(|e| e.kind == StageKind::FlowReconstruction)
            .expect("every stage reports");
        assert!(
            matches!(&flow.disposition, StageDisposition::Skipped { because }
                if because.contains("the run stopped")),
            "a fail-task stop names itself, {flow:?}"
        );
    }

    #[tokio::test]
    async fn the_parallel_bound_is_never_exceeded() {
        // The whole vocabulary, independent: nine stages all ready at once,
        // so the bound is what alone keeps them from running together.
        let flights = FlightMeter::shared();
        let stages: Vec<Arc<dyn AnalysisStage>> = StageKind::ALL
            .iter()
            .map(|kind| {
                let stage: Arc<dyn AnalysisStage> = scripted(*kind, Vec::new(), ok, &flights);
                stage
            })
            .collect();
        let executions = StageScheduler::new(2).run(stages, context()).await;
        assert_eq!(executions.len(), StageKind::ALL.len());
        assert_eq!(flights.peak(), 2, "the width is the bound and it is used");

        // A duplicate kind collapses to one attempt: a stage never runs
        // against itself, whatever the caller handed over.
        let flights = FlightMeter::shared();
        let stages: Vec<Arc<dyn AnalysisStage>> = (0..6)
            .map(|_| {
                let stage: Arc<dyn AnalysisStage> =
                    scripted(StageKind::AnomalyDetection, Vec::new(), ok, &flights);
                stage
            })
            .collect();
        let scheduler = StageScheduler::new(6);
        let executions = scheduler.run(stages, context()).await;
        assert_eq!(executions.len(), 1, "one stage kind, one attempt");
        let scheduler = StageScheduler::new(0);
        assert_eq!(scheduler.max_parallel(), 1, "zero widens to one");
    }

    #[tokio::test]
    async fn the_policy_table_matches_the_specification_rows() {
        use StageFailurePolicy::*;
        let expected = [
            (StageKind::CaptureValidation, FailTask),
            (StageKind::PacketAnalysis, FailTask),
            (StageKind::FlowReconstruction, SkipDependents),
            (StageKind::SessionReconstruction, SkipDependents),
            (StageKind::Troubleshooting, SkipDependents),
            (StageKind::ProtocolExchange, ContinueWithPartialInput),
            (StageKind::AnomalyDetection, ContinueWithPartialInput),
            (StageKind::TimelineBuilding, ContinueWithPartialInput),
            (StageKind::ReportGeneration, ContinueWithPartialInput),
        ];
        for (kind, policy) in expected {
            assert_eq!(StageFailurePolicy::for_stage(kind), policy, "{kind:?}");
        }
    }

    #[tokio::test]
    async fn a_pre_cancelled_run_stops_at_its_first_stage_and_ends_queued_cancelled() {
        // PCAP-SD-009 §6.1 step 5: the first stage that reports itself
        // cancelled stops the dispatch; step 10: the queued stages are
        // archived as cancelled, never as a policy skip.
        let token = CancellationToken::new();
        token.cancel();
        let mut stages: Vec<Arc<dyn AnalysisStage>> = vec![Arc::new(Cancelling {
            kind: StageKind::CaptureValidation,
        })];
        stages.extend(chain().into_iter().skip(1));
        let context = StageContext::new("task-0001", AnalysisScope::new("captures/a.pcap"), token);
        let executions = StageScheduler::standard().run(stages, context).await;
        assert_eq!(executions.len(), 4);
        let capture = executions
            .iter()
            .find(|execution| execution.kind == StageKind::CaptureValidation)
            .expect("every stage reports");
        assert!(
            matches!(capture.disposition, StageDisposition::Cancelled),
            "{capture:?}"
        );
        for execution in executions
            .iter()
            .filter(|execution| execution.kind != StageKind::CaptureValidation)
        {
            assert!(
                matches!(execution.disposition, StageDisposition::Cancelled),
                "{execution:?}"
            );
            assert_eq!(execution.elapsed, Duration::ZERO, "nothing measured");
        }
    }

    #[tokio::test]
    async fn a_cancelled_run_stops_launching_and_ends_queued_stages_cancelled() {
        let token = CancellationToken::new();
        // The watcher cancels mid-flight: the capture stage finishes its own
        // work; the packet stage — still holding the run's token — reports
        // itself cancelled, and the dispatch stops there (§6.1 steps 5-6).
        let watcher_token = token.clone();
        let watcher = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            watcher_token.cancel();
        });
        let context = StageContext::new("task-0001", AnalysisScope::new("captures/a.pcap"), token);
        let stages: Vec<Arc<dyn AnalysisStage>> = vec![
            Arc::new(Slow {
                kind: StageKind::CaptureValidation,
                hold: Duration::from_millis(60),
            }),
            Arc::new(Cancelling {
                kind: StageKind::PacketAnalysis,
            }),
        ];
        let executions = StageScheduler::standard().run(stages, context).await;
        watcher.await.expect("the watcher ran");
        let capture = executions
            .iter()
            .find(|e| e.kind == StageKind::CaptureValidation)
            .expect("every stage reports");
        assert!(
            capture.is_completed(),
            "a running stage finished its own work, {capture:?}"
        );
        let packet = executions
            .iter()
            .find(|e| e.kind == StageKind::PacketAnalysis)
            .expect("every stage reports");
        assert!(
            matches!(&packet.disposition, StageDisposition::Cancelled),
            "the queued stage ended cancelled, {packet:?}"
        );
    }

    #[tokio::test]
    async fn a_timed_out_continue_stage_lets_its_dependent_run() {
        // PCAP-SD-009 §6.2 + §14.2: a stage that outlived its budget is a
        // failure the policy table judges — a continue-policy timeout lets
        // the dependent run on what exists.
        let flights = FlightMeter::shared();
        let stages: Vec<Arc<dyn AnalysisStage>> = vec![
            Arc::new(Slow {
                kind: StageKind::AnomalyDetection,
                hold: Duration::from_millis(500),
            }),
            scripted(
                StageKind::TimelineBuilding,
                vec![StageKind::AnomalyDetection],
                ok,
                &flights,
            ),
        ];
        let scheduler =
            StageScheduler::standard().with_stage_budget(Some(Duration::from_millis(100)));
        let executions = scheduler.run(stages, context()).await;
        let detection = executions
            .iter()
            .find(|e| e.kind == StageKind::AnomalyDetection)
            .expect("every stage reports");
        let StageDisposition::TimedOut { after } = &detection.disposition else {
            panic!("the budget stopped the stage, {detection:?}");
        };
        assert_eq!(*after, Duration::from_millis(100));
        let timeline = executions
            .iter()
            .find(|e| e.kind == StageKind::TimelineBuilding)
            .expect("every stage reports");
        assert!(timeline.is_completed(), "{timeline:?}");
    }

    #[tokio::test]
    async fn a_cancelled_dependency_leaves_its_dependent_unscheduled() {
        // PCAP-SD-009 §4.2: PENDING → CANCELLED; §6.1: the signal reaches
        // every stage. A stage that reports itself cancelled stops the run,
        // and its dependent is archived cancelled, never scheduled.
        let flights = FlightMeter::shared();
        let token = CancellationToken::new();
        let watcher_token = token.clone();
        let watcher = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            watcher_token.cancel();
        });
        let context = StageContext::new("task-0001", AnalysisScope::new("captures/a.pcap"), token);
        let stages: Vec<Arc<dyn AnalysisStage>> = vec![
            // The first stage finishes before the cancellation lands.
            Arc::new(Slow {
                kind: StageKind::CaptureValidation,
                hold: Duration::from_millis(10),
            }),
            // The second stage is running when the token fires and reports
            // itself cancelled through its own answer.
            Arc::new(Cancelling {
                kind: StageKind::PacketAnalysis,
            }),
            scripted(
                StageKind::FlowReconstruction,
                vec![StageKind::PacketAnalysis],
                ok,
                &flights,
            ),
        ];
        let executions = StageScheduler::standard().run(stages, context).await;
        watcher.await.expect("the watcher ran");
        let packet = executions
            .iter()
            .find(|e| e.kind == StageKind::PacketAnalysis)
            .expect("every stage reports");
        assert!(
            matches!(&packet.disposition, StageDisposition::Cancelled),
            "the cancelled answer is a cancelled stage, {packet:?}"
        );
        let flow = executions
            .iter()
            .find(|e| e.kind == StageKind::FlowReconstruction)
            .expect("every stage reports");
        assert!(
            matches!(&flow.disposition, StageDisposition::Cancelled),
            "{flow:?}"
        );
    }
}
