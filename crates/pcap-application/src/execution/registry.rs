//! Analysis task lifecycle.
//!
//! Tasks use the domain's seven-state machine, so a terminal status is written
//! once and never rewritten. Cancellation is cooperative: the registry cancels
//! the token the task owns and waits for the task to stop its own work, which is
//! what lets the engine's child process be terminated and reaped instead of
//! abandoned mid-flight.
use crate::services::flow::FlowAnalysis;
use crate::services::session::SessionAnalysis;
use pcap_domain::{DomainError, TaskProgress, TaskStatus, TerminationReason, Timestamp};
use pcap_ports::AnalysisError;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// How long a cancelled task may take to stop its own work before it is aborted.
pub const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(5);
/// Number of tasks kept before the oldest finished one is evicted.
pub const DEFAULT_MAX_TASKS: usize = 256;

/// Finished work of one task, typed so the protocol layer can page through it.
#[derive(Clone, Debug)]
pub enum TaskResult {
    /// Flow aggregation over the requested scope.
    Flows(Arc<FlowAnalysis>),
    /// TCP session aggregation over the requested scope.
    Sessions(Arc<SessionAnalysis>),
    /// Rule-driven anomaly detection over the facts the transport and exchange
    /// pipelines finished, kept whole so `evidence_get` can still resolve a
    /// citation the report issued.
    Anomalies(Arc<crate::detection::DetectionOutcome>),
    /// The diagnostic intelligence layer's outcome (PCAP-PLAN-001 A4.6),
    /// kept whole so the report and the tool read one struct.
    Diagnosis(Arc<crate::execution::diagnosis::DiagnosisOutcome>),
}

/// What a task produced before it stopped.
#[derive(Clone, Debug, Default)]
pub struct TaskCompletion {
    pub termination: TerminationReason,
    pub progress: TaskProgress,
    pub result: Option<TaskResult>,
}

/// Outcome reported by the task body itself.
pub type TaskOutcome = Result<TaskCompletion, AnalysisError>;

/// Awaiting a task body may itself fail once, when it had to be aborted.
type Joined = Option<Result<TaskOutcome, tokio::task::JoinError>>;

/// Live counters of a running task.
#[derive(Clone, Default)]
pub struct ProgressReporter(Arc<Mutex<TaskProgress>>);

impl ProgressReporter {
    pub fn record_success(&self) {
        if let Ok(mut progress) = self.0.lock() {
            progress.record_success();
        }
    }

    pub fn record_failure(&self) {
        if let Ok(mut progress) = self.0.lock() {
            progress.record_failure();
        }
    }

    pub fn snapshot(&self) -> TaskProgress {
        self.0.lock().map(|progress| *progress).unwrap_or_default()
    }

    fn share(&self) -> Arc<Mutex<TaskProgress>> {
        Arc::clone(&self.0)
    }
}

/// Everything a client may learn about one task.
#[derive(Clone, Debug)]
pub struct TaskReport {
    pub task_id: String,
    pub status: TaskStatus,
    pub progress: TaskProgress,
    pub termination: TerminationReason,
    pub result: Option<TaskResult>,
    pub error: Option<String>,
    pub started_at: Timestamp,
    pub completed_at: Option<Timestamp>,
}

impl TaskReport {
    pub fn is_active(&self) -> bool {
        self.status.is_active()
    }
}

struct TaskEntry {
    status: TaskStatus,
    progress: Arc<Mutex<TaskProgress>>,
    handle: Option<JoinHandle<TaskOutcome>>,
    cancel: CancellationToken,
    completion: Option<TaskCompletion>,
    error: Option<String>,
    started_at: Timestamp,
    completed_at: Option<Timestamp>,
}

impl TaskEntry {
    fn report(&self, task_id: &str) -> TaskReport {
        let live = || {
            self.progress
                .lock()
                .map(|progress| *progress)
                .unwrap_or_default()
        };
        let completion = self.completion.as_ref();
        TaskReport {
            task_id: task_id.to_owned(),
            status: self.status,
            progress: completion.map(|done| done.progress).unwrap_or_else(live),
            termination: completion
                .map(|done| done.termination)
                .unwrap_or(TerminationReason::Unknown),
            result: completion
                .map(|done| done.result.clone())
                .unwrap_or_default(),
            error: self.error.clone(),
            started_at: self.started_at,
            completed_at: self.completed_at,
        }
    }
}

/// In-memory registry of analysis tasks.
pub struct TaskRegistry {
    next_id: AtomicU64,
    cancel_grace: Duration,
    max_tasks: usize,
    tasks: Mutex<HashMap<String, TaskEntry>>,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskRegistry {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_TASKS, DEFAULT_CANCEL_GRACE)
    }

    /// Builds a registry with explicit capacity and cancellation grace.
    pub fn with_limits(max_tasks: usize, cancel_grace: Duration) -> Self {
        Self {
            next_id: AtomicU64::new(0),
            cancel_grace: grace(cancel_grace),
            max_tasks: max_tasks.max(1),
            tasks: Mutex::new(HashMap::new()),
        }
    }

    /// Ids of every tracked task, oldest first.
    pub fn task_ids(&self) -> Result<Vec<String>, AnalysisError> {
        let mut ids: Vec<String> = self.lock()?.keys().cloned().collect();
        ids.sort_by_key(|id| sequence_of(id));
        Ok(ids)
    }

    /// Number of tracked tasks.
    pub fn len(&self) -> Result<usize, AnalysisError> {
        Ok(self.lock()?.len())
    }

    /// Number of tracked tasks that still have work in flight. A shutdown is
    /// judged against this count, not against the whole history.
    pub fn active_len(&self) -> Result<usize, AnalysisError> {
        Ok(self
            .lock()?
            .values()
            .filter(|entry| entry.status.is_active())
            .count())
    }

    pub fn is_empty(&self) -> Result<bool, AnalysisError> {
        Ok(self.len()? == 0)
    }

    /// Accepts work and starts it. The body receives its own cancellation token
    /// and a live progress counter.
    pub fn start<F, Fut>(&self, work: F) -> Result<String, AnalysisError>
    where
        F: FnOnce(CancellationToken, ProgressReporter) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = TaskOutcome> + Send + 'static,
    {
        let mut tasks = self.lock()?;
        if tasks.len() >= self.max_tasks {
            let oldest = tasks
                .iter()
                .filter(|(_, entry)| !entry.status.is_active())
                .min_by_key(|(id, _)| sequence_of(id))
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    tasks.remove(&id);
                }
                // Replacing a running task would abandon its engine process.
                None => return Err(AnalysisError::ResourceLimit("task capacity reached".into())),
            }
        }
        let id = format!(
            "task-{:04}",
            self.next_id.fetch_add(1, Ordering::Relaxed) + 1
        );
        let cancel = CancellationToken::new();
        let reporter = ProgressReporter::default();
        let progress = reporter.share();
        // The body announces itself the moment it is polled: acceptance and
        // execution are two different events, and a queued task is not running.
        let running_id = id.clone();
        let body_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            tracing::info!(task_id = %running_id, "analysis.task.started");
            work(body_cancel, reporter).await
        });
        let started = now();
        let entry = TaskEntry {
            status: accept(status_pending(), TaskStatus::Running)?,
            progress,
            handle: Some(handle),
            cancel,
            completion: None,
            error: None,
            started_at: started,
            completed_at: None,
        };
        tasks.insert(id.clone(), entry);
        tracing::info!(task_id = %id, tracked = tasks.len(), "analysis.task.created");
        Ok(id)
    }

    /// Reads a task, collecting its outcome once the body has finished.
    pub async fn report(&self, id: &str) -> Result<TaskReport, AnalysisError> {
        let handle = {
            let mut tasks = self.lock()?;
            let entry = tasks.get_mut(id).ok_or(AnalysisError::TaskNotFound)?;
            match &mut entry.handle {
                Some(handle) if handle.is_finished() => entry.handle.take(),
                _ => return Ok(entry.report(id)),
            }
        };
        let joined = handle.expect("finished handle").await;
        let mut tasks = self.lock()?;
        let entry = tasks.get_mut(id).ok_or(AnalysisError::TaskNotFound)?;
        finalize(entry, id, Some(joined), None);
        Ok(entry.report(id))
    }

    /// Requests cancellation and waits for the task to stop its own work.
    pub async fn cancel(&self, id: &str) -> Result<TaskReport, AnalysisError> {
        // A body that finished before the cancellation arrived is collected
        // first: its real terminal state is recorded, its result is kept and
        // its join handle is not left behind unreaped.
        let report = self.report(id).await?;
        if !report.is_active() {
            return Err(AnalysisError::TaskNotCancellable(format!(
                "a {} task cannot be cancelled",
                report.status
            )));
        }
        let (handle, token) = {
            let mut tasks = self.lock()?;
            let entry = tasks.get_mut(id).ok_or(AnalysisError::TaskNotFound)?;
            if !entry.status.is_active() {
                return Err(AnalysisError::TaskNotCancellable(format!(
                    "a {} task cannot be cancelled",
                    entry.status
                )));
            }
            // One cancellation owns the wait: a second finds no handle and is
            // refused instead of abandoning the first one's cleanup.
            let handle = entry.handle.take().ok_or_else(|| {
                AnalysisError::TaskNotCancellable("task is already being cancelled".into())
            })?;
            (handle, entry.cancel.clone())
        };
        token.cancel();
        let (joined, note) = stop(handle, self.cancel_grace).await;
        let mut tasks = self.lock()?;
        let entry = tasks.get_mut(id).ok_or(AnalysisError::TaskNotFound)?;
        finalize(entry, id, joined, note);
        Ok(entry.report(id))
    }

    /// Cancels every active task and waits for it to stop, so a shutdown leaves
    /// no engine process behind. Returns how many tasks were still running.
    pub async fn shutdown(&self, requested: Duration) -> Result<usize, AnalysisError> {
        let grace = grace(requested);
        let running: Vec<(String, JoinHandle<TaskOutcome>, CancellationToken)> = {
            let mut tasks = self.lock()?;
            tasks
                .iter_mut()
                .filter(|(_, entry)| entry.status.is_active())
                .filter_map(|(id, entry)| {
                    entry
                        .handle
                        .take()
                        .map(|handle| (id.clone(), handle, entry.cancel.clone()))
                })
                .collect()
        };
        let count = running.len();
        for (id, handle, token) in running {
            token.cancel();
            let (joined, note) = stop(handle, grace).await;
            let mut tasks = self.lock()?;
            if let Some(entry) = tasks.get_mut(&id) {
                finalize(entry, &id, joined, note);
            }
        }
        Ok(count)
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<String, TaskEntry>>, AnalysisError> {
        self.tasks
            .lock()
            .map_err(|_| AnalysisError::Internal("task registry unavailable".into()))
    }
}

/// Waits for a body to finish, aborting it once the grace period expires.
/// Returns its outcome and the note explaining an abort.
async fn stop(mut handle: JoinHandle<TaskOutcome>, grace: Duration) -> (Joined, Option<String>) {
    if let Ok(joined) = tokio::time::timeout(grace, &mut handle).await {
        return (Some(joined), None);
    }
    // Aborting is not enough on its own: the task's own cleanup is what
    // terminates and reaps the engine process, so the aborted join is awaited
    // rather than abandoned.
    handle.abort();
    let joined = tokio::time::timeout(grace, &mut handle).await.ok();
    (
        joined,
        Some("task ignored its cancellation token and was aborted".to_owned()),
    )
}

fn grace(duration: Duration) -> Duration {
    duration.max(Duration::from_millis(1))
}

/// Records how a task ended, moving it to a terminal state exactly once.
fn finalize(entry: &mut TaskEntry, task_id: &str, joined: Joined, note: Option<String>) {
    let (next, completion) = match joined {
        Some(Ok(Ok(completion))) => {
            let status = TaskStatus::from_termination(
                completion.termination,
                completion.progress.records_failed(),
            );
            // A failed task has no usable result, only an explanation.
            (status, (status != TaskStatus::Failed).then_some(completion))
        }
        // A cooperative stop carries its reason in the status, not in an error.
        Some(Ok(Err(AnalysisError::Cancelled))) | None => (TaskStatus::Cancelled, None),
        Some(Ok(Err(AnalysisError::Timeout))) => (TaskStatus::TimedOut, None),
        Some(Ok(Err(failure))) => {
            entry.error = Some(failure.to_string());
            (TaskStatus::Failed, None)
        }
        Some(Err(failure)) => {
            entry.error = Some(if failure.is_cancelled() {
                "task was aborted".into()
            } else {
                format!("task panicked: {failure}")
            });
            if failure.is_cancelled() {
                (TaskStatus::Cancelled, None)
            } else {
                (TaskStatus::Failed, None)
            }
        }
    };
    if completion.is_some() {
        entry.completion = completion;
    }
    if entry.error.is_none() {
        entry.error = note;
    }
    // A body that finished before its cancellation arrived keeps its real
    // terminal state: the machine makes that impossible to overwrite.
    match entry.status.transition(next) {
        Ok(status) => entry.status = status,
        Err(rejected) => entry.error = Some(rejected.to_string()),
    }
    if entry.status.is_terminal() {
        entry.completed_at = Some(now());
        report_termination(entry, task_id);
    }
}

/// Tells the operator how a task left, with the coverage it reached. A task
/// that stopped on its own terms is not an error, so it is not logged as one.
fn report_termination(entry: &TaskEntry, task_id: &str) {
    let progress = entry
        .completion
        .as_ref()
        .map(|done| done.progress)
        .or_else(|| entry.progress.lock().ok().map(|live| *live))
        .unwrap_or_default();
    let records_read = progress.records_processed();
    let records_failed = progress.records_failed();
    match entry.status {
        TaskStatus::Cancelled => tracing::info!(
            task_id,
            records_read,
            records_failed,
            reason = "cancelled",
            "analysis.task.cancelled"
        ),
        TaskStatus::Failed | TaskStatus::TimedOut => tracing::warn!(
            task_id,
            status = entry.status.as_str(),
            records_read,
            records_failed,
            reason = %entry.error.as_deref().unwrap_or(entry.status.as_str()),
            "analysis.task.failed"
        ),
        _ => tracing::info!(
            task_id,
            status = entry.status.as_str(),
            records_read,
            records_failed,
            "analysis.task.completed"
        ),
    }
}

/// Eviction order: the lowest sequence number is the oldest accepted task.
fn sequence_of(task_id: &str) -> u64 {
    task_id
        .rsplit('-')
        .next()
        .and_then(|tail| tail.parse().ok())
        .unwrap_or(u64::MAX)
}

fn now() -> Timestamp {
    Timestamp::micros(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| i64::try_from(elapsed.as_micros()).unwrap_or_default())
            .unwrap_or_default(),
    )
}

/// Acceptance always starts in `pending`; the state is named so the transition
/// into `running` is checked rather than assumed.
fn status_pending() -> TaskStatus {
    TaskStatus::Pending
}

fn accept(from: TaskStatus, to: TaskStatus) -> Result<TaskStatus, AnalysisError> {
    from.transition(to)
        .map_err(|error: DomainError| crate::error::domain_error(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{empty_flows, empty_sessions};
    use pcap_domain::PacketCount;

    fn done(result: TaskResult) -> TaskOutcome {
        Ok(TaskCompletion {
            termination: TerminationReason::Exhausted,
            progress: TaskProgress::new(PacketCount(5), PacketCount::zero()),
            result: Some(result),
        })
    }

    async fn wait_for_cancel(cancel: CancellationToken) -> TaskOutcome {
        cancel.cancelled().await;
        Err(AnalysisError::Cancelled)
    }

    /// A status query never waits for a running task, so a test that wants the
    /// finished state first lets the runtime run the body.
    async fn settled(registry: &TaskRegistry, id: &str) -> TaskReport {
        for _ in 0..100 {
            let report = registry.report(id).await.expect("report");
            if !report.is_active() {
                return report;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the task never finished");
    }

    #[tokio::test]
    async fn a_finished_task_is_terminal_and_keeps_its_result() {
        let registry = TaskRegistry::new();
        let id = registry
            .start(|_cancel, _progress| async move { done(empty_flows()) })
            .expect("start");
        tokio::time::sleep(Duration::from_millis(10)).await;
        let first = registry.report(&id).await.expect("report");
        assert_eq!(first.status, TaskStatus::Completed);
        assert_eq!(first.progress.records_processed(), 5);
        assert!(matches!(first.result, Some(TaskResult::Flows(_))));
        assert!(first.completed_at.is_some());
        assert!(first.error.is_none());
        let second = registry.report(&id).await.expect("re-read");
        assert_eq!(
            second.status,
            TaskStatus::Completed,
            "a terminal state is never rewritten"
        );
        assert!(matches!(second.result, Some(TaskResult::Flows(_))));
    }

    #[tokio::test]
    async fn an_unknown_task_is_reported_as_missing() {
        let registry = TaskRegistry::new();
        let error = registry
            .report("task-9999")
            .await
            .expect_err("no such task");
        assert!(matches!(error, AnalysisError::TaskNotFound));
        let error = registry
            .cancel("task-9999")
            .await
            .expect_err("no such task");
        assert!(matches!(error, AnalysisError::TaskNotFound));
    }

    #[tokio::test]
    async fn cooperative_cancellation_lets_the_body_stop_itself() {
        let registry = TaskRegistry::new();
        let id = registry
            .start(|cancel, progress| async move {
                progress.record_success();
                wait_for_cancel(cancel).await
            })
            .expect("start");
        let report = registry.cancel(&id).await.expect("cancel");
        assert_eq!(report.status, TaskStatus::Cancelled);
        assert_eq!(report.termination, TerminationReason::Unknown);
        assert_eq!(report.error, None, "a cooperative stop needs no abort note");
        assert_eq!(report.progress.records_processed(), 1);
        assert!(report.completed_at.is_some());
    }

    #[tokio::test]
    async fn a_stubborn_task_is_aborted_after_the_grace_period() {
        let registry = TaskRegistry::with_limits(8, Duration::from_millis(50));
        let id = registry
            .start(|_cancel, _progress| async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
            })
            .expect("start");
        let started = std::time::Instant::now();
        let report = registry.cancel(&id).await.expect("cancel");
        assert_eq!(report.status, TaskStatus::Cancelled);
        assert!(
            report.error.is_some(),
            "an aborted task must say why it needed aborting"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancellation waited {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_finished_task_is_not_cancellable() {
        let registry = TaskRegistry::new();
        let id = registry
            .start(|_cancel, _progress| async move { done(empty_sessions()) })
            .expect("start");
        // Reading the status collects the finished body, which is what makes
        // the following cancellation demonstrably too late.
        let report = settled(&registry, &id).await;
        assert_eq!(report.status, TaskStatus::Completed);
        let error = registry
            .cancel(&id)
            .await
            .expect_err("a finished task is not cancellable");
        assert!(
            matches!(error, AnalysisError::TaskNotCancellable(_)),
            "{error}"
        );
        // The result of the finished task survives the rejected cancellation.
        let report = registry.report(&id).await.expect("report");
        assert_eq!(report.status, TaskStatus::Completed);
        assert!(matches!(report.result, Some(TaskResult::Sessions(_))));
    }

    #[tokio::test]
    async fn the_stop_reason_decides_the_terminal_status() {
        for (reason, expected) in [
            (TerminationReason::Exhausted, TaskStatus::Completed),
            (
                TerminationReason::RecordLimit,
                TaskStatus::PartiallyCompleted,
            ),
            (
                TerminationReason::OutputLimit,
                TaskStatus::PartiallyCompleted,
            ),
            (TerminationReason::TimedOut, TaskStatus::TimedOut),
            (TerminationReason::Cancelled, TaskStatus::Cancelled),
        ] {
            let registry = TaskRegistry::new();
            let id = registry
                .start(move |_cancel, _progress| async move {
                    Ok(TaskCompletion {
                        termination: reason,
                        progress: TaskProgress::new(PacketCount(3), PacketCount::zero()),
                        result: Some(empty_flows()),
                    })
                })
                .expect("start");
            let report = settled(&registry, &id).await;
            assert_eq!(report.status, expected, "{reason} becomes {expected}");
            assert_eq!(report.termination, reason);
        }
    }

    #[tokio::test]
    async fn a_failing_body_is_reported_as_failed() {
        let registry = TaskRegistry::new();
        let id = registry
            .start(|_cancel, _progress| async move {
                Err(AnalysisError::AccessDenied("outside the root".into()))
            })
            .expect("start");
        let report = settled(&registry, &id).await;
        assert_eq!(report.status, TaskStatus::Failed);
        assert_eq!(
            report.error.as_deref(),
            Some("access denied: outside the root")
        );
        assert!(report.result.is_none());
    }

    #[tokio::test]
    async fn a_panicking_body_is_reported_as_failed() {
        let registry = TaskRegistry::new();
        let id = registry
            .start(|_cancel, _progress| async move {
                panic!("the body broke");
            })
            .expect("start");
        let report = settled(&registry, &id).await;
        assert_eq!(report.status, TaskStatus::Failed);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|note| note.contains("panicked")));
    }

    #[tokio::test]
    async fn finished_tasks_are_evicted_before_active_ones() {
        let registry = TaskRegistry::with_limits(2, Duration::from_millis(50));
        let first = registry
            .start(|_cancel, _progress| async move { done(empty_flows()) })
            .expect("start");
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = registry.report(&first).await.expect("collect");
        let second = registry
            .start(|cancel, _progress| wait_for_cancel(cancel))
            .expect("start an active task");
        let third = registry
            .start(|_cancel, _progress| async move { done(empty_flows()) })
            .expect("start");
        assert_eq!(registry.len().expect("count"), 2);
        let ids = registry.task_ids().expect("ids");
        assert!(ids.contains(&second) && ids.contains(&third));
        assert!(!ids.contains(&first), "the oldest finished task left");
        registry.cancel(&second).await.expect("clean up");

        let full = TaskRegistry::with_limits(1, Duration::from_millis(50));
        let _held = full
            .start(|cancel, _progress| wait_for_cancel(cancel))
            .expect("start");
        let error = full
            .start(|_cancel, _progress| async move { done(empty_flows()) })
            .expect_err("capacity is enforced");
        assert!(matches!(error, AnalysisError::ResourceLimit(_)));
        full.cancel(&_held).await.expect("clean up");
    }

    #[tokio::test]
    async fn shutdown_cancels_every_active_task() {
        let registry = TaskRegistry::new();
        let cooperative = registry
            .start(|cancel, _progress| wait_for_cancel(cancel))
            .expect("start a cooperative task");
        let stubborn = registry
            .start(|_cancel, _progress| async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
            })
            .expect("start a stubborn task");
        let stopped = registry
            .shutdown(Duration::from_millis(50))
            .await
            .expect("shutdown");
        assert_eq!(stopped, 2);
        for id in [cooperative, stubborn] {
            let report = registry.report(&id).await.expect("report");
            assert_eq!(report.status, TaskStatus::Cancelled, "{id}");
        }
        assert_eq!(registry.len().expect("still tracked"), 2);
    }

    #[tokio::test]
    async fn progress_is_live_while_the_body_runs() {
        let registry = TaskRegistry::new();
        let (sender, receiver) = tokio::sync::oneshot::channel::<()>();
        let id = registry
            .start(move |cancel, progress| async move {
                progress.record_success();
                progress.record_failure();
                let _ = sender.send(());
                wait_for_cancel(cancel).await
            })
            .expect("start");
        receiver.await.expect("body reached its checkpoint");
        let live = registry.report(&id).await.expect("report");
        assert!(live.is_active(), "{}", live.status);
        assert_eq!(live.progress.records_processed(), 2);
        assert_eq!(live.progress.records_failed(), 1);
        assert_eq!(live.termination, TerminationReason::Unknown);
        let report = registry.cancel(&id).await.expect("cancel");
        assert_eq!(report.status, TaskStatus::Cancelled);
        assert_eq!(report.progress.records_processed(), 2);
        assert!(registry.task_ids().expect("ids").contains(&id));
    }

    #[tokio::test]
    async fn ids_are_ordered_by_arrival() {
        let registry = TaskRegistry::new();
        let mut ids = Vec::new();
        for _ in 0..3 {
            ids.push(
                registry
                    .start(|_cancel, _progress| async move { done(empty_flows()) })
                    .expect("start"),
            );
        }
        assert_eq!(registry.task_ids().expect("ids"), ids);
        assert_eq!(ids[0], "task-0001");
    }

    #[test]
    fn accepting_a_task_checks_its_first_transition() {
        assert_eq!(
            accept(status_pending(), TaskStatus::Running).expect("started"),
            TaskStatus::Running
        );
        let error = accept(TaskStatus::Completed, TaskStatus::Running).expect_err("history");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }

    #[test]
    fn sequences_fall_back_for_foreign_ids() {
        assert_eq!(sequence_of("task-0042"), 42);
        assert_eq!(sequence_of("task-abc"), u64::MAX);
        assert_eq!(
            sequence_of(""),
            u64::MAX,
            "an unreadable id is never oldest"
        );
    }
}
