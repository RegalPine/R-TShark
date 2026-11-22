//! One stage run: the entry point a scheduler calls, and the disposition it
//! records (PCAP-SD-008 §9).
//!
//! The executor adds exactly what a bare `stage.execute(context)` call
//! cannot answer by itself: how long the attempt took, and what happened
//! when the stage's own future panicked — a panic is a failed stage with a
//! name on it, never a lost join handle.

use pcap_domain::Timestamp;
use pcap_ports::{AnalysisError, AnalysisStage, StageContext, StageOutcome};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{any::Any, sync::Arc};

/// How one scheduled stage ended (PCAP-SD-008 §9.2, §14; PCAP-SD-009 §4.1).
#[derive(Debug)]
pub enum StageDisposition {
    /// The stage returned; `partial` and `note` carry the gap it stated, so
    /// a usable result never reads as a complete one (§3.4).
    Completed { partial: bool, note: Option<String> },
    /// The stage could not produce anything; the error travels to the
    /// failure policy (§14), never silently into a result.
    Failed { error: AnalysisError },
    /// The stage never ran because the run stopped before it could
    /// (§14.2's skip row); `because` names the blocking failure.
    Skipped { because: String },
    /// The stage ran past its deadline (PCAP-SD-009 §6.2's Stage Timeout
    /// row): its own `Timeout` answer or the budget the context carried.
    TimedOut { after: Duration },
    /// The run was cancelled before the stage could run to its end
    /// (PCAP-SD-009 §6.1: the signal reaches every stage).
    Cancelled,
}

impl StageDisposition {
    /// Whether the stage finished its own work, gap or not.
    pub fn is_completed(&self) -> bool {
        matches!(self, Self::Completed { .. })
    }

    /// The reason a stage did not finish, in the scheduler's vocabulary.
    pub fn failure_reason(&self) -> Option<String> {
        match self {
            Self::Completed { .. } => None,
            Self::Failed { error } => Some(error.to_string()),
            Self::Skipped { because } => Some(because.clone()),
            Self::TimedOut { after } => Some(format!("stage deadline exceeded after {after:?}")),
            Self::Cancelled => Some("the run was cancelled".to_owned()),
        }
    }
}

/// One stage's recorded attempt: what it reached and how long it took. The
/// elapsed time is measured around the stage's own future, so a queued
/// stage that never ran reports no time at all.
#[derive(Debug)]
pub struct StageExecution {
    pub kind: pcap_domain::StageKind,
    pub disposition: StageDisposition,
    pub elapsed: Duration,
    /// When the attempt started, on the wall clock the attempt records keep
    /// (PCAP-SD-009 §7.2). A queued stage that never ran reports no time.
    pub started_at: Timestamp,
    /// When the attempt ended, on the same wall clock; unknown while the
    /// stage is still queued.
    pub finished_at: Timestamp,
}

impl StageExecution {
    /// Whether the stage filed artifacts a later stage may read.
    pub fn is_completed(&self) -> bool {
        self.disposition.is_completed()
    }
}

/// Runs one stage over one context and records the attempt (§9).
///
/// The disposition is derived from the stage's own [`StageOutcome`], so an
/// outcome's stated gap stays a gap here: `partial` is never flattened into
/// a clean completion. A panic inside the stage is attributed to the stage
/// by name, in the same error vocabulary every other failure uses.
///
/// When the context carries a budget, the attempt runs under it: a stage
/// that has not answered when the budget runs out is [`StageDisposition::TimedOut`]
/// (PCAP-SD-009 §6.2 — the stage deadline is the executor's job), and its
/// future is dropped so the work it leased cannot outlive the attempt.
/// When the stage declares a deadline of its own, it is honoured alongside
/// the context budget: the stricter of the two binds (PCAP-SD-009 §6.2 — a
/// stage deadline never exceeds the deadline of the context it runs in).
pub async fn execute_stage(stage: Arc<dyn AnalysisStage>, context: StageContext) -> StageExecution {
    let kind = stage.descriptor().kind;
    let declared = stage.descriptor().timeout;
    let budget = match (declared, context.budget) {
        (Some(stage_deadline), Some(left)) => Some(stage_deadline.min(left)),
        (declared, context_budget) => declared.or(context_budget),
    };
    let started = Instant::now();
    let started_at = wall_micros();
    let attempt =
        futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(stage.execute(context)));
    let outcome = match budget {
        Some(budget) => match tokio::time::timeout(budget, attempt).await {
            Ok(outcome) => outcome,
            Err(_) => {
                tracing::warn!(
                    stage = kind.as_str(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    budget_ms = budget.as_millis() as u64,
                    "analysis.stage.timed_out"
                );
                return StageExecution {
                    kind,
                    disposition: StageDisposition::TimedOut { after: budget },
                    elapsed: started.elapsed(),
                    started_at,
                    finished_at: wall_micros(),
                };
            }
        },
        None => attempt.await,
    };
    let elapsed = started.elapsed();
    let finished_at = wall_micros();
    let disposition = match outcome {
        Ok(Ok(stage_outcome)) => {
            crate::observability::metrics::record_stage_attempt();
            completed(kind, stage_outcome)
        }
        Ok(Err(error)) => stopped(kind, error, elapsed),
        Err(payload) => {
            let note = panic_message(payload);
            tracing::warn!(
                stage = kind.as_str(),
                elapsed_ms = elapsed.as_millis() as u64,
                error = %note,
                "analysis.stage.panicked"
            );
            StageDisposition::Failed {
                error: AnalysisError::Internal(format!("stage {kind} panicked: {note}")),
            }
        }
    };
    StageExecution {
        kind,
        disposition,
        elapsed,
        started_at,
        finished_at,
    }
}

/// A stage's own stop answer: a cancellation or a timeout is not a failure
/// the policy table judges — the run stops or the stage is recorded as
/// stopped (PCAP-SD-009 §6.1/§6.2); everything else is a failure (§14).
fn stopped(
    kind: pcap_domain::StageKind,
    error: AnalysisError,
    elapsed: Duration,
) -> StageDisposition {
    match error {
        AnalysisError::Cancelled => {
            tracing::info!(stage = kind.as_str(), "analysis.stage.cancelled");
            StageDisposition::Cancelled
        }
        AnalysisError::Timeout => {
            tracing::warn!(stage = kind.as_str(), "analysis.stage.timed_out");
            StageDisposition::TimedOut { after: elapsed }
        }
        error => {
            tracing::warn!(
                stage = kind.as_str(),
                elapsed_ms = elapsed.as_millis() as u64,
                error = %error,
                "analysis.stage.failed"
            );
            StageDisposition::Failed { error }
        }
    }
}

/// The wall-clock instant the executor measured, in the attempt's vocabulary.
fn wall_micros() -> Timestamp {
    Timestamp::micros(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| i64::try_from(elapsed.as_micros()).unwrap_or_default())
            .unwrap_or_default(),
    )
}

fn completed(kind: pcap_domain::StageKind, outcome: StageOutcome) -> StageDisposition {
    let partial = outcome.is_partial();
    if partial {
        tracing::warn!(
            stage = kind.as_str(),
            note = outcome.note.as_deref().unwrap_or("stated gap"),
            "analysis.stage.partial"
        );
    }
    StageDisposition::Completed {
        partial,
        note: outcome.note,
    }
}

/// The message a panic carried, as far as it can be read back.
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{AnalysisScope, ArtifactKind, StageKind};
    use pcap_ports::{ArtifactHandle, ArtifactInput, ArtifactReference, StageDescriptor};
    use tokio_util::sync::CancellationToken;

    fn context() -> StageContext {
        StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
    }

    /// A stage that answers in the shape its name asks for, so the tests can
    /// drive every disposition from the same helper. The answer is a function
    /// pointer on purpose: a panic raised inside it happens while the
    /// stage's future is polled, which is the panic the executor attributes.
    struct Scripted {
        kind: StageKind,
        answer: fn() -> Result<StageOutcome, AnalysisError>,
        inputs: Vec<ArtifactInput>,
    }

    impl Scripted {
        fn produces_one(kind: StageKind) -> ArtifactHandle {
            ArtifactHandle::new(
                format!("task-0001/{}", kind.as_str().to_lowercase()),
                ArtifactKind::FlowIndex,
                ArtifactReference::Memory { key: "k".into() },
            )
        }
    }

    #[async_trait::async_trait]
    impl AnalysisStage for Scripted {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind)
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            vec![ArtifactKind::FlowIndex]
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            self.inputs.clone()
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            (self.answer)()
        }
    }

    fn stage(
        kind: StageKind,
        answer: fn() -> Result<StageOutcome, AnalysisError>,
    ) -> Arc<Scripted> {
        Arc::new(Scripted {
            kind,
            answer,
            inputs: Vec::new(),
        })
    }

    fn partial() -> Result<StageOutcome, AnalysisError> {
        Ok(StageOutcome::partial(
            vec![Scripted::produces_one(StageKind::FlowReconstruction)],
            "record budget reached",
        ))
    }

    fn refuses() -> Result<StageOutcome, AnalysisError> {
        Err(AnalysisError::CaptureNotFound("no such file".into()))
    }

    fn breaks() -> Result<StageOutcome, AnalysisError> {
        panic!("the rule table broke")
    }

    /// A stage that holds its slot for a while, then answers with the
    /// scripted outcome — the shape a real fold's slow scan has, so the
    /// budget and the cancellation signal race a real future.
    struct Sleeper {
        kind: StageKind,
        hold: Duration,
        answer: Option<AnalysisError>,
    }

    #[async_trait::async_trait]
    impl AnalysisStage for Sleeper {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind)
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            vec![ArtifactKind::FlowIndex]
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            Vec::new()
        }

        async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
            tokio::select! {
                _ = tokio::time::sleep(self.hold) => match &self.answer {
                    Some(error) => Err(error.clone()),
                    None => Ok(StageOutcome::completed(Vec::new())),
                },
                _ = context.cancellation.cancelled() => Err(AnalysisError::Cancelled),
            }
        }
    }

    fn sleeper(kind: StageKind, hold: Duration, answer: Option<AnalysisError>) -> Arc<Sleeper> {
        Arc::new(Sleeper { kind, hold, answer })
    }

    #[tokio::test]
    async fn a_stage_over_its_budget_is_recorded_timed_out() {
        let context = context().with_budget(Some(Duration::from_millis(50)));
        let started = Instant::now();
        let execution = execute_stage(
            sleeper(StageKind::AnomalyDetection, Duration::from_secs(10), None),
            context,
        )
        .await;
        let StageDisposition::TimedOut { after } = execution.disposition else {
            panic!("the budget stopped the stage, {execution:?}");
        };
        assert_eq!(after, Duration::from_millis(50));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the stage was dropped, not awaited"
        );
        assert!(execution.elapsed < Duration::from_secs(5));
        assert_eq!(
            execution.disposition.failure_reason().as_deref(),
            Some("stage deadline exceeded after 50ms")
        );
    }

    #[tokio::test]
    async fn a_cancelled_answer_is_a_cancelled_stage_not_a_failure() {
        let execution = execute_stage(
            sleeper(
                StageKind::SessionReconstruction,
                Duration::from_millis(20),
                Some(AnalysisError::Cancelled),
            ),
            context(),
        )
        .await;
        assert!(matches!(execution.disposition, StageDisposition::Cancelled));
        assert_eq!(
            execution.disposition.failure_reason().as_deref(),
            Some("the run was cancelled")
        );
    }

    #[tokio::test]
    async fn a_timeout_answer_is_a_timed_out_stage_not_a_failure() {
        let execution = execute_stage(
            sleeper(
                StageKind::PacketAnalysis,
                Duration::from_millis(20),
                Some(AnalysisError::Timeout),
            ),
            context(),
        )
        .await;
        assert!(matches!(
            execution.disposition,
            StageDisposition::TimedOut { .. }
        ));
    }

    #[tokio::test]
    async fn a_finished_stage_records_its_gap_verbatim() {
        let execution =
            execute_stage(stage(StageKind::FlowReconstruction, partial), context()).await;
        assert_eq!(execution.kind, StageKind::FlowReconstruction);
        let StageDisposition::Completed { partial, note } = execution.disposition else {
            panic!("the stage completed, {execution:?}");
        };
        assert!(partial, "a stated gap is never flattened into complete");
        assert_eq!(note.as_deref(), Some("record budget reached"));
    }

    #[tokio::test]
    async fn a_stage_failure_is_named_and_timed() {
        let execution = execute_stage(stage(StageKind::PacketAnalysis, refuses), context()).await;
        let StageDisposition::Failed { error } = execution.disposition else {
            panic!("the stage failed, {execution:?}");
        };
        assert_eq!(error.to_string(), "capture not found: no such file");
    }

    #[tokio::test]
    async fn a_panicking_stage_is_a_named_internal_failure() {
        let execution = execute_stage(stage(StageKind::AnomalyDetection, breaks), context()).await;
        let StageDisposition::Failed { error } = execution.disposition else {
            panic!("the panic is a failure, {execution:?}");
        };
        let note = error.to_string();
        assert!(
            matches!(error, AnalysisError::Internal(_)),
            "a panic is an internal failure"
        );
        assert!(
            note.contains("STG-006") && note.contains("panicked") && note.contains("rule table"),
            "{note}"
        );
    }
}
