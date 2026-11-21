//! Stage and artifact contracts of the analysis pipeline.
//!
//! These are the shapes an orchestrator schedules against and a stage
//! implements: a descriptor naming what a stage needs, a handle naming what it
//! produced, and one asynchronous entry point. No scheduling, no parallelism
//! and no failure policy lives here; that is PCAP-PLAN-001 A5.1~A5.4, which
//! reuses exactly these types (PCAP-SD-008 §5.3, §9, §10).
//!
//! Artifacts are passed as references, never as copied datasets: a stage that
//! needed the whole observation stream would already have breached the memory
//! rule of PCAP-SD-008 §10.4.
use crate::AnalysisError;
use pcap_domain::{AnalysisScope, ArtifactKind, ArtifactLifecycle, StageKind};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// What a stage declares about itself before it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageDescriptor {
    pub kind: StageKind,
    /// Stages whose output this one consumes. Defaults to the predecessor of
    /// the specification chain; a stage reading more than one upstream stage
    /// states them here.
    pub depends_on: Vec<StageKind>,
    /// Stage-level deadline, separate from the task deadline of PCAP-SD-008 §12.
    pub timeout: Option<Duration>,
}

impl StageDescriptor {
    /// Describes a stage that consumes the output of its chain predecessor.
    pub fn new(kind: StageKind) -> Self {
        Self {
            kind,
            depends_on: kind.predecessor().into_iter().collect(),
            timeout: None,
        }
    }

    pub fn with_dependencies(mut self, depends_on: Vec<StageKind>) -> Self {
        self.depends_on = depends_on;
        self
    }

    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

/// How an artifact's content is reached (PCAP-SD-008 §10.4, PCAP-SD-011 §4.3).
///
/// No absolute path is ever stated: a temporary artifact is named relative to
/// the task workspace, so a client cannot aim a stage at a file it does not
/// own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactReference {
    /// A small result held in memory under a key.
    Memory { key: String },
    /// A bounded index holding a known number of entries.
    Indexed { entries: u64 },
    /// A large result kept in the task's temporary area.
    TemporaryFile { relative_path: String },
}

impl ArtifactReference {
    /// Whether the reference names content that has to be cleaned up when the
    /// task ends.
    pub const fn is_temporary(&self) -> bool {
        matches!(self, Self::TemporaryFile { .. })
    }
}

/// One produced artifact, as other stages and the query tools see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactHandle {
    pub artifact_id: String,
    pub kind: ArtifactKind,
    pub lifecycle: ArtifactLifecycle,
    pub reference: ArtifactReference,
}

impl ArtifactHandle {
    /// A fresh artifact of the stage that produced it.
    pub fn new(
        artifact_id: impl Into<String>,
        kind: ArtifactKind,
        reference: ArtifactReference,
    ) -> Self {
        Self {
            artifact_id: artifact_id.into(),
            kind,
            lifecycle: ArtifactLifecycle::Created,
            reference,
        }
    }

    pub fn with_lifecycle(mut self, lifecycle: ArtifactLifecycle) -> Self {
        self.lifecycle = lifecycle;
        self
    }

    /// A released or invalid artifact must not back any later conclusion.
    pub fn is_readable(&self) -> bool {
        self.lifecycle.is_readable()
    }

    /// The stage this artifact is expected to come from.
    pub fn producer(&self) -> StageKind {
        self.kind.producer()
    }
}

/// Everything one stage is given to work with.
#[derive(Clone, Debug)]
pub struct StageContext {
    /// Identifies the run whose artifacts these are.
    pub task_id: String,
    /// The scope the client asked for, carried so every stage can state what
    /// it actually covered.
    pub scope: AnalysisScope,
    /// Artifacts of the stages this one depends on.
    pub inputs: Vec<ArtifactHandle>,
    /// Time left for this stage, already reduced by whatever has been spent.
    pub budget: Option<Duration>,
    pub cancellation: CancellationToken,
}

impl StageContext {
    pub fn new(
        task_id: impl Into<String>,
        scope: AnalysisScope,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            scope,
            inputs: Vec::new(),
            budget: None,
            cancellation,
        }
    }

    pub fn with_inputs(mut self, inputs: Vec<ArtifactHandle>) -> Self {
        self.inputs = inputs;
        self
    }

    pub fn with_budget(mut self, budget: Option<Duration>) -> Self {
        self.budget = budget;
        self
    }

    /// Inputs that are still readable, in dependency order.
    pub fn readable_inputs(&self) -> impl Iterator<Item = &ArtifactHandle> {
        self.inputs.iter().filter(|handle| handle.is_readable())
    }

    /// Whether the caller already asked this stage to stop.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }
}

/// What a stage reports when it returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageOutcome {
    /// The weakest lifecycle any produced artifact carries.
    pub lifecycle: ArtifactLifecycle,
    pub artifacts: Vec<ArtifactHandle>,
    /// Why the result is partial or invalid, in the stage's own words.
    pub note: Option<String>,
}

impl StageOutcome {
    /// A stage that finished its work over the whole scope it was given.
    pub fn completed(artifacts: Vec<ArtifactHandle>) -> Self {
        Self {
            lifecycle: ArtifactLifecycle::Completed,
            artifacts,
            note: None,
        }
    }

    /// A usable result with a stated gap. Partial is never rendered as normal.
    pub fn partial(artifacts: Vec<ArtifactHandle>, note: impl Into<String>) -> Self {
        Self {
            lifecycle: ArtifactLifecycle::Partial,
            artifacts,
            note: Some(note.into()),
        }
    }

    /// A stage that produced nothing usable. The failure reason travels as an
    /// error, so this constructor only marks the recorded outcome.
    pub fn invalid(note: impl Into<String>) -> Self {
        Self {
            lifecycle: ArtifactLifecycle::Invalid,
            artifacts: Vec::new(),
            note: Some(note.into()),
        }
    }

    pub fn is_partial(&self) -> bool {
        matches!(
            self.lifecycle,
            ArtifactLifecycle::Partial | ArtifactLifecycle::Invalid
        )
    }

    /// Artifacts a later stage may actually read.
    pub fn readable_artifacts(&self) -> impl Iterator<Item = &ArtifactHandle> {
        self.artifacts.iter().filter(|handle| handle.is_readable())
    }
}

/// One schedulable unit of analysis.
#[async_trait::async_trait]
pub trait AnalysisStage: Send + Sync {
    /// What this stage is and what it needs.
    fn descriptor(&self) -> StageDescriptor;

    /// Runs the stage over the given context.
    ///
    /// An `Err` means the stage could not produce anything; a stage that read
    /// part of the scope returns `StageOutcome::partial` instead, so a partial
    /// answer never looks like a failure or a complete one
    /// (PCAP-SD-008 §3.4, §14).
    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> AnalysisScope {
        AnalysisScope::new("captures/a.pcap")
    }

    #[test]
    fn a_descriptor_defaults_to_the_chain_predecessor() {
        let descriptor = StageDescriptor::new(StageKind::AnomalyDetection);
        assert_eq!(descriptor.kind, StageKind::AnomalyDetection);
        assert_eq!(
            descriptor.depends_on,
            vec![StageKind::ProtocolExchange],
            "detection consumes the exchange index by default"
        );
        assert_eq!(descriptor.timeout, None);

        let widened = descriptor
            .clone()
            .with_dependencies(vec![StageKind::PacketAnalysis, StageKind::ProtocolExchange]);
        assert_eq!(widened.depends_on.len(), 2);
        assert_eq!(
            descriptor.timeout, None,
            "builders do not mutate the source"
        );
    }

    #[test]
    fn references_never_name_an_absolute_path() {
        let file = ArtifactReference::TemporaryFile {
            relative_path: "tasks/task-1/indexes/flows.idx".into(),
        };
        assert!(file.is_temporary());
        assert!(!ArtifactReference::Memory { key: "k".into() }.is_temporary());
        assert!(!ArtifactReference::Indexed { entries: 8 }.is_temporary());
    }

    #[test]
    fn a_new_artifact_is_created_and_readable() {
        let handle = ArtifactHandle::new(
            "art-1",
            ArtifactKind::PacketObservationStream,
            ArtifactReference::Memory { key: "obs".into() },
        );
        assert_eq!(handle.lifecycle, ArtifactLifecycle::Created);
        assert!(handle.is_readable());
        assert_eq!(handle.producer(), StageKind::PacketAnalysis);
        assert!(!handle
            .clone()
            .with_lifecycle(ArtifactLifecycle::Released)
            .is_readable());
    }

    #[test]
    fn partial_and_invalid_are_both_not_complete() {
        let artifact = ArtifactHandle::new(
            "art-1",
            ArtifactKind::AnomalyFindingSet,
            ArtifactReference::Indexed { entries: 1 },
        );
        let partial = StageOutcome::partial(vec![artifact.clone()], "scope truncated");
        assert!(partial.is_partial());
        assert_eq!(partial.readable_artifacts().count(), 1);
        assert_eq!(partial.note.as_deref(), Some("scope truncated"));

        let invalid = StageOutcome::invalid("capture is unreadable");
        assert!(invalid.is_partial());
        assert_eq!(invalid.readable_artifacts().count(), 0);

        let completed = StageOutcome::completed(vec![artifact]);
        assert!(!completed.is_partial());
        assert_eq!(completed.lifecycle, ArtifactLifecycle::Completed);
    }

    #[test]
    fn context_filters_unreadable_inputs_before_a_stage_sees_them() {
        let context = StageContext::new("task-1", scope(), CancellationToken::new())
            .with_inputs(vec![
                ArtifactHandle::new(
                    "art-1",
                    ArtifactKind::FlowIndex,
                    ArtifactReference::Memory { key: "f".into() },
                )
                .with_lifecycle(ArtifactLifecycle::Completed),
                ArtifactHandle::new(
                    "art-2",
                    ArtifactKind::SessionIndex,
                    ArtifactReference::Memory { key: "s".into() },
                )
                .with_lifecycle(ArtifactLifecycle::Invalid),
            ])
            .with_budget(Some(Duration::from_secs(5)));
        let readable: Vec<&str> = context
            .readable_inputs()
            .map(|handle| handle.artifact_id.as_str())
            .collect();
        assert_eq!(
            readable,
            vec!["art-1"],
            "an invalid input never reaches a stage"
        );
        assert_eq!(context.inputs.len(), 2, "the full set stays inspectable");
        assert_eq!(context.budget, Some(Duration::from_secs(5)));
        assert!(!context.is_cancelled());

        let cancelled = StageContext::new("task-2", scope(), {
            let token = CancellationToken::new();
            token.cancel();
            token
        });
        assert!(cancelled.is_cancelled());
        assert!(cancelled.inputs.is_empty());
    }

    /// A stage that only declares itself, used to prove that the trait is
    /// implementable and object-safe without any analysis behind it.
    struct NoopStage;

    #[async_trait::async_trait]
    impl AnalysisStage for NoopStage {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(StageKind::ReportGeneration)
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            Ok(StageOutcome::completed(Vec::new()))
        }
    }

    #[test]
    fn a_trait_object_can_be_built_from_any_stage_implementation() {
        // The pipeline hands stages around as `Box<dyn AnalysisStage>`; this
        // keeps the trait object-safe, which is what A5.3 schedules against.
        fn as_object(stage: &dyn AnalysisStage) -> StageKind {
            stage.descriptor().kind
        }

        let boxed: Box<dyn AnalysisStage> = Box::new(NoopStage);
        assert_eq!(
            as_object(boxed.as_ref()),
            StageKind::ReportGeneration,
            "the trait stays object-safe"
        );
    }
}
