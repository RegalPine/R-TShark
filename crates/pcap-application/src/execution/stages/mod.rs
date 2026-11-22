//! The nine MVP stages and the registry that holds them
//! (PCAP-PLAN-001 A5.1, PCAP-SD-008 §6.1, §10).
//!
//! Each stage wraps exactly one existing service: it reads what earlier
//! stages filed under the run workspace, runs the same judgement the task
//! bodies used to assemble inline, and files its own outcome under the key
//! its artifact kind owns (DR-021: in-memory references, no copied
//! datasets). The registry maps a stage kind to its implementation, so a
//! plan builder can answer "who runs STG-003" without knowing any
//! constructor. Nothing here schedules; that is A5.3.
pub mod anomaly_detection;
pub mod capture_validation;
pub mod flow_reconstruction;
pub mod packet_analysis;
pub mod protocol_exchange;
pub mod report_generation;
pub mod session_reconstruction;
pub mod timeline_building;
pub mod troubleshooting;

use crate::execution::artifacts::keys;
use pcap_domain::{AnalysisResult, ArtifactKind, StageKind};
use pcap_ports::{
    AnalysisStage, ArtifactHandle, ArtifactInput, ArtifactReference, StageContext, StageOutcome,
};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

pub use anomaly_detection::AnomalyDetectionStage;
pub use capture_validation::CaptureValidationStage;
pub use flow_reconstruction::FlowReconstructionStage;
pub use packet_analysis::PacketAnalysisStage;
pub use protocol_exchange::ProtocolExchangeStage;
pub use report_generation::ReportGenerationStage;
pub use session_reconstruction::SessionReconstructionStage;
pub use timeline_building::TimelineBuildingStage;
pub use troubleshooting::TroubleshootingStage;

/// The memory handle a stage files its outcome under (DR-021): the run and
/// the workspace key name the artifact, and the reference points into the
/// same workspace every later stage reads — never a copied dataset.
pub fn memory_handle(context: &StageContext, key: &str, kind: ArtifactKind) -> ArtifactHandle {
    ArtifactHandle::new(
        format!("{}/{}", context.task_id, key),
        kind,
        ArtifactReference::Memory {
            key: key.to_owned(),
        },
    )
}

/// The run-parameters binding stages that read a client choice declare
/// (A5.2). The parameters are no artifact — the plan builder files them
/// before the first stage runs — so the binding borrows the capture kind as
/// a placeholder and the plan's contract check skips this key instead of
/// demanding a producer.
pub(crate) fn run_parameters_input() -> ArtifactInput {
    ArtifactInput {
        key: keys::RUN_PARAMETERS.to_owned(),
        kind: ArtifactKind::CaptureMetadata,
        producer: StageKind::CaptureValidation,
        required: true,
    }
}

/// The honest coverage a stage states for an artifact built over a reading
/// (PCAP-SD-008 §3.4, §14): a truncated reading or a failed decode is a
/// stated gap on the outcome, never a silent complete answer. `extra_note`
/// names anything the counters alone cannot say.
pub fn coverage_outcome(
    handles: Vec<ArtifactHandle>,
    result: &AnalysisResult,
    extra_note: Option<&str>,
) -> StageOutcome {
    if result.termination_reason.implies_partial() || result.records_failed.get() > 0 {
        let mut note = format!(
            "the reading ended in {} after {} records ({} failed to decode)",
            result.termination_reason.as_str(),
            result.records_processed.get(),
            result.records_failed.get(),
        );
        if let Some(extra) = extra_note {
            note.push_str("; ");
            note.push_str(extra);
        }
        StageOutcome::partial(handles, note)
    } else {
        StageOutcome::completed(handles)
    }
}

/// Why a set of stages cannot serve as a registry (§6.1: nine stages, one
/// implementation each).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The same stage was implemented twice, so one run would have two truths.
    Duplicate { stage: StageKind },
    /// A stage of the MVP vocabulary has no implementation here.
    Missing { stage: StageKind },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate { stage } => write!(f, "stage {stage} is implemented twice"),
            Self::Missing { stage } => write!(f, "stage {stage} has no implementation"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// The implementations a run schedules against (PCAP-SD-008 §6.1), keyed by
/// the stable stage order. One implementation answers every task, so the
/// scheduler hands out clones of the `Arc` and a stage stays stateless
/// between runs.
#[derive(Default)]
pub struct StageRegistry {
    stages: BTreeMap<u8, Arc<dyn AnalysisStage>>,
}

impl StageRegistry {
    /// A registry that knows nothing; every stage has to be registered.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Adds one stage implementation.
    pub fn register(&mut self, stage: Arc<dyn AnalysisStage>) -> Result<(), RegistryError> {
        let kind = stage.descriptor().kind;
        let slot = kind.order();
        if self.stages.contains_key(&slot) {
            return Err(RegistryError::Duplicate { stage: kind });
        }
        self.stages.insert(slot, stage);
        Ok(())
    }

    /// Adds one boxed stage; the registry owns it from here.
    pub fn register_boxed(&mut self, stage: Box<dyn AnalysisStage>) -> Result<(), RegistryError> {
        self.register(Arc::from(stage))
    }

    /// The implementation a plan binding or the scheduler runs.
    pub fn get(&self, kind: StageKind) -> Option<Arc<dyn AnalysisStage>> {
        let stage = self.stages.get(&kind.order())?;
        (stage.descriptor().kind == kind).then(|| Arc::clone(stage))
    }

    /// Registered implementations in chain order.
    pub fn stages(&self) -> impl Iterator<Item = Arc<dyn AnalysisStage>> + '_ {
        self.stages.values().map(Arc::clone)
    }

    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
    }

    pub fn len(&self) -> usize {
        self.stages.len()
    }

    /// The MVP check (A5.2): every stage of the nine-stage vocabulary has an
    /// implementation here, so any target a client names can be planned.
    pub fn validate(&self) -> Result<(), RegistryError> {
        for kind in StageKind::ALL.iter().copied() {
            if self.get(kind).is_none() {
                return Err(RegistryError::Missing { stage: kind });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::AnalysisScope;
    use pcap_ports::AnalysisError;
    use tokio_util::sync::CancellationToken;

    /// A stage that only declares itself; the registry checks the vocabulary,
    /// not the analysis behind it.
    struct StubStage(StageKind);

    #[async_trait::async_trait]
    impl AnalysisStage for StubStage {
        fn descriptor(&self) -> pcap_ports::StageDescriptor {
            pcap_ports::StageDescriptor::new(self.0)
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            Vec::new()
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            Vec::new()
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            Ok(StageOutcome::completed(Vec::new()))
        }
    }

    fn registry_of_all() -> StageRegistry {
        let mut registry = StageRegistry::empty();
        for kind in StageKind::ALL.iter().copied() {
            registry
                .register_boxed(Box::new(StubStage(kind)))
                .expect("each stage registers once");
        }
        registry
    }

    #[test]
    fn the_registry_validates_the_full_vocabulary() {
        let registry = registry_of_all();
        registry.validate().expect("all nine stages are in");
        assert_eq!(registry.len(), StageKind::ALL.len());
        let packet_analysis = registry
            .get(StageKind::PacketAnalysis)
            .expect("the stage is registered");
        assert_eq!(packet_analysis.descriptor().kind, StageKind::PacketAnalysis);
        assert_eq!(
            registry
                .stages()
                .map(|stage| stage.descriptor().kind)
                .collect::<Vec<_>>(),
            StageKind::ALL.to_vec(),
            "the registry walks the chain in order"
        );
    }

    #[test]
    fn a_missing_stage_is_reported_by_name() {
        let mut registry = StageRegistry::empty();
        for kind in StageKind::ALL.iter().copied().take(5) {
            registry
                .register_boxed(Box::new(StubStage(kind)))
                .expect("registers");
        }
        assert_eq!(
            registry.validate().expect_err("the chain is incomplete"),
            RegistryError::Missing {
                stage: StageKind::AnomalyDetection
            },
            "the sixth stage of the chain is the first absence"
        );
    }

    #[test]
    fn a_stage_cannot_be_implemented_twice() {
        let mut registry = registry_of_all();
        assert_eq!(
            registry
                .register_boxed(Box::new(StubStage(StageKind::PacketAnalysis)))
                .expect_err("the stage is already in"),
            RegistryError::Duplicate {
                stage: StageKind::PacketAnalysis
            }
        );
    }

    #[test]
    fn a_memory_handle_names_the_run_and_the_workspace_key() {
        let context = StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        );
        let handle = memory_handle(&context, keys::REPORT, ArtifactKind::TroubleshootingReport);
        assert_eq!(handle.artifact_id, "task-0001/report");
        assert_eq!(handle.kind, ArtifactKind::TroubleshootingReport);
        assert_eq!(handle.producer(), StageKind::ReportGeneration);
        assert!(handle.is_readable(), "a fresh artifact reads");
        let reference = handle.reference;
        assert!(
            matches!(reference, ArtifactReference::Memory { ref key } if key == keys::REPORT),
            "DR-021: the reference points into the workspace"
        );
    }

    #[test]
    fn coverage_states_a_truncated_reading_as_a_gap() {
        let handle = memory_handle(
            &StageContext::new(
                "task-0001",
                AnalysisScope::new("captures/a.pcap"),
                CancellationToken::new(),
            ),
            keys::RECORDS,
            ArtifactKind::PacketObservationStream,
        );
        let exhausted = AnalysisResult::new(
            AnalysisScope::new("captures/a.pcap"),
            pcap_domain::PacketCount(64),
            pcap_domain::PacketCount(0),
            pcap_domain::TerminationReason::Exhausted,
        );
        let outcome = coverage_outcome(vec![handle.clone()], &exhausted, None);
        assert!(!outcome.is_partial(), "a full reading is complete");

        let truncated = AnalysisResult::new(
            AnalysisScope::new("captures/a.pcap"),
            pcap_domain::PacketCount(64),
            pcap_domain::PacketCount(0),
            pcap_domain::TerminationReason::TimedOut,
        );
        let outcome = coverage_outcome(vec![handle.clone()], &truncated, Some("an extra word"));
        assert!(outcome.is_partial());
        let note = outcome.note.expect("the gap is stated");
        assert!(
            note.contains("timed_out") && note.contains("64 records"),
            "{note}"
        );
        assert!(note.ends_with("an extra word"), "{note}");

        let broken = AnalysisResult::new(
            AnalysisScope::new("captures/a.pcap"),
            pcap_domain::PacketCount(64),
            pcap_domain::PacketCount(2),
            pcap_domain::TerminationReason::Exhausted,
        );
        let outcome = coverage_outcome(vec![handle], &broken, None);
        assert!(outcome.is_partial(), "failed decodes are never silent");
        assert!(outcome
            .note
            .expect("stated")
            .contains("(2 failed to decode)"));
    }
}
