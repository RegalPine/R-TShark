//! The execution plan: what a run schedules, in what order, with what
//! deadline and which artifact contract (PCAP-PLAN-001 A5.2, PCAP-SD-008 §7).
//!
//! A plan is the catalog's stage graph bound to real implementations: the
//! registry answers who runs each stage, the catalog orders the target's
//! transitive closure, and the builder checks the contract between them —
//! every required input is produced inside the plan, of the kind the
//! consumer expects, and every stage carries a deadline (§12) — all before
//! anything runs.
use crate::execution::artifacts::keys;
use crate::execution::pipeline::{CatalogError, StageCatalog};
use crate::execution::stages::StageRegistry;
use pcap_domain::{AnalysisScope, ArtifactKind, StageKind};
use pcap_ports::ArtifactInput;
use std::fmt;
use std::time::Duration;

/// Why a client's targets cannot become an executable plan.
///
/// The wording stays in the vocabulary clients already see; the application
/// layer carries no error derive of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// A plan has to name at least the stage the client asked for.
    EmptyTargets,
    /// A target no registered stage implements.
    Unregistered { stage: StageKind },
    /// A required input names a producer the plan never contains.
    MissingProducer {
        consumer: StageKind,
        producer: StageKind,
    },
    /// A consumer expects an artifact kind its producer never files.
    ContractMismatch {
        consumer: StageKind,
        key: String,
        producer: StageKind,
        expected: ArtifactKind,
        produced: Vec<ArtifactKind>,
    },
    /// A stage would run without a deadline (§12: every stage carries one).
    MissingTimeout { stage: StageKind },
    /// The plan has to name the capture it runs over.
    EmptyScope,
    /// The catalog refused the stage set itself — unreachable for a
    /// transitive closure, but never silently dropped.
    Catalog(CatalogError),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTargets => {
                write!(f, "an execution plan has to name at least one target stage")
            }
            Self::Unregistered { stage } => write!(f, "stage {stage} has no implementation"),
            Self::MissingProducer { consumer, producer } => write!(
                f,
                "stage {consumer} needs an artifact from {producer}, which the plan does not contain"
            ),
            Self::ContractMismatch {
                consumer,
                key,
                producer,
                expected,
                produced,
            } => write!(
                f,
                "stage {consumer} expects {} under {:?} from {producer}, which produces {}",
                expected,
                key,
                join_kinds(produced)
            ),
            Self::MissingTimeout { stage } => {
                write!(f, "stage {stage} would run without a deadline")
            }
            Self::EmptyScope => write!(f, "an execution plan must name a capture"),
            Self::Catalog(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PlanError {}

fn join_kinds(kinds: &[ArtifactKind]) -> String {
    let names: Vec<String> = kinds.iter().map(|kind| kind.to_string()).collect();
    names.join(", ")
}

/// One scheduled stage: its deadline and the artifact contract it was
/// validated against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageBinding {
    pub kind: StageKind,
    /// The stage's deadline (§12). Never absent: the builder fills the
    /// specification default for any stage whose descriptor states none.
    pub timeout: Option<Duration>,
    /// The artifact contract the stage was validated against (§10.3).
    pub inputs: Vec<ArtifactInput>,
}

/// The stages one run executes, bound to real implementations and validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionPlan {
    scope: AnalysisScope,
    bindings: Vec<StageBinding>,
}

impl ExecutionPlan {
    /// Binds the targets' transitive closure to registered stages and
    /// validates the whole plan before anything runs (A5.2).
    pub fn build(
        registry: &StageRegistry,
        catalog: &StageCatalog,
        scope: &AnalysisScope,
        targets: &[StageKind],
    ) -> Result<ExecutionPlan, PlanError> {
        if targets.is_empty() {
            return Err(PlanError::EmptyTargets);
        }
        for target in targets {
            if registry.get(*target).is_none() {
                return Err(PlanError::Unregistered { stage: *target });
            }
        }
        let plan = catalog
            .plan_for_targets(scope, targets)
            .map_err(|error| match error {
                CatalogError::UnknownStage { stage } => PlanError::Unregistered { stage },
                CatalogError::EmptyScope => PlanError::EmptyScope,
                other => PlanError::Catalog(other),
            })?;
        let mut bindings = Vec::with_capacity(plan.stages.len());
        for descriptor in plan.stages {
            let kind = descriptor.kind;
            let stage = registry
                .get(kind)
                .ok_or(PlanError::Unregistered { stage: kind })?;
            let timeout = descriptor
                .timeout
                .or(stage.descriptor().timeout)
                .or_else(|| default_stage_timeout(kind));
            bindings.push(StageBinding {
                kind,
                timeout,
                inputs: stage.inputs(),
            });
        }
        let plan = ExecutionPlan {
            scope: plan.scope,
            bindings,
        };
        plan.validate(registry)?;
        Ok(plan)
    }

    /// The scope the plan was built for, kept so a run can be re-read later.
    pub fn scope(&self) -> &AnalysisScope {
        &self.scope
    }

    /// The scheduled stages in ready order.
    pub fn bindings(&self) -> &[StageBinding] {
        &self.bindings
    }

    /// The binding of one stage of the plan.
    pub fn binding(&self, kind: StageKind) -> Option<&StageBinding> {
        self.bindings.iter().find(|binding| binding.kind == kind)
    }

    /// The stages in chain order, as callers read the plan's shape.
    pub fn stage_kinds(&self) -> Vec<StageKind> {
        self.bindings.iter().map(|binding| binding.kind).collect()
    }

    /// The consistency check every plan must pass before anything runs: every
    /// stage carries a deadline, and every required input is produced inside
    /// the plan, by the stage the binding names, of the kind the consumer
    /// expects (PCAP-SD-008 §7.3, §10.3, §12).
    pub(crate) fn validate(&self, registry: &StageRegistry) -> Result<(), PlanError> {
        for binding in &self.bindings {
            let Some(_) = binding.timeout else {
                return Err(PlanError::MissingTimeout {
                    stage: binding.kind,
                });
            };
            for input in &binding.inputs {
                // The run parameters are the plan builder's own filing, no
                // stage produces them (A5.2); their binding borrows a kind as
                // a placeholder and the contract check skips the producer.
                if input.key == keys::RUN_PARAMETERS {
                    continue;
                }
                if !input.required {
                    continue;
                }
                if !self
                    .bindings
                    .iter()
                    .any(|other| other.kind == input.producer)
                {
                    return Err(PlanError::MissingProducer {
                        consumer: binding.kind,
                        producer: input.producer,
                    });
                }
                let produced = registry
                    .get(input.producer)
                    .map(|stage| stage.produces())
                    .unwrap_or_default();
                if !produced.contains(&input.kind) {
                    return Err(PlanError::ContractMismatch {
                        consumer: binding.kind,
                        key: input.key.clone(),
                        producer: input.producer,
                        expected: input.kind,
                        produced,
                    });
                }
            }
        }
        Ok(())
    }
}

/// The specification default a stage runs under when neither the catalog nor
/// the implementation names a deadline (PCAP-SD-008 §12). The resource
/// budgets of A5.7 narrow these, never widen them.
fn default_stage_timeout(kind: StageKind) -> Option<Duration> {
    let seconds = match kind {
        StageKind::CaptureValidation => 30,
        StageKind::PacketAnalysis => 300,
        StageKind::FlowReconstruction => 120,
        StageKind::SessionReconstruction => 120,
        StageKind::ProtocolExchange => 120,
        StageKind::AnomalyDetection => 60,
        StageKind::Troubleshooting => 120,
        StageKind::TimelineBuilding => 60,
        StageKind::ReportGeneration => 30,
    };
    Some(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::stages::{
        AnomalyDetectionStage, CaptureValidationStage, FlowReconstructionStage,
        PacketAnalysisStage, ProtocolExchangeStage, ReportGenerationStage,
        SessionReconstructionStage, StageRegistry, TimelineBuildingStage, TroubleshootingStage,
    };
    use crate::report::ReportLimits;
    use crate::support::rule_set;
    use pcap_domain::ByteCount;
    use pcap_ports::{
        AnalysisError, AnalysisStage, DiagnosticLimits, DiagnosticPolicyProvider,
        HypothesisRuleProvider, StageContext, StageDescriptor, StageOutcome,
    };
    use std::sync::Arc;

    /// A metadata reader the plan never calls: building a plan reads only the
    /// declarations, never the analysis behind them.
    struct PresentReader;

    impl pcap_ports::CaptureMetadataReader for PresentReader {
        fn inspect(
            &self,
            _capture_path: &str,
        ) -> Result<pcap_ports::CaptureMetadata, AnalysisError> {
            Ok(pcap_ports::CaptureMetadata {
                file_name: "a.pcap".into(),
                file_size: ByteCount(100),
                format: pcap_domain::CaptureFormat::Pcap,
                content_hash: None,
            })
        }
    }

    /// An analyzer the plan never calls: the shared test fake stands in, and
    /// an empty record stream is exactly what a plan build reads of it —
    /// nothing.
    fn plan_never_runs_the_analysis() -> Arc<dyn pcap_ports::PacketAnalyzer> {
        Arc::new(crate::support::FakeAnalyzer::records(Vec::new()))
    }

    /// The nine real implementations under their specification bounds; their
    /// declared contract has to hold among themselves.
    fn standard_registry() -> StageRegistry {
        let rules: Arc<dyn HypothesisRuleProvider> =
            Arc::new(pcap_infrastructure::diagnosis::BuiltinHypothesisRules);
        let policy: Arc<dyn DiagnosticPolicyProvider> =
            Arc::new(pcap_infrastructure::diagnosis::WeightedScoringPolicy::with_spec_limits());
        let report_limits = ReportLimits {
            max_timeline_events: 1_000,
            max_observations: 100,
            max_anomalies: 100,
            max_findings: 100,
            max_evidence_references: 100,
        };
        let stages: Vec<Box<dyn AnalysisStage>> = vec![
            Box::new(CaptureValidationStage::new(Arc::new(PresentReader))),
            Box::new(PacketAnalysisStage::new(plan_never_runs_the_analysis())),
            Box::new(FlowReconstructionStage::new(Default::default())),
            Box::new(SessionReconstructionStage::new(Default::default())),
            Box::new(ProtocolExchangeStage::new(Default::default())),
            Box::new(AnomalyDetectionStage::new(rule_set())),
            Box::new(TroubleshootingStage::new(rules, policy)),
            Box::new(TimelineBuildingStage::new(DiagnosticLimits::spec())),
            Box::new(ReportGenerationStage::new(report_limits)),
        ];
        let mut registry = StageRegistry::empty();
        for stage in stages {
            registry.register_boxed(stage).expect("one stage each");
        }
        registry
    }

    fn scope() -> AnalysisScope {
        AnalysisScope::new("captures/a.pcap")
    }

    #[test]
    fn the_detection_target_plans_its_whole_closure() {
        let plan = ExecutionPlan::build(
            &standard_registry(),
            &StageCatalog::with_standard_stages(),
            &scope(),
            &[StageKind::AnomalyDetection],
        )
        .expect("the six-stage closure plans");
        assert_eq!(
            plan.stage_kinds(),
            vec![
                StageKind::CaptureValidation,
                StageKind::PacketAnalysis,
                StageKind::FlowReconstruction,
                StageKind::SessionReconstruction,
                StageKind::ProtocolExchange,
                StageKind::AnomalyDetection,
            ],
            "the closure feeds the target and nothing past it"
        );
        let detection = plan
            .binding(StageKind::AnomalyDetection)
            .expect("the target is bound");
        assert!(
            detection.timeout.is_some(),
            "every stage carries a deadline (§12)"
        );
        let required: Vec<&str> = detection
            .inputs
            .iter()
            .filter(|input| input.required)
            .map(|input| input.key.as_str())
            .collect();
        assert_eq!(
            required,
            vec![keys::RECORDS, keys::FLOWS, keys::RUN_PARAMETERS],
            "the contract the plan validated is the one the stage declared"
        );
    }

    #[test]
    fn a_report_target_plans_every_stage() {
        let plan = ExecutionPlan::build(
            &standard_registry(),
            &StageCatalog::with_standard_stages(),
            &scope(),
            &[StageKind::ReportGeneration],
        )
        .expect("the whole chain plans");
        assert_eq!(plan.stage_kinds(), StageKind::ALL.to_vec());
        assert_eq!(plan.scope(), &scope());
    }

    #[test]
    fn a_target_without_an_implementation_is_rejected() {
        let error = ExecutionPlan::build(
            &StageRegistry::empty(),
            &StageCatalog::with_standard_stages(),
            &scope(),
            &[StageKind::PacketAnalysis],
        )
        .expect_err("nothing is registered");
        assert_eq!(
            error,
            PlanError::Unregistered {
                stage: StageKind::PacketAnalysis
            }
        );
    }

    #[test]
    fn a_plan_has_to_name_a_target() {
        let error = ExecutionPlan::build(
            &standard_registry(),
            &StageCatalog::with_standard_stages(),
            &scope(),
            &[],
        )
        .expect_err("no targets");
        assert_eq!(error, PlanError::EmptyTargets);
    }

    /// Stages used to break the contract on purpose: `Taker` declares a
    /// required input its plan never produces, then one whose producer files
    /// another kind than the one the consumer expects.
    struct StubStage {
        kind: StageKind,
        produces: Vec<ArtifactKind>,
        inputs: Vec<ArtifactInput>,
    }

    #[async_trait::async_trait]
    impl AnalysisStage for StubStage {
        fn descriptor(&self) -> StageDescriptor {
            StageDescriptor::new(self.kind)
        }

        fn produces(&self) -> Vec<ArtifactKind> {
            self.produces.clone()
        }

        fn inputs(&self) -> Vec<ArtifactInput> {
            self.inputs.clone()
        }

        async fn execute(&self, _context: StageContext) -> Result<StageOutcome, AnalysisError> {
            Ok(StageOutcome::completed(Vec::new()))
        }
    }

    fn input(key: &str, kind: ArtifactKind, producer: StageKind) -> ArtifactInput {
        ArtifactInput {
            key: key.to_owned(),
            kind,
            producer,
            required: true,
        }
    }

    #[test]
    fn a_required_input_without_its_producer_is_rejected() {
        let mut registry = StageRegistry::empty();
        registry
            .register_boxed(Box::new(StubStage {
                kind: StageKind::Troubleshooting,
                produces: vec![ArtifactKind::DiagnosticResult],
                inputs: vec![input(
                    keys::SESSIONS,
                    ArtifactKind::SessionIndex,
                    StageKind::SessionReconstruction,
                )],
            }))
            .expect("the consumer registers");
        let mut catalog = StageCatalog::empty();
        catalog
            .register(
                StageDescriptor::new(StageKind::Troubleshooting).with_dependencies(Vec::new()),
            )
            .expect("the consumer plans");
        let error =
            ExecutionPlan::build(&registry, &catalog, &scope(), &[StageKind::Troubleshooting])
                .expect_err("the producer is absent from the plan");
        assert_eq!(
            error,
            PlanError::MissingProducer {
                consumer: StageKind::Troubleshooting,
                producer: StageKind::SessionReconstruction,
            }
        );
    }

    #[test]
    fn a_kind_the_producer_never_files_is_a_contract_mismatch() {
        let mut registry = StageRegistry::empty();
        registry
            .register_boxed(Box::new(StubStage {
                kind: StageKind::AnomalyDetection,
                produces: vec![ArtifactKind::AnomalyFindingSet],
                inputs: Vec::new(),
            }))
            .expect("the producer registers");
        registry
            .register_boxed(Box::new(StubStage {
                kind: StageKind::Troubleshooting,
                produces: vec![ArtifactKind::DiagnosticResult],
                inputs: vec![input(
                    keys::SESSIONS,
                    ArtifactKind::SessionIndex,
                    StageKind::AnomalyDetection,
                )],
            }))
            .expect("the consumer registers");
        let mut catalog = StageCatalog::empty();
        catalog
            .register(
                StageDescriptor::new(StageKind::Troubleshooting)
                    .with_dependencies(vec![StageKind::AnomalyDetection]),
            )
            .expect("the consumer plans");
        catalog
            .register(
                StageDescriptor::new(StageKind::AnomalyDetection).with_dependencies(Vec::new()),
            )
            .expect("the producer plans");
        let error =
            ExecutionPlan::build(&registry, &catalog, &scope(), &[StageKind::Troubleshooting])
                .expect_err("the producer never files a session index");
        assert_eq!(
            error,
            PlanError::ContractMismatch {
                consumer: StageKind::Troubleshooting,
                key: keys::SESSIONS.to_owned(),
                producer: StageKind::AnomalyDetection,
                expected: ArtifactKind::SessionIndex,
                produced: vec![ArtifactKind::AnomalyFindingSet],
            }
        );
    }

    #[test]
    fn a_stage_without_a_deadline_never_reaches_a_run() {
        // The builder always fills the default, so the check itself is proven
        // against a plan whose binding was constructed without one.
        let plan = ExecutionPlan {
            scope: scope(),
            bindings: vec![StageBinding {
                kind: StageKind::CaptureValidation,
                timeout: None,
                inputs: Vec::new(),
            }],
        };
        assert_eq!(
            plan.validate(&standard_registry())
                .expect_err("no deadline, no run"),
            PlanError::MissingTimeout {
                stage: StageKind::CaptureValidation
            }
        );
    }

    #[test]
    fn an_empty_scope_is_refused() {
        let error = ExecutionPlan::build(
            &standard_registry(),
            &StageCatalog::with_standard_stages(),
            &AnalysisScope::new("   "),
            &[StageKind::PacketAnalysis],
        )
        .expect_err("a plan has to name a capture");
        assert_eq!(error, PlanError::EmptyScope);
    }

    #[test]
    fn errors_explain_themselves() {
        assert_eq!(
            PlanError::MissingProducer {
                consumer: StageKind::Troubleshooting,
                producer: StageKind::SessionReconstruction,
            }
            .to_string(),
            "stage STG-007 TROUBLESHOOTING needs an artifact from \
             STG-004 SESSION_RECONSTRUCTION, which the plan does not contain"
        );
        assert_eq!(
            PlanError::MissingTimeout {
                stage: StageKind::PacketAnalysis
            }
            .to_string(),
            "stage STG-002 PACKET_ANALYSIS would run without a deadline"
        );
    }
}
