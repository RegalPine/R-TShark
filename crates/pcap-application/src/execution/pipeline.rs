//! The stage catalog an execution plan is validated against.
//!
//! A catalog answers one question before any stage runs: is the set of stages
//! registered here a graph that can actually be executed (PCAP-SD-008 §7.3)?
//! Only that check lives here in A0. The scheduler, the parallel layer and the
//! scope-driven pruning that decide what runs when arrive with
//! PCAP-PLAN-001 A5.3, which replaces this module's caller, not its vocabulary;
//! phases A3 and A4 each register one stage against the same catalog so no
//! second execution path appears on the way.
use pcap_domain::{AnalysisScope, StageKind};
use pcap_ports::StageDescriptor;
use std::collections::BTreeMap;
use std::fmt;

/// Why a set of registered stages cannot form a plan.
///
/// The application layer carries no error derive of its own, so the wording is
/// written out here and stays in the port vocabulary clients already see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogError {
    /// A stage nothing here describes was asked about.
    UnknownStage { stage: StageKind },
    /// The same stage was described twice, so one run would have two truths.
    DuplicateStage { stage: StageKind },
    /// A stage consumes its own output.
    SelfDependency { stage: StageKind },
    /// A stage names a dependency nothing here produces.
    MissingDependency { stage: StageKind, needs: StageKind },
    /// Dependencies form a cycle, so no stage can start.
    Cycle { stages: Vec<StageKind> },
    /// A plan has to name the capture it runs over.
    EmptyScope,
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownStage { stage } => write!(f, "stage {stage} is not registered"),
            Self::DuplicateStage { stage } => write!(f, "stage {stage} is registered twice"),
            Self::SelfDependency { stage } => write!(f, "stage {stage} depends on itself"),
            Self::MissingDependency { stage, needs } => {
                write!(
                    f,
                    "stage {stage} depends on {needs}, which is not registered"
                )
            }
            Self::Cycle { stages } => {
                write!(f, "dependency cycle between {}", join_names(stages))
            }
            Self::EmptyScope => write!(f, "an execution plan must name a capture"),
        }
    }
}

impl std::error::Error for CatalogError {}

fn join_names(stages: &[StageKind]) -> String {
    let names: Vec<String> = stages.iter().map(|stage| stage.to_string()).collect();
    names.join(", ")
}

/// The ordered stages one run executes, and the artifacts each one owes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePlan {
    /// The scope this plan was built for, kept so a plan can be re-read later.
    pub scope: AnalysisScope,
    /// Stages in a ready order: every stage appears after all of its
    /// dependencies. Ties break on the specification chain position, so two
    /// builds of the same catalog produce the same plan.
    pub stages: Vec<StageDescriptor>,
}

impl StagePlan {
    /// The stages that may run once everything before them has completed.
    ///
    /// A0 states the sequence only. Choosing among several ready stages is the
    /// scheduler's job and belongs to PCAP-PLAN-001 A5.3.
    pub fn ready_first(&self) -> Option<StageKind> {
        self.stages.first().map(|descriptor| descriptor.kind)
    }

    pub fn contains(&self, kind: StageKind) -> bool {
        self.stages.iter().any(|descriptor| descriptor.kind == kind)
    }

    /// Position of a stage inside the plan.
    pub fn position(&self, kind: StageKind) -> Option<usize> {
        self.stages
            .iter()
            .position(|descriptor| descriptor.kind == kind)
    }
}

/// The stages a run may use, keyed by the stable stage name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageCatalog {
    descriptors: BTreeMap<u8, StageDescriptor>,
}

impl StageCatalog {
    /// A catalog that knows nothing; every stage has to be registered.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The nine MVP stages of PCAP-SD-008 §6.1, declared but not implemented.
    ///
    /// Registering the chain here costs no analysis code: a descriptor states
    /// what a stage needs, and nothing in A0 runs one.
    pub fn with_standard_stages() -> Self {
        let mut catalog = Self::empty();
        for kind in StageKind::ALL.iter().copied() {
            // Descriptors of a fresh catalog cannot conflict, so the error is
            // unreachable; `expect` keeps the loop honest rather than silent.
            catalog
                .register(StageDescriptor::new(kind))
                .expect("the standard chain is consistent");
        }
        catalog
    }

    /// Adds one stage description.
    pub fn register(&mut self, descriptor: StageDescriptor) -> Result<(), CatalogError> {
        if descriptor.depends_on.contains(&descriptor.kind) {
            return Err(CatalogError::SelfDependency {
                stage: descriptor.kind,
            });
        }
        let slot = descriptor.kind.order();
        if self.descriptors.contains_key(&slot) {
            return Err(CatalogError::DuplicateStage {
                stage: descriptor.kind,
            });
        }
        self.descriptors.insert(slot, descriptor);
        Ok(())
    }

    pub fn get(&self, kind: StageKind) -> Option<&StageDescriptor> {
        self.descriptors
            .get(&kind.order())
            .filter(|descriptor| descriptor.kind == kind)
    }

    /// Registered stages in chain order.
    pub fn stages(&self) -> impl Iterator<Item = &StageDescriptor> {
        self.descriptors.values()
    }

    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// Builds the plan for the full registered chain (PCAP-SD-008 §6.1).
    ///
    /// For the subset a client's targets imply, see [`StageCatalog::plan_for_targets`].
    pub fn plan_for(&self, scope: &AnalysisScope) -> Result<StagePlan, CatalogError> {
        if scope.capture_id.trim().is_empty() {
            return Err(CatalogError::EmptyScope);
        }
        Ok(StagePlan {
            scope: scope.clone(),
            stages: self.stages_in_ready_order()?,
        })
    }

    /// Builds the plan for a client's targets: the targets and everything
    /// that transitively feeds them, nothing past them (PCAP-PLAN-001 A5.2's
    /// scope-driven pruning).
    ///
    /// The kept set is a closed subgraph — every dependency of a kept stage
    /// is kept too — so the same ready order the full plan uses holds here.
    pub fn plan_for_targets(
        &self,
        scope: &AnalysisScope,
        targets: &[StageKind],
    ) -> Result<StagePlan, CatalogError> {
        if scope.capture_id.trim().is_empty() {
            return Err(CatalogError::EmptyScope);
        }
        for target in targets {
            if self.get(*target).is_none() {
                return Err(CatalogError::UnknownStage { stage: *target });
            }
        }
        let mut wanted: Vec<StageKind> = Vec::new();
        for target in targets {
            wanted.push(*target);
            wanted.extend(self.transitive_dependencies(*target)?);
        }
        wanted.sort_by_key(|kind| kind.order());
        wanted.dedup();
        let stages: Vec<StageDescriptor> = wanted
            .iter()
            .filter_map(|kind| self.get(*kind).cloned())
            .collect();
        Ok(StagePlan {
            scope: scope.clone(),
            stages: self.order_ready(stages)?,
        })
    }

    /// The stages that transitively feed the given one, itself excluded.
    pub fn transitive_dependencies(&self, kind: StageKind) -> Result<Vec<StageKind>, CatalogError> {
        let mut found: Vec<StageKind> = Vec::new();
        let mut queue: Vec<StageKind> = self.direct_dependencies(kind)?;
        while let Some(current) = queue.pop() {
            if found.contains(&current) {
                continue;
            }
            found.push(current);
            queue.extend(self.direct_dependencies(current)?);
        }
        found.sort_by_key(|stage| stage.order());
        Ok(found)
    }

    fn direct_dependencies(&self, kind: StageKind) -> Result<Vec<StageKind>, CatalogError> {
        let descriptor = self
            .get(kind)
            .ok_or(CatalogError::UnknownStage { stage: kind })?;
        Ok(descriptor.depends_on.clone())
    }

    /// Orders the registered stages so that every stage follows its
    /// dependencies, rejecting graphs that cannot be ordered.
    fn stages_in_ready_order(&self) -> Result<Vec<StageDescriptor>, CatalogError> {
        let all: Vec<StageDescriptor> = self.descriptors.values().cloned().collect();
        self.order_ready(all)
    }

    /// Orders the wanted subset so that every stage follows its dependencies
    /// within the subset, rejecting graphs that cannot be ordered.
    fn order_ready(
        &self,
        wanted: Vec<StageDescriptor>,
    ) -> Result<Vec<StageDescriptor>, CatalogError> {
        // PCAP-SD-008 §7.3: a plan is only valid when every input of every
        // stage is produced by a stage the same plan contains.
        for descriptor in &wanted {
            for need in &descriptor.depends_on {
                if !wanted.iter().any(|candidate| candidate.kind == *need) {
                    return Err(CatalogError::MissingDependency {
                        stage: descriptor.kind,
                        needs: *need,
                    });
                }
            }
        }

        // `pending` is held in chain order, so the first stage whose
        // dependencies are all emitted is the one that runs next.
        let mut pending: Vec<StageDescriptor> = wanted;
        let mut ordered: Vec<StageKind> = Vec::with_capacity(pending.len());
        let mut ready: Vec<StageDescriptor> = Vec::with_capacity(pending.len());

        while !pending.is_empty() {
            let Some(index) = pending.iter().position(|descriptor| {
                descriptor
                    .depends_on
                    .iter()
                    .all(|need| ordered.contains(need))
            }) else {
                let stages: Vec<StageKind> =
                    pending.iter().map(|descriptor| descriptor.kind).collect();
                return Err(CatalogError::Cycle { stages });
            };
            let descriptor = pending.remove(index);
            ordered.push(descriptor.kind);
            ready.push(descriptor);
        }
        Ok(ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> AnalysisScope {
        AnalysisScope::new("captures/a.pcap")
    }

    #[test]
    fn the_standard_plan_runs_validation_first_and_report_last() {
        let catalog = StageCatalog::with_standard_stages();
        assert_eq!(catalog.len(), 9);
        let plan = catalog.plan_for(&scope()).expect("plan");
        assert_eq!(plan.stages.len(), 9);
        assert_eq!(plan.ready_first(), Some(StageKind::CaptureValidation));
        assert_eq!(plan.position(StageKind::ReportGeneration), Some(8));
        assert!(plan.contains(StageKind::AnomalyDetection));
        assert_eq!(plan.scope, scope());
    }

    #[test]
    fn a_plan_is_stable_across_builds() {
        let mut left = StageCatalog::empty();
        let mut right = StageCatalog::empty();
        for kind in StageKind::ALL.iter().copied() {
            left.register(StageDescriptor::new(kind)).expect("left");
        }
        // Registration order must not change the plan.
        for kind in StageKind::ALL.iter().rev().copied() {
            right.register(StageDescriptor::new(kind)).expect("right");
        }
        let left = left.plan_for(&scope()).expect("left plan");
        let right = right.plan_for(&scope()).expect("right plan");
        assert_eq!(left.stages, right.stages, "the plan is deterministic");
        assert_eq!(
            left.stages.iter().map(|d| d.kind).collect::<Vec<_>>(),
            StageKind::ALL.to_vec()
        );
    }

    #[test]
    fn a_missing_dependency_is_rejected() {
        let mut catalog = StageCatalog::empty();
        catalog
            .register(StageDescriptor::new(StageKind::PacketAnalysis))
            .expect("packet analysis registers");
        let error = catalog
            .plan_for(&scope())
            .expect_err("capture validation is absent");
        assert_eq!(
            error,
            CatalogError::MissingDependency {
                stage: StageKind::PacketAnalysis,
                needs: StageKind::CaptureValidation,
            }
        );
    }

    #[test]
    fn detection_depends_on_packet_analysis_transitively() {
        let catalog = StageCatalog::with_standard_stages();
        let feeds = catalog
            .transitive_dependencies(StageKind::AnomalyDetection)
            .expect("the chain is complete");
        assert!(feeds.contains(&StageKind::PacketAnalysis));
        assert!(feeds.contains(&StageKind::ProtocolExchange));
        assert!(
            !feeds.contains(&StageKind::AnomalyDetection),
            "never itself"
        );
        assert!(!feeds.contains(&StageKind::ReportGeneration));
        assert_eq!(
            feeds.first().copied(),
            Some(StageKind::CaptureValidation),
            "the transitive set is in chain order"
        );
        assert_eq!(
            catalog.transitive_dependencies(StageKind::CaptureValidation),
            Ok(Vec::new()),
            "the first stage is fed by nothing"
        );
        assert_eq!(
            StageCatalog::empty().transitive_dependencies(StageKind::PacketAnalysis),
            Err(CatalogError::UnknownStage {
                stage: StageKind::PacketAnalysis,
            })
        );
    }

    #[test]
    fn a_stage_cannot_consume_its_own_output() {
        let mut catalog = StageCatalog::empty();
        let error = catalog
            .register(
                StageDescriptor::new(StageKind::FlowReconstruction)
                    .with_dependencies(vec![StageKind::FlowReconstruction]),
            )
            .expect_err("self dependency is illegal");
        assert_eq!(
            error,
            CatalogError::SelfDependency {
                stage: StageKind::FlowReconstruction,
            }
        );
        assert!(catalog.is_empty(), "a rejected stage is not half stored");
    }

    #[test]
    fn a_stage_cannot_be_described_twice() {
        let mut catalog = StageCatalog::empty();
        catalog
            .register(StageDescriptor::new(StageKind::CaptureValidation))
            .expect("first");
        assert_eq!(
            catalog
                .register(StageDescriptor::new(StageKind::CaptureValidation))
                .expect_err("second"),
            CatalogError::DuplicateStage {
                stage: StageKind::CaptureValidation,
            }
        );
    }

    #[test]
    fn a_cycle_never_produces_a_plan() {
        // Two stages that depend on each other share a chain position, so the
        // catalog is keyed by name and the cycle has to be caught while the
        // remaining pair is being ordered.
        let mut catalog = StageCatalog::empty();
        catalog
            .register(StageDescriptor::new(StageKind::CaptureValidation))
            .expect("capture validation");
        catalog
            .register(
                StageDescriptor::new(StageKind::FlowReconstruction)
                    .with_dependencies(vec![StageKind::TimelineBuilding]),
            )
            .expect("flow reconstruction");
        catalog
            .register(
                StageDescriptor::new(StageKind::TimelineBuilding)
                    .with_dependencies(vec![StageKind::FlowReconstruction]),
            )
            .expect("timeline building");
        let error = catalog.plan_for(&scope()).expect_err("no stage can start");
        assert!(matches!(error, CatalogError::Cycle { .. }), "{error}");
    }

    #[test]
    fn a_plan_has_to_name_a_capture() {
        let catalog = StageCatalog::with_standard_stages();
        assert_eq!(
            catalog
                .plan_for(&AnalysisScope::new("   "))
                .expect_err("an empty capture cannot be planned"),
            CatalogError::EmptyScope
        );
    }

    #[test]
    fn a_target_plan_keeps_only_the_closure() {
        let catalog = StageCatalog::with_standard_stages();
        let plan = catalog
            .plan_for_targets(&scope(), &[StageKind::AnomalyDetection])
            .expect("the six-stage closure plans");
        assert_eq!(plan.stages.len(), 6);
        assert_eq!(plan.ready_first(), Some(StageKind::CaptureValidation));
        assert!(plan.contains(StageKind::ProtocolExchange));
        assert!(
            !plan.contains(StageKind::Troubleshooting),
            "nothing past the target runs"
        );
        assert!(!plan.contains(StageKind::ReportGeneration));
    }

    #[test]
    fn several_targets_plan_their_union() {
        let catalog = StageCatalog::with_standard_stages();
        let plan = catalog
            .plan_for_targets(
                &scope(),
                &[
                    StageKind::SessionReconstruction,
                    StageKind::AnomalyDetection,
                ],
            )
            .expect("the union plans");
        assert_eq!(plan.stages.len(), 6, "the wider closure covers the pair");
        assert!(plan.contains(StageKind::SessionReconstruction));
        assert!(plan.contains(StageKind::AnomalyDetection));
    }

    #[test]
    fn the_report_target_plans_every_stage() {
        let catalog = StageCatalog::with_standard_stages();
        let plan = catalog
            .plan_for_targets(&scope(), &[StageKind::ReportGeneration])
            .expect("the whole chain plans");
        assert_eq!(
            plan.stages.iter().map(|d| d.kind).collect::<Vec<_>>(),
            StageKind::ALL.to_vec()
        );
    }

    #[test]
    fn an_unknown_target_is_refused_before_anything_is_planned() {
        let catalog = StageCatalog::empty();
        assert_eq!(
            catalog
                .plan_for_targets(&scope(), &[StageKind::AnomalyDetection])
                .expect_err("an empty catalog plans nothing"),
            CatalogError::UnknownStage {
                stage: StageKind::AnomalyDetection
            }
        );
    }

    #[test]
    fn errors_explain_themselves() {
        assert_eq!(
            CatalogError::EmptyScope.to_string(),
            "an execution plan must name a capture"
        );
        assert_eq!(
            CatalogError::MissingDependency {
                stage: StageKind::PacketAnalysis,
                needs: StageKind::CaptureValidation,
            }
            .to_string(),
            "stage STG-002 PACKET_ANALYSIS depends on STG-001 CAPTURE_VALIDATION, \
             which is not registered"
        );
    }
}
