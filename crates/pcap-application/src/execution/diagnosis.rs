//! The outcome of one diagnosis run (PCAP-SD-006 §13, PCAP-PLAN-001 A4.6).
//!
//! The domain [`DiagnosticResult`] carries the diagnosis's own claims; the
//! outcome wraps it with everything a consumer needs in one place: the fact
//! base the diagnosis ran on, the correlation clusters, the evidence
//! verdicts, the fault events, the citations it used, and the versions and
//! bounds it recorded for the determinism claim (§16.3).
use crate::diagnosis::{CorrelationCluster, EvidenceVerdict};
use crate::execution::registry::{TaskCompletion, TaskResult};
use pcap_domain::{
    DiagnosticContext, DiagnosticLimitation, DiagnosticResult, EvidenceId, EvidenceRef, FaultEvent,
    FaultFinding, FaultHypothesis, PacketCount, TaskProgress, TimelineEventId,
};
use pcap_ports::DiagnosticLimits;
use std::sync::Arc;

/// Everything one diagnosis run hands back (PCAP-SD-006 §13.1, §16.3).
#[derive(Clone, Debug, PartialEq)]
pub struct DiagnosisOutcome {
    /// The domain result: status, findings, hypotheses, ranking, coverage.
    pub result: DiagnosticResult,
    /// The fact base the diagnosis ran on (§5.1); self-contained per run.
    pub context: DiagnosticContext,
    /// The clusters the seven dimensions tied (A4.2).
    pub clusters: Vec<CorrelationCluster>,
    /// The hypotheses with their final lifecycle states (§4.4).
    pub hypotheses: Vec<FaultHypothesis>,
    /// The evidence verdict behind every hypothesis (§7, DR-019).
    pub verdicts: Vec<EvidenceVerdict>,
    /// The fault events the clusters resolved to (§4.2).
    pub fault_events: Vec<FaultEvent>,
    /// The findings the resolver formed (§4.6). The domain result carries
    /// them as well; they repeat here so one consumer reads one struct.
    pub findings: Vec<FaultFinding>,
    /// Timeline event references. The timeline engine (A4.7) fills the
    /// events themselves; a diagnosis run only reserves the slot its own
    /// claims would point into.
    pub timeline_refs: Vec<TimelineEventId>,
    /// What the diagnosis could not know (§9.3), structured.
    pub limitations: Vec<DiagnosticLimitation>,
    /// The evidence index the diagnosis cites (§16.1): every id its findings
    /// and hypotheses name resolves here.
    pub citations: Vec<(EvidenceId, EvidenceRef)>,
    /// The explanation a reader gets first (§3.2 L6).
    pub summary: String,
    /// The versions and bounds the run recorded for the determinism claim
    /// (§16.3).
    pub settings: DiagnosticSettings,
}

/// The versions and bounds one diagnosis ran under (PCAP-SD-006 §16.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticSettings {
    /// The generation rule set's version.
    pub rule_provider_version: String,
    /// The scoring policy's version.
    pub policy_version: String,
    /// The resource bounds the run executed under (§16.2).
    pub limits: DiagnosticLimits,
}

impl DiagnosisOutcome {
    /// What the task registry keeps for a finished diagnosis (R-07: the
    /// diagnosis is one Stage on the existing registry, not a second path).
    pub fn completion(&self) -> TaskCompletion {
        TaskCompletion {
            termination: self.context.capture_metadata.termination_reason,
            progress: TaskProgress::new(
                PacketCount(self.context.capture_metadata.records_total),
                PacketCount(self.context.capture_metadata.records_failed),
            ),
            result: Some(TaskResult::Diagnosis(Arc::new(self.clone()))),
        }
    }
}
