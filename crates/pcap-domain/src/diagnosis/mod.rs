//! Fault diagnosis: fault events, hypotheses, evidence verdicts, findings and
//! the diagnostic result (PCAP-SD-006 §4~§13, PCAP-REQ-006 §3~§9). The
//! vocabulary is the SD single-source word table; the REQ-006/REQ-007 naming
//! differences are presentation mappings in the contracts layer
//! (PCAP-PLAN-001 DR-018). The computation that fills these models arrives
//! with PCAP-PLAN-001 A4 batches 2~4.
pub mod confidence;
pub mod context;
pub mod fault_event;
pub mod finding;
pub mod hypothesis;
pub mod result;

pub use confidence::{ConfidenceLevel, ValidationStatus};
pub use context::{CaptureMetadata, DiagnosticContext, DiagnosticCoverage, DiagnosticId};
pub use fault_event::{
    CorrelationMethod, EventScope, FaultDomain, FaultEvent, FaultEventDraft, FaultEventId,
    FaultSymptomType,
};
pub use finding::{
    CategoryBasis, DiagnosticLimitation, DiagnosticLimitationKind, EvidenceCompleteness,
    FaultFinding, FaultFindingId, FindingAttempt, FindingType, IndeterminateReason,
    PhenomenonTrigger, PrimaryHypothesis, Recommendation, RecommendationKind, RootCauseCategory,
};
pub use hypothesis::{
    verdict_to_status, FaultHypothesis, GenerationMethod, HypothesisId, HypothesisStatus,
    HypothesisTemplate, TemplateTrigger,
};
pub use result::{DiagnosisStatus, DiagnosticResult, HypothesisRankingEntry};
