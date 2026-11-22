//! Outbound capabilities required by application use cases.
//!
//! Ports speak domain types only: no engine command line, no wire format and no
//! serialization derive appear here. Records travel as bounded streams so that a
//! use case can stop as soon as it has answered the question it was asked.
mod analyzer;
mod capture;
mod diagnosis;
mod error;
mod evidence;
mod observation;
mod pipeline;

pub use analyzer::{collect_records, PacketAnalyzer, PacketDetailAnalyzer, PacketStreamQuery};
pub use capture::{CaptureInfo, CaptureInfoPort, CaptureMetadata, CaptureMetadataReader};
pub use diagnosis::{
    AnomalyFindingProvider, DiagnosticLimits, DiagnosticPolicyProvider, EvidenceContribution,
    EvidenceDirection, EvidenceProvider, EvidenceRelevance, EvidenceStrength, HypothesisCandidate,
    HypothesisCandidateScore, HypothesisFacts, HypothesisRuleProvider, ProtocolExchangeProvider,
    ScoreTally, SessionProvider,
};
pub use error::{AnalysisError, AnalysisErrorKind};
pub use evidence::{
    ArtifactStore, ArtifactStoreError, EvidenceContext, EvidenceRepository, EvidenceStoreError,
    SourceResolution,
};
pub use observation::{
    collect_observations, IssueKind, ObservationEvent, PacketIssue, PacketObservationAnalyzer,
};
pub use pipeline::{
    AnalysisStage, ArtifactHandle, ArtifactInput, ArtifactReference, ArtifactValues, StageContext,
    StageDescriptor, StageOutcome,
};
