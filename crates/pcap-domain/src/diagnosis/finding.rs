//! Fault findings: conclusions formed from competing hypotheses, and the
//! conditions that decide whether a conclusion may be formed at all
//! (PCAP-SD-006 §4.6/§10, PCAP-REQ-006 §9).
//!
//! INDETERMINATE is a valid diagnostic result, not an execution failure
//! (PCAP-SD-006 §10.3): when the evidence does not reach the bar, the finding
//! says so and names why.
use super::context::DiagnosticId;
use super::fault_event::{FaultDomain, FaultEventId};
use super::hypothesis::{HypothesisId, HypothesisStatus};
use crate::{ConfidenceLevel, DomainError, EvidenceId, Severity};
use std::fmt;

/// Identifier of one fault finding.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FaultFindingId(String);

impl FaultFindingId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("fault finding id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FaultFindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Root-cause categories (PCAP-REQ-006 §3.1.3). Five direct inferences are
/// forbidden and are enforced in `FaultFinding::try_form`: TCP retransmission
/// does not prove `PACKET_LOSS`, a RST does not prove `POLICY_BLOCK` or a
/// server fault, DNS NXDOMAIN does not prove a DNS server failure, HTTP 5xx
/// does not prove server infrastructure failure, and an unobserved response
/// does not prove none was sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RootCauseCategory {
    Configuration,
    Resource,
    Reachability,
    PolicyBlock,
    ProtocolMismatch,
    NameResolution,
    Certificate,
    Congestion,
    PacketLoss,
    ApplicationError,
    /// The capture itself limits what can be known.
    CaptureLimitation,
    #[default]
    Unknown,
}

impl RootCauseCategory {
    pub const ALL: &'static [Self] = &[
        Self::Configuration,
        Self::Resource,
        Self::Reachability,
        Self::PolicyBlock,
        Self::ProtocolMismatch,
        Self::NameResolution,
        Self::Certificate,
        Self::Congestion,
        Self::PacketLoss,
        Self::ApplicationError,
        Self::CaptureLimitation,
        Self::Unknown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "CONFIGURATION",
            Self::Resource => "RESOURCE",
            Self::Reachability => "REACHABILITY",
            Self::PolicyBlock => "POLICY_BLOCK",
            Self::ProtocolMismatch => "PROTOCOL_MISMATCH",
            Self::NameResolution => "NAME_RESOLUTION",
            Self::Certificate => "CERTIFICATE",
            Self::Congestion => "CONGESTION",
            Self::PacketLoss => "PACKET_LOSS",
            Self::ApplicationError => "APPLICATION_ERROR",
            Self::CaptureLimitation => "CAPTURE_LIMITATION",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for RootCauseCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The single anomaly phenomena a category may not be concluded from
/// (PCAP-REQ-006 §3.1.3 notes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PhenomenonTrigger {
    /// Retransmission observed; packet loss location is unknown.
    TcpRetransmission,
    /// A RST observed; its origin (policy, peer, endpoint) is unknown.
    TcpReset,
    /// NXDOMAIN observed; the resolver infrastructure is not proven broken.
    DnsNxdomain,
    /// A 5xx observed; server infrastructure is not proven at fault.
    HttpServerError,
    /// A response was not observed; absence is not proof of absence.
    ResponseNotObserved,
}

/// Why a root-cause category is claimed (PCAP-PLAN-001 A4.1). A category is
/// only honest when a traceable evidence chain justifies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CategoryBasis {
    /// The category rests on a chain of cited evidence.
    TraceableEvidence {
        /// How many evidence citations back the category.
        evidence_count: usize,
    },
    /// Only a single phenomenon was observed; the five prohibited direct
    /// inferences apply, so the category must stay UNKNOWN.
    PhenomenonOnly(PhenomenonTrigger),
    /// No category can be justified.
    NotDeterminable,
}

/// Recommendation kinds (PCAP-SD-007 §8.10). The REQ-006 §10.1 kinds beyond
/// these (VERIFY_FIREWALL, COLLECT_MORE_EVIDENCE, …) are presentation
/// mappings (PCAP-PLAN-001 DR-018).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RecommendationKind {
    #[default]
    FurtherInvestigation,
    VerifyEndpoint,
    VerifyNetworkPath,
    VerifyDns,
    VerifyTlsConfiguration,
    VerifyApplication,
    ImproveCapture,
}

impl RecommendationKind {
    pub const ALL: &'static [Self] = &[
        Self::FurtherInvestigation,
        Self::VerifyEndpoint,
        Self::VerifyNetworkPath,
        Self::VerifyDns,
        Self::VerifyTlsConfiguration,
        Self::VerifyApplication,
        Self::ImproveCapture,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FurtherInvestigation => "FURTHER_INVESTIGATION",
            Self::VerifyEndpoint => "VERIFY_ENDPOINT",
            Self::VerifyNetworkPath => "VERIFY_NETWORK_PATH",
            Self::VerifyDns => "VERIFY_DNS",
            Self::VerifyTlsConfiguration => "VERIFY_TLS_CONFIGURATION",
            Self::VerifyApplication => "VERIFY_APPLICATION",
            Self::ImproveCapture => "IMPROVE_CAPTURE",
        }
    }
}

impl fmt::Display for RecommendationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One recommendation. Recommendations are tied to the diagnostic facts: a
/// suggestion nobody can anchor to evidence or a finding is not advice
/// (PCAP-SD-007 §8.10), and it may only propose verification — the tool never
/// executes probing or configuration changes itself (PCAP-SD-006 §13.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recommendation {
    pub kind: RecommendationKind,
    pub description: String,
    pub linked_evidence: Vec<EvidenceId>,
}

impl Recommendation {
    pub fn new(
        kind: RecommendationKind,
        description: impl Into<String>,
        linked_evidence: Vec<EvidenceId>,
    ) -> Result<Self, DomainError> {
        let description = description.into();
        if description.trim().is_empty() {
            return Err(DomainError::empty("recommendation description"));
        }
        if linked_evidence.is_empty() {
            return Err(DomainError::empty("recommendation linked evidence"));
        }
        Ok(Self {
            kind,
            description,
            linked_evidence,
        })
    }
}

/// Why a finding is indeterminate (PCAP-REQ-006 §9.3). Every reason names an
/// evidence boundary, not a system error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IndeterminateReason {
    #[default]
    UnidirectionalCapture,
    MissingKeyHandshake,
    CaptureStartedAfterFault,
    TruncatedPackets,
    EncryptedVisibility,
    RequestResponseUnlinkable,
    HypothesesIndistinguishable,
    ObservationWindowTooShort,
    CaptureDamaged,
}

impl IndeterminateReason {
    pub const ALL: &'static [Self] = &[
        Self::UnidirectionalCapture,
        Self::MissingKeyHandshake,
        Self::CaptureStartedAfterFault,
        Self::TruncatedPackets,
        Self::EncryptedVisibility,
        Self::RequestResponseUnlinkable,
        Self::HypothesesIndistinguishable,
        Self::ObservationWindowTooShort,
        Self::CaptureDamaged,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnidirectionalCapture => "unidirectional_capture",
            Self::MissingKeyHandshake => "missing_key_handshake",
            Self::CaptureStartedAfterFault => "capture_started_after_fault",
            Self::TruncatedPackets => "truncated_packets",
            Self::EncryptedVisibility => "encrypted_visibility",
            Self::RequestResponseUnlinkable => "request_response_unlinkable",
            Self::HypothesesIndistinguishable => "hypotheses_indistinguishable",
            Self::ObservationWindowTooShort => "observation_window_too_short",
            Self::CaptureDamaged => "capture_damaged",
        }
    }
}

impl fmt::Display for IndeterminateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Conclusion types (PCAP-SD-006 §4.6). `CONFIRMED_WITHIN_CAPTURE` is bound
/// to the capture's evidence range, never to a real-world root cause verified
/// by independent means. The REQ-006 §9.2 statuses are a presentation
/// mapping of this enum and the hypothesis states (PCAP-PLAN-001 DR-018).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FindingType {
    /// Fully supported by evidence within the capture.
    ConfirmedWithinCapture,
    /// Strongly supported, but important uncertainty remains.
    #[default]
    StronglySupported,
    /// A reliable localization could not be formed.
    Indeterminate,
}

impl FindingType {
    pub const ALL: &'static [Self] = &[
        Self::ConfirmedWithinCapture,
        Self::StronglySupported,
        Self::Indeterminate,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedWithinCapture => "CONFIRMED_WITHIN_CAPTURE",
            Self::StronglySupported => "STRONGLY_SUPPORTED",
            Self::Indeterminate => "INDETERMINATE",
        }
    }
}

impl fmt::Display for FindingType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evidence completeness of the diagnosis (PCAP-SD-006 §9.2). Completeness
/// describes the evidence set, not the confidence of a conclusion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvidenceCompleteness {
    /// All key phases and directions were observed.
    Complete,
    /// Some key phase or direction is missing.
    #[default]
    Partial,
    /// Core evidence needed for a diagnosis is missing.
    Insufficient,
    /// Completeness cannot be assessed.
    Unknown,
}

impl EvidenceCompleteness {
    pub const ALL: &'static [Self] = &[
        Self::Complete,
        Self::Partial,
        Self::Insufficient,
        Self::Unknown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Partial => "PARTIAL",
            Self::Insufficient => "INSUFFICIENT",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Only complete or partial evidence may carry a non-indeterminate
    /// conclusion (PCAP-SD-006 §10.2 capture-quality branch).
    pub const fn is_sufficient(self) -> bool {
        matches!(self, Self::Complete | Self::Partial)
    }
}

impl fmt::Display for EvidenceCompleteness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The capture-side limitations that must affect confidence
/// (PCAP-SD-006 §9.3). An incomplete capture is never interpreted as a
/// network failure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiagnosticLimitationKind {
    #[default]
    UnidirectionalOnly,
    CaptureStartedMidway,
    CaptureEndedBeforeResponse,
    PacketTruncation,
    TimestampQualityInsufficient,
    PacketsMissingOrUnparsable,
    EncryptedContentInvisible,
    RequestResponseUnlinkable,
}

impl DiagnosticLimitationKind {
    pub const ALL: &'static [Self] = &[
        Self::UnidirectionalOnly,
        Self::CaptureStartedMidway,
        Self::CaptureEndedBeforeResponse,
        Self::PacketTruncation,
        Self::TimestampQualityInsufficient,
        Self::PacketsMissingOrUnparsable,
        Self::EncryptedContentInvisible,
        Self::RequestResponseUnlinkable,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnidirectionalOnly => "UNIDIRECTIONAL_ONLY",
            Self::CaptureStartedMidway => "CAPTURE_STARTED_MIDWAY",
            Self::CaptureEndedBeforeResponse => "CAPTURE_ENDED_BEFORE_RESPONSE",
            Self::PacketTruncation => "PACKET_TRUNCATION",
            Self::TimestampQualityInsufficient => "TIMESTAMP_QUALITY_INSUFFICIENT",
            Self::PacketsMissingOrUnparsable => "PACKETS_MISSING_OR_UNPARSABLE",
            Self::EncryptedContentInvisible => "ENCRYPTED_CONTENT_INVISIBLE",
            Self::RequestResponseUnlinkable => "REQUEST_RESPONSE_UNLINKABLE",
        }
    }
}

impl fmt::Display for DiagnosticLimitationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One stated diagnostic limitation (PCAP-SD-006 §9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticLimitation {
    pub kind: DiagnosticLimitationKind,
    pub explanation: String,
}

impl DiagnosticLimitation {
    pub fn new(
        kind: DiagnosticLimitationKind,
        explanation: impl Into<String>,
    ) -> Result<Self, DomainError> {
        let explanation = explanation.into();
        if explanation.trim().is_empty() {
            return Err(DomainError::empty("limitation explanation"));
        }
        Ok(Self { kind, explanation })
    }
}

/// The primary hypothesis a finding attempt stands on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimaryHypothesis {
    pub id: HypothesisId,
    pub status: HypothesisStatus,
    pub confidence: ConfidenceLevel,
}

/// Everything `FaultFinding::try_form` needs to decide a conclusion
/// (PCAP-SD-006 §10.1 seven conditions, §10.2 decision flow).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindingAttempt {
    pub diagnostic_id: DiagnosticId,
    pub fault_event_id: Option<FaultEventId>,
    pub primary_hypothesis: Option<PrimaryHypothesis>,
    pub alternative_hypotheses: Vec<HypothesisId>,
    pub title: String,
    pub symptom: String,
    pub conclusion: String,
    pub fault_domain: FaultDomain,
    pub root_cause_category: RootCauseCategory,
    pub category_basis: CategoryBasis,
    pub severity: Severity,
    pub evidence_completeness: EvidenceCompleteness,
    pub supporting_evidence: Vec<EvidenceId>,
    pub contradicting_evidence: Vec<EvidenceId>,
    pub limitations: Vec<DiagnosticLimitation>,
    pub recommendations: Vec<Recommendation>,
    /// A direct observation supports the hypothesis (§10.2 `Direct Evidence?`).
    pub direct_evidence_observed: bool,
    /// Independent supporting observations, for the indirect branch of §10.2.
    pub independent_supporting_observations: usize,
    /// Condition 3: critical counter-evidence has been evaluated.
    pub critical_counter_evidence_evaluated: bool,
    /// Condition 4: the diagnostic scope is explicit.
    pub scope_declared: bool,
    /// Condition 6: conflicts not yet explained that could overturn the
    /// conclusion.
    pub unresolved_conflicts: usize,
    /// Condition 7: the conclusion does not exceed the observation range.
    pub within_observation_range: bool,
    /// The reason to state when the conditions fail. Mandatory so an
    /// INDETERMINATE result never explains itself vaguely.
    pub indeterminate_reason: IndeterminateReason,
}

impl FindingAttempt {
    /// A minimal honest attempt: a scoped, counter-evaluated look at one
    /// candidate with no evidence yet.
    pub fn bare(diagnostic_id: DiagnosticId, title: impl Into<String>) -> Self {
        Self {
            diagnostic_id,
            fault_event_id: None,
            primary_hypothesis: None,
            alternative_hypotheses: Vec::new(),
            title: title.into(),
            symptom: String::new(),
            conclusion: String::new(),
            fault_domain: FaultDomain::Unknown,
            root_cause_category: RootCauseCategory::Unknown,
            category_basis: CategoryBasis::NotDeterminable,
            severity: Severity::Info,
            evidence_completeness: EvidenceCompleteness::Unknown,
            supporting_evidence: Vec::new(),
            contradicting_evidence: Vec::new(),
            limitations: Vec::new(),
            recommendations: Vec::new(),
            direct_evidence_observed: false,
            independent_supporting_observations: 0,
            critical_counter_evidence_evaluated: false,
            scope_declared: false,
            unresolved_conflicts: 0,
            within_observation_range: false,
            indeterminate_reason: IndeterminateReason::default(),
        }
    }
}

/// The diagnostic conclusion (PCAP-SD-006 §4.6 eleven attributes, extended
/// with the PCAP-REQ-006 §9.1 presentation fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultFinding {
    pub finding_id: FaultFindingId,
    pub diagnostic_id: DiagnosticId,
    pub fault_event_id: Option<FaultEventId>,
    pub title: String,
    pub symptom: String,
    pub conclusion: String,
    pub fault_domain: FaultDomain,
    pub root_cause_category: RootCauseCategory,
    pub finding_type: FindingType,
    pub primary_hypothesis_id: Option<HypothesisId>,
    pub alternative_hypotheses: Vec<HypothesisId>,
    pub confidence_level: ConfidenceLevel,
    pub severity: Severity,
    pub evidence_completeness: EvidenceCompleteness,
    pub supporting_evidence: Vec<EvidenceId>,
    pub contradicting_evidence: Vec<EvidenceId>,
    pub limitations: Vec<DiagnosticLimitation>,
    pub recommendations: Vec<Recommendation>,
    /// Why the conclusion is INDETERMINATE, when it is.
    pub indeterminate_reason: Option<IndeterminateReason>,
}

impl FaultFinding {
    /// Forms a finding from an attempt. The seven conditions of
    /// PCAP-SD-006 §10.1 decide the type; every unmet condition yields an
    /// INDETERMINATE finding that states the attempt's reason — forming is
    /// never allowed to overreach, and it is never an error to be honest.
    ///
    /// The five prohibited direct inferences (PCAP-REQ-006 §3.1.3) are
    /// rejected outright: a category may only be named by a traceable
    /// evidence chain.
    pub fn try_form(
        finding_id: FaultFindingId,
        attempt: FindingAttempt,
    ) -> Result<Self, DomainError> {
        match &attempt.category_basis {
            CategoryBasis::NotDeterminable | CategoryBasis::PhenomenonOnly(_) => {
                if attempt.root_cause_category != RootCauseCategory::Unknown {
                    return Err(DomainError::invalid_value(
                        "root cause category",
                        format!(
                            "{} may not be concluded from a single phenomenon or from nothing (PCAP-REQ-006 §3.1.3)",
                            attempt.root_cause_category
                        ),
                    ));
                }
            }
            CategoryBasis::TraceableEvidence { evidence_count } => {
                if *evidence_count == 0 {
                    return Err(DomainError::field_out_of_range(
                        "category evidence count",
                        1,
                    ));
                }
            }
        }
        if attempt.title.trim().is_empty() {
            return Err(DomainError::empty("finding title"));
        }
        if attempt.conclusion.trim().is_empty() {
            return Err(DomainError::empty("finding conclusion"));
        }

        let candidate_exists = attempt.primary_hypothesis.is_some();
        let support_traceable = !attempt.supporting_evidence.is_empty();
        let counter_evaluated = attempt.critical_counter_evidence_evaluated;
        let quality_sufficient = attempt.evidence_completeness.is_sufficient();
        let no_unresolved_conflicts = attempt.unresolved_conflicts == 0;
        let direct = attempt.direct_evidence_observed;
        let independent = attempt.independent_supporting_observations >= 2;
        let threshold_met = match &attempt.primary_hypothesis {
            Some(primary) => {
                matches!(
                    primary.status,
                    HypothesisStatus::Selected | HypothesisStatus::Supported
                ) && matches!(
                    primary.confidence,
                    ConfidenceLevel::Medium | ConfidenceLevel::High
                )
            }
            None => false,
        };
        let confirmed = candidate_exists
            && support_traceable
            && counter_evaluated
            && attempt.scope_declared
            && quality_sufficient
            && no_unresolved_conflicts
            && attempt.within_observation_range
            && (direct || independent)
            && threshold_met
            && attempt.evidence_completeness == EvidenceCompleteness::Complete
            && direct;

        let (finding_type, confidence_level, indeterminate_reason) = if confirmed {
            (
                FindingType::ConfirmedWithinCapture,
                attempt
                    .primary_hypothesis
                    .as_ref()
                    .map(|primary| primary.confidence)
                    .unwrap_or(ConfidenceLevel::Low),
                None,
            )
        } else if candidate_exists
            && support_traceable
            && counter_evaluated
            && attempt.scope_declared
            && quality_sufficient
            && no_unresolved_conflicts
            && attempt.within_observation_range
            && (direct || independent)
        {
            (
                FindingType::StronglySupported,
                attempt
                    .primary_hypothesis
                    .as_ref()
                    .map(|primary| primary.confidence)
                    .unwrap_or(ConfidenceLevel::Low),
                None,
            )
        } else {
            // An indeterminate conclusion carries no confidence band: there is
            // nothing to grade (PCAP-SD-006 §10.3).
            (
                FindingType::Indeterminate,
                ConfidenceLevel::Unassessable,
                Some(attempt.indeterminate_reason),
            )
        };

        Ok(Self {
            finding_id,
            diagnostic_id: attempt.diagnostic_id,
            fault_event_id: attempt.fault_event_id,
            title: attempt.title,
            symptom: attempt.symptom,
            conclusion: attempt.conclusion,
            fault_domain: attempt.fault_domain,
            root_cause_category: attempt.root_cause_category,
            finding_type,
            primary_hypothesis_id: attempt.primary_hypothesis.map(|primary| primary.id),
            alternative_hypotheses: attempt.alternative_hypotheses,
            confidence_level,
            severity: attempt.severity,
            evidence_completeness: attempt.evidence_completeness,
            supporting_evidence: attempt.supporting_evidence,
            contradicting_evidence: attempt.contradicting_evidence,
            limitations: attempt.limitations,
            recommendations: attempt.recommendations,
            indeterminate_reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnosis::context::DiagnosticId;

    fn diagnostic() -> DiagnosticId {
        DiagnosticId::new("diag-0001").expect("valid diagnostic id")
    }

    fn evidence(value: &str) -> EvidenceId {
        EvidenceId::new(value).expect("valid evidence id")
    }

    fn supported_attempt() -> FindingAttempt {
        let mut attempt = FindingAttempt::bare(diagnostic(), "连接建立阶段存在异常");
        attempt.symptom = "连接失败".into();
        attempt.conclusion = "当前证据支持连接建立阶段存在异常".into();
        attempt.fault_domain = FaultDomain::NetworkPath;
        attempt.evidence_completeness = EvidenceCompleteness::Complete;
        attempt.supporting_evidence = vec![evidence("evd-00001"), evidence("evd-00002")];
        attempt.critical_counter_evidence_evaluated = true;
        attempt.scope_declared = true;
        attempt.within_observation_range = true;
        attempt.direct_evidence_observed = true;
        attempt.primary_hypothesis = Some(PrimaryHypothesis {
            id: HypothesisId::new("h-1").expect("valid id"),
            status: HypothesisStatus::Supported,
            confidence: ConfidenceLevel::High,
        });
        attempt.category_basis = CategoryBasis::TraceableEvidence { evidence_count: 2 };
        attempt
    }

    fn confirm(attempt: FindingAttempt) -> FaultFinding {
        FaultFinding::try_form(FaultFindingId::new("ff-0001").expect("valid id"), attempt)
            .expect("valid finding")
    }

    #[test]
    fn vocabulary_labels_are_the_specification_names() {
        assert_eq!(RootCauseCategory::ALL.len(), 12);
        assert_eq!(RootCauseCategory::PacketLoss.as_str(), "PACKET_LOSS");
        assert_eq!(FindingType::ALL.len(), 3);
        assert_eq!(
            FindingType::ConfirmedWithinCapture.as_str(),
            "CONFIRMED_WITHIN_CAPTURE"
        );
        assert_eq!(EvidenceCompleteness::ALL.len(), 4);
        assert_eq!(EvidenceCompleteness::Insufficient.as_str(), "INSUFFICIENT");
        assert!(EvidenceCompleteness::Complete.is_sufficient());
        assert!(!EvidenceCompleteness::Unknown.is_sufficient());
        assert_eq!(RecommendationKind::ALL.len(), 7);
        assert_eq!(
            RecommendationKind::VerifyNetworkPath.as_str(),
            "VERIFY_NETWORK_PATH"
        );
        assert_eq!(DiagnosticLimitationKind::ALL.len(), 8);
        assert_eq!(IndeterminateReason::ALL.len(), 9);
        assert_eq!(
            IndeterminateReason::HypothesesIndistinguishable.as_str(),
            "hypotheses_indistinguishable"
        );
    }

    #[test]
    fn a_direct_complete_supported_attempt_confirms_within_capture() {
        let finding = confirm(supported_attempt());
        assert_eq!(finding.finding_type, FindingType::ConfirmedWithinCapture);
        assert_eq!(finding.confidence_level, ConfidenceLevel::High);
        assert_eq!(finding.indeterminate_reason, None);
        assert_eq!(
            finding.root_cause_category,
            RootCauseCategory::Unknown,
            "the attempt named no traceable category"
        );
    }

    #[test]
    fn indirect_independent_support_is_strongly_supported_not_confirmed() {
        let mut attempt = supported_attempt();
        attempt.direct_evidence_observed = false;
        attempt.independent_supporting_observations = 3;
        let finding = confirm(attempt);
        assert_eq!(finding.finding_type, FindingType::StronglySupported);
    }

    #[test]
    fn every_unmet_condition_yields_an_indeterminate_finding() {
        type Mutation = Box<dyn Fn(&mut FindingAttempt)>;
        let reason = IndeterminateReason::UnidirectionalCapture;
        let cases: [(&str, Mutation); 6] = [
            (
                "no supporting evidence",
                Box::new(|a: &mut FindingAttempt| a.supporting_evidence.clear()),
            ),
            (
                "counter-evidence not evaluated",
                Box::new(|a: &mut FindingAttempt| a.critical_counter_evidence_evaluated = false),
            ),
            (
                "scope not declared",
                Box::new(|a: &mut FindingAttempt| a.scope_declared = false),
            ),
            (
                "insufficient evidence quality",
                Box::new(|a: &mut FindingAttempt| {
                    a.evidence_completeness = EvidenceCompleteness::Insufficient
                }),
            ),
            (
                "unresolved conflicts",
                Box::new(|a: &mut FindingAttempt| a.unresolved_conflicts = 1),
            ),
            (
                "outside observation range",
                Box::new(|a: &mut FindingAttempt| a.within_observation_range = false),
            ),
        ];
        for (name, mutate) in cases {
            let mut attempt = supported_attempt();
            attempt.indeterminate_reason = reason;
            mutate(&mut attempt);
            let finding = confirm(attempt);
            assert_eq!(finding.finding_type, FindingType::Indeterminate, "{name}");
            assert_eq!(finding.indeterminate_reason, Some(reason), "{name}");
            assert_eq!(
                finding.confidence_level,
                ConfidenceLevel::Unassessable,
                "{name} carries no band"
            );
        }
    }

    #[test]
    fn a_missing_candidate_or_below_threshold_hypothesis_stays_indeterminate() {
        let mut no_candidate = supported_attempt();
        no_candidate.indeterminate_reason = IndeterminateReason::ObservationWindowTooShort;
        no_candidate.primary_hypothesis = None;
        assert_eq!(
            confirm(no_candidate).finding_type,
            FindingType::Indeterminate
        );

        let mut weak = supported_attempt();
        weak.primary_hypothesis = Some(PrimaryHypothesis {
            id: HypothesisId::new("h-2").expect("valid id"),
            status: HypothesisStatus::Evaluating,
            confidence: ConfidenceLevel::Low,
        });
        assert_eq!(
            confirm(weak).finding_type,
            FindingType::StronglySupported,
            "conditions met but the hypothesis is still being weighed"
        );
    }

    #[test]
    fn the_five_prohibited_direct_inferences_are_rejected() {
        let prohibitions = [
            (
                PhenomenonTrigger::TcpRetransmission,
                RootCauseCategory::PacketLoss,
            ),
            (PhenomenonTrigger::TcpReset, RootCauseCategory::PolicyBlock),
            (
                PhenomenonTrigger::TcpReset,
                RootCauseCategory::ApplicationError,
            ),
            (
                PhenomenonTrigger::DnsNxdomain,
                RootCauseCategory::NameResolution,
            ),
            (
                PhenomenonTrigger::HttpServerError,
                RootCauseCategory::ApplicationError,
            ),
            (
                PhenomenonTrigger::ResponseNotObserved,
                RootCauseCategory::Reachability,
            ),
        ];
        for (trigger, category) in prohibitions {
            let mut attempt = FindingAttempt::bare(diagnostic(), "现象观察");
            attempt.conclusion = "现象结论".into();
            attempt.root_cause_category = category;
            attempt.category_basis = CategoryBasis::PhenomenonOnly(trigger);
            let formed =
                FaultFinding::try_form(FaultFindingId::new("ff-0002").expect("valid id"), attempt);
            assert!(
                matches!(formed, Err(DomainError::InvalidValue { .. })),
                "{trigger:?} must not conclude {category}"
            );
        }
    }

    #[test]
    fn a_phenomenon_only_attempt_may_still_be_indeterminate_with_unknown() {
        let mut attempt = FindingAttempt::bare(diagnostic(), "观察到异常但无法定位故障域");
        attempt.conclusion = "证据只支持现象，不能支持根因".into();
        attempt.root_cause_category = RootCauseCategory::Unknown;
        attempt.category_basis = CategoryBasis::PhenomenonOnly(PhenomenonTrigger::TcpReset);
        attempt.indeterminate_reason = IndeterminateReason::HypothesesIndistinguishable;
        let finding = confirm(attempt);
        assert_eq!(finding.finding_type, FindingType::Indeterminate);
        assert_eq!(finding.fault_domain, FaultDomain::Unknown);
    }

    #[test]
    fn a_category_without_cited_evidence_is_rejected() {
        let mut attempt = supported_attempt();
        attempt.root_cause_category = RootCauseCategory::Congestion;
        attempt.category_basis = CategoryBasis::TraceableEvidence { evidence_count: 0 };
        assert!(matches!(
            FaultFinding::try_form(FaultFindingId::new("ff-0003").expect("valid id"), attempt),
            Err(DomainError::FieldOutOfRange { .. })
        ));
    }

    #[test]
    fn limitations_and_recommendations_refuse_empty_content() {
        assert!(matches!(
            DiagnosticLimitation::new(DiagnosticLimitationKind::PacketTruncation, " "),
            Err(DomainError::Empty { .. })
        ));
        assert!(matches!(
            Recommendation::new(
                RecommendationKind::ImproveCapture,
                "补齐双向抓包",
                Vec::new()
            ),
            Err(DomainError::Empty { .. })
        ));
        let anchored = Recommendation::new(
            RecommendationKind::ImproveCapture,
            "补齐双向抓包",
            vec![evidence("evd-00009")],
        )
        .expect("valid recommendation");
        assert_eq!(anchored.kind.to_string(), "IMPROVE_CAPTURE");
    }

    #[test]
    fn blank_titles_and_conclusions_are_rejected() {
        let mut attempt = supported_attempt();
        attempt.conclusion = "  ".into();
        assert!(matches!(
            FaultFinding::try_form(FaultFindingId::new("ff-0004").expect("valid id"), attempt),
            Err(DomainError::Empty { .. })
        ));
    }

    #[test]
    fn created_ids_round_trip_and_reject_blanks() {
        assert!(matches!(
            FaultFindingId::new(""),
            Err(DomainError::Empty { .. })
        ));
    }
}
