//! The diagnostic result: everything one diagnosis hands back
//! (PCAP-SD-006 §13). `NO_ANOMALY_OBSERVED` is not "no fault exists" — it
//! only says the detection scope and rules saw nothing; and a result may
//! propose verification directions, but it never executes probing or
//! configuration changes itself (PCAP-SD-006 §13.2, §13.3).
use super::context::{DiagnosticCoverage, DiagnosticId};
use super::finding::{DiagnosticLimitation, FaultFinding};
use super::hypothesis::{FaultHypothesis, HypothesisId};
use crate::result::model::AnalysisScope;
use crate::timeline::event::TimelineEventId;
use crate::{EvidenceId, Timestamp};
use std::fmt;

/// Overall status of one diagnosis (PCAP-SD-006 §13.2). The REQ-007 §6.1
/// names are a presentation mapping of these values
/// (PCAP-PLAN-001 DR-018).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DiagnosisStatus {
    /// At least one finding identified a fault within the capture.
    FaultIdentified,
    /// Anomalies were observed and reported, but no fault was localized.
    AnomaliesIdentified,
    /// Nothing matching the rules was observed in scope.
    #[default]
    NoAnomalyObserved,
    /// The evidence could not decide; the boundaries are stated.
    Indeterminate,
    /// Only part of the analysis ran; the rest is marked unavailable.
    PartialAnalysis,
    /// The analysis failed and no honest diagnostic claim can be made.
    AnalysisFailed,
}

impl DiagnosisStatus {
    pub const ALL: &'static [Self] = &[
        Self::FaultIdentified,
        Self::AnomaliesIdentified,
        Self::NoAnomalyObserved,
        Self::Indeterminate,
        Self::PartialAnalysis,
        Self::AnalysisFailed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FaultIdentified => "FAULT_IDENTIFIED",
            Self::AnomaliesIdentified => "ANOMALIES_IDENTIFIED",
            Self::NoAnomalyObserved => "NO_ANOMALY_OBSERVED",
            Self::Indeterminate => "INDETERMINATE",
            Self::PartialAnalysis => "PARTIAL_ANALYSIS",
            Self::AnalysisFailed => "ANALYSIS_FAILED",
        }
    }
}

impl fmt::Display for DiagnosisStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of the hypothesis ranking. Scores are rule-based comparators, not
/// probabilities (PCAP-SD-006 §8): the score orders candidates, and equal
/// scores keep every candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HypothesisRankingEntry {
    pub hypothesis_id: HypothesisId,
    /// One-based position in the ranking.
    pub rank: usize,
    /// `net_score = support − counter` (PCAP-SD-006 §7.5).
    pub net_score: i64,
    /// Whether competition selected this hypothesis as the primary one.
    pub selected: bool,
}

/// The full result of one diagnosis (PCAP-SD-006 §13.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticResult {
    pub diagnostic_id: DiagnosticId,
    pub analysis_scope: AnalysisScope,
    pub overall_status: DiagnosisStatus,
    pub primary_finding: Option<FaultFinding>,
    pub fault_findings: Vec<FaultFinding>,
    pub hypotheses: Vec<FaultHypothesis>,
    pub hypothesis_ranking: Vec<HypothesisRankingEntry>,
    pub supporting_evidence: Vec<EvidenceId>,
    pub counter_evidence: Vec<EvidenceId>,
    pub timeline_events: Vec<TimelineEventId>,
    pub diagnostic_limitations: Vec<DiagnosticLimitation>,
    pub detection_coverage: DiagnosticCoverage,
    pub generated_at: Option<Timestamp>,
}

impl DiagnosticResult {
    /// Builds a result shell for one diagnosis; the resolver fills the
    /// findings, hypotheses and ranking as it works.
    pub fn new(diagnostic_id: DiagnosticId, analysis_scope: AnalysisScope) -> Self {
        Self {
            diagnostic_id,
            analysis_scope,
            overall_status: DiagnosisStatus::default(),
            primary_finding: None,
            fault_findings: Vec::new(),
            hypotheses: Vec::new(),
            hypothesis_ranking: Vec::new(),
            supporting_evidence: Vec::new(),
            counter_evidence: Vec::new(),
            timeline_events: Vec::new(),
            diagnostic_limitations: Vec::new(),
            detection_coverage: DiagnosticCoverage::default(),
            generated_at: None,
        }
    }

    /// Derives the overall status from what the diagnosis actually produced
    /// (PCAP-SD-006 §13.2). A failure with no honest claim is
    /// `ANALYSIS_FAILED`; findings with confirmed or strongly supported
    /// conclusions identify a fault; observed anomalies without a localized
    /// fault stay `ANOMALIES_IDENTIFIED`; and nothing observed is exactly
    /// that — never a claim that the network is fine.
    pub fn decide_status(
        findings: &[FaultFinding],
        anomalies_observed: bool,
        partial: bool,
        failed: bool,
    ) -> DiagnosisStatus {
        if failed {
            return DiagnosisStatus::AnalysisFailed;
        }
        if findings.iter().any(|finding| {
            matches!(
                finding.finding_type,
                super::finding::FindingType::ConfirmedWithinCapture
                    | super::finding::FindingType::StronglySupported
            )
        }) {
            return DiagnosisStatus::FaultIdentified;
        }
        if findings
            .iter()
            .any(|finding| finding.finding_type == super::finding::FindingType::Indeterminate)
        {
            return DiagnosisStatus::Indeterminate;
        }
        if anomalies_observed {
            return DiagnosisStatus::AnomaliesIdentified;
        }
        if partial {
            return DiagnosisStatus::PartialAnalysis;
        }
        DiagnosisStatus::NoAnomalyObserved
    }
}

#[cfg(test)]
mod tests {
    use super::super::finding::{
        FaultFinding, FaultFindingId, FindingAttempt, FindingType, PrimaryHypothesis,
    };
    use super::*;
    use crate::result::model::AnalysisScope;
    use crate::Severity;

    #[test]
    fn status_labels_are_the_specification_names() {
        assert_eq!(DiagnosisStatus::ALL.len(), 6);
        for status in DiagnosisStatus::ALL.iter().copied() {
            assert_eq!(status.to_string(), status.as_str());
        }
        assert_eq!(
            DiagnosisStatus::default(),
            DiagnosisStatus::NoAnomalyObserved
        );
    }

    fn finding_of_type(kind: FindingType) -> FaultFinding {
        let diagnostic = DiagnosticId::new("diag-0001").expect("valid id");
        let mut attempt = FindingAttempt::bare(diagnostic.clone(), "判定路径测试");
        attempt.conclusion = "按条件形成的结论".into();
        attempt.severity = Severity::Info;
        if kind != FindingType::Indeterminate {
            attempt.supporting_evidence = vec![EvidenceId::new("evd-00001").expect("valid id")];
            attempt.critical_counter_evidence_evaluated = true;
            attempt.scope_declared = true;
            attempt.within_observation_range = true;
            attempt.evidence_completeness = super::super::finding::EvidenceCompleteness::Complete;
            attempt.direct_evidence_observed = kind == FindingType::ConfirmedWithinCapture;
            attempt.independent_supporting_observations =
                if kind == FindingType::ConfirmedWithinCapture {
                    0
                } else {
                    2
                };
            attempt.primary_hypothesis = Some(PrimaryHypothesis {
                id: super::super::hypothesis::HypothesisId::new("h-1").expect("valid id"),
                status: super::super::hypothesis::HypothesisStatus::Supported,
                confidence: crate::ConfidenceLevel::High,
            });
        }
        FaultFinding::try_form(FaultFindingId::new("ff-0001").expect("valid id"), attempt)
            .expect("valid finding")
    }

    #[test]
    fn the_status_follows_what_the_diagnosis_produced() {
        use DiagnosisStatus::*;
        assert_eq!(
            DiagnosticResult::decide_status(&[], false, false, false),
            NoAnomalyObserved
        );
        assert_eq!(
            DiagnosticResult::decide_status(&[], true, false, false),
            AnomaliesIdentified
        );
        assert_eq!(
            DiagnosticResult::decide_status(&[], false, true, false),
            PartialAnalysis
        );
        assert_eq!(
            DiagnosticResult::decide_status(&[], false, false, true),
            AnalysisFailed
        );
        assert_eq!(
            DiagnosticResult::decide_status(
                &[finding_of_type(FindingType::Indeterminate)],
                true,
                false,
                false
            ),
            Indeterminate
        );
        assert_eq!(
            DiagnosticResult::decide_status(
                &[finding_of_type(FindingType::StronglySupported)],
                true,
                false,
                false
            ),
            FaultIdentified
        );
        assert_eq!(
            DiagnosticResult::decide_status(
                &[
                    finding_of_type(FindingType::Indeterminate),
                    finding_of_type(FindingType::ConfirmedWithinCapture),
                ],
                true,
                false,
                false
            ),
            FaultIdentified,
            "an identified fault outranks an indeterminate one"
        );
    }

    #[test]
    fn a_result_shell_starts_empty_and_honest() {
        let result = DiagnosticResult::new(
            DiagnosticId::new("diag-0002").expect("valid id"),
            AnalysisScope::new("captures/a.pcap"),
        );
        assert_eq!(result.overall_status, DiagnosisStatus::NoAnomalyObserved);
        assert!(result.fault_findings.is_empty());
        assert!(result.generated_at.is_none());
    }
}
