//! The chapter structure a troubleshooting report has to present
//! (PCAP-SD-007 §8.1, PCAP-REQ-007 §3~§11).
//!
//! Chapter order is part of the contract: a reader, and later a diff of two
//! reports, relies on it. A section whose input analysis failed is rendered as
//! explicitly unavailable rather than silently dropped (PCAP-SD-007 §17).
use std::fmt;

/// The twelve standard chapters, in presentation order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReportSection {
    /// One-line diagnosis, current state, main impact, counts and confidence.
    #[default]
    ExecutiveSummary,
    /// File name, format, size, packet count, time range and engine version.
    CaptureInformation,
    /// What was analysed, under which filters, and what was not attempted.
    AnalysisScope,
    /// The overall verdict for the capture as a whole.
    OverallAssessment,
    /// The observations a reader needs before any conclusion.
    KeyObservations,
    /// The ordered communication timeline.
    CommunicationTimeline,
    /// Detected anomalies grouped by rule and entity.
    AnomalyAnalysis,
    /// Hypotheses, counter-evidence and fault findings.
    FaultDiagnosis,
    /// The evidence each statement rests on.
    Evidence,
    /// What the capture cannot show, stated before any recommendation.
    DiagnosticLimitations,
    /// Next steps, each tied to a finding or a limitation.
    Recommendations,
    /// Reference tables and machine-readable detail.
    Appendix,
}

impl ReportSection {
    /// Every chapter in presentation order.
    pub const ALL: &'static [Self] = &[
        Self::ExecutiveSummary,
        Self::CaptureInformation,
        Self::AnalysisScope,
        Self::OverallAssessment,
        Self::KeyObservations,
        Self::CommunicationTimeline,
        Self::AnomalyAnalysis,
        Self::FaultDiagnosis,
        Self::Evidence,
        Self::DiagnosticLimitations,
        Self::Recommendations,
        Self::Appendix,
    ];

    /// One-based chapter number, matching the specification's numbering.
    pub const fn number(self) -> u8 {
        match self {
            Self::ExecutiveSummary => 1,
            Self::CaptureInformation => 2,
            Self::AnalysisScope => 3,
            Self::OverallAssessment => 4,
            Self::KeyObservations => 5,
            Self::CommunicationTimeline => 6,
            Self::AnomalyAnalysis => 7,
            Self::FaultDiagnosis => 8,
            Self::Evidence => 9,
            Self::DiagnosticLimitations => 10,
            Self::Recommendations => 11,
            Self::Appendix => 12,
        }
    }

    /// Chapter title as it is rendered in a report.
    pub const fn title(self) -> &'static str {
        match self {
            Self::ExecutiveSummary => "Executive Summary",
            Self::CaptureInformation => "Capture Information",
            Self::AnalysisScope => "Analysis Scope",
            Self::OverallAssessment => "Overall Assessment",
            Self::KeyObservations => "Key Observations",
            Self::CommunicationTimeline => "Communication Timeline",
            Self::AnomalyAnalysis => "Anomaly Analysis",
            Self::FaultDiagnosis => "Fault Diagnosis",
            Self::Evidence => "Evidence",
            Self::DiagnosticLimitations => "Diagnostic Limitations",
            Self::Recommendations => "Recommendations",
            Self::Appendix => "Appendix",
        }
    }

    /// A conclusion chapter may not be omitted: without it a reader would take
    /// an unfinished report for a clean one.
    pub const fn is_required(self) -> bool {
        !matches!(self, Self::Appendix)
    }
}

impl fmt::Display for ReportSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}. {}", self.number(), self.title())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chapters_are_numbered_without_gaps() {
        assert_eq!(ReportSection::ALL.len(), 12);
        for (index, section) in ReportSection::ALL.iter().copied().enumerate() {
            assert_eq!(
                section.number(),
                (index + 1) as u8,
                "{} must be chapter {}",
                section.title(),
                index + 1
            );
        }
    }

    #[test]
    fn chapter_titles_are_the_specification_names() {
        assert_eq!(ReportSection::ExecutiveSummary.title(), "Executive Summary");
        assert_eq!(
            ReportSection::DiagnosticLimitations.title(),
            "Diagnostic Limitations"
        );
        assert_eq!(ReportSection::Appendix.to_string(), "12. Appendix");
    }

    #[test]
    fn only_the_appendix_may_be_absent() {
        assert!(!ReportSection::Appendix.is_required());
        for section in ReportSection::ALL {
            if *section != ReportSection::Appendix {
                assert!(section.is_required(), "{} is mandatory", section.title());
            }
        }
    }

    #[test]
    fn limitations_precede_recommendations() {
        // A recommendation stated before the data that cannot support it would
        // read as certainty (PCAP-REQ-007 §10).
        assert!(
            ReportSection::DiagnosticLimitations.number() < ReportSection::Recommendations.number()
        );
    }
}
