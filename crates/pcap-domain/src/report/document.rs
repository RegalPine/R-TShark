//! The structured troubleshooting report (PCAP-SD-007 §7, §8, §12.1;
//! PCAP-REQ-007 §3~§11).
//!
//! The document is data, not prose. Renderers turn it into Markdown or JSON
//! without adding business judgement (§14.3), and the builder fills it from
//! what the runs actually produced. A chapter whose inputs never arrived is
//! marked unavailable with its reason — never silently dropped (§17).
use crate::{
    CaptureQualityGrade, EvidenceId, EvidenceRef, PacketTimestamp, ReportSection, Timeline,
};

/// The stable format version the renderers emit (§12.1's `report_version`).
pub const REPORT_VERSION: &str = "1.0";

/// The report document (§7's structure). The views carry presentation-ready
/// labels; they are still facts copied from the runs, never re-derived
/// claims.
pub struct TroubleshootingReport {
    /// §10.1 rule 1: the report has an identity.
    pub report_id: String,
    pub report_version: &'static str,
    /// The run the report belongs to.
    pub analysis_id: String,
    /// §10.1 rule 2: the capture reference is named; packet references bind
    /// to it (§13.2).
    pub capture_id: String,
    /// The §10.1 rule 4 status label, from SD-006 §13's six-value vocabulary.
    pub overall_status: String,
    /// Whether the diagnosis layer produced a result. Chapters whose inputs
    /// only a diagnosis provides read their availability from this.
    pub diagnosis_ran: bool,
    pub executive: ExecutiveSummary,
    pub capture_information: CaptureInformation,
    pub analysis_scope: AnalysisScopeStatement,
    pub key_observations: Vec<KeyObservation>,
    /// The ordered timeline (§4.1). Its quality grades the *order*, never a
    /// diagnosis (§6.2).
    pub timeline: Timeline,
    pub anomaly_summary: Vec<AnomalySummaryRow>,
    pub fault_findings: Vec<FindingSummaryRow>,
    pub hypotheses: Vec<HypothesisSummaryRow>,
    pub evidence_summary: Vec<EvidenceSummaryRow>,
    pub diagnostic_limitations: Vec<LimitationRow>,
    pub recommendations: Vec<RecommendationRow>,
}

/// Chapter 1's digest (§7.2, §8.1): one-line status, current state, main
/// impact, counts and confidence.
pub struct ExecutiveSummary {
    /// The status vocabulary label the report stands behind.
    pub status: String,
    /// The paragraph a reader gets first.
    pub state_line: String,
    /// The finding the report leads with, when the diagnosis formed one.
    pub primary_finding: Option<PrimaryFindingDigest>,
    pub anomaly_count: usize,
    pub finding_count: usize,
}

/// The finding chapter 1 leads with.
pub struct PrimaryFindingDigest {
    pub title: String,
    pub domain: String,
    pub confidence: String,
}

/// Chapter 2 (§8.2). The grade speaks about the *capture* (REQ-007 §4.3) —
/// never as a diagnostic confidence.
pub struct CaptureInformation {
    pub capture_id: String,
    pub file_format: Option<String>,
    pub packet_count: u64,
    pub observed_time_range: Option<(PacketTimestamp, PacketTimestamp)>,
    pub grade: CaptureQualityGrade,
    pub limitations: Vec<String>,
}

/// Chapter 3 (§8.3): what was analysed, under which filters, and what was
/// not attempted.
pub struct AnalysisScopeStatement {
    pub capture_id: String,
    pub filter: Option<String>,
    pub record_limit: Option<u64>,
    pub records_processed: u64,
    pub records_failed: u64,
    pub not_attempted: Vec<String>,
}

/// Chapter 5's row (§7.3): an observation a reader needs before any
/// conclusion, each citing what backs it.
pub struct KeyObservation {
    /// `OBS-001`, numbered in presentation order.
    pub id: String,
    pub description: String,
    pub severity: String,
    pub confidence: String,
    pub evidence: Vec<(EvidenceId, EvidenceRef)>,
}

/// Chapter 7's row (§8.7): one anomaly, grouped with what it cites.
pub struct AnomalySummaryRow {
    pub id: String,
    pub kind: String,
    pub severity: String,
    /// How many rule findings folded into this anomaly.
    pub count: usize,
    pub evidence: Vec<(EvidenceId, EvidenceRef)>,
}

/// Chapter 8's row (§8.9): one diagnosis conclusion with both sides of its
/// evidence and the hypotheses it beat.
pub struct FindingSummaryRow {
    pub id: String,
    pub domain: String,
    pub title: String,
    pub description: String,
    pub confidence: String,
    pub supporting: Vec<(EvidenceId, EvidenceRef)>,
    pub counter: Vec<(EvidenceId, EvidenceRef)>,
    pub competing_hypotheses: Vec<String>,
    pub limitations: Vec<String>,
}

/// The hypothesis rows chapter 8 lists beside the findings.
pub struct HypothesisSummaryRow {
    pub id: String,
    pub title: String,
    pub domain: String,
    pub status: String,
}

/// Chapter 9's row (§8.8, §13.1): one evidence id, what it points at, and
/// which findings stand on it.
pub struct EvidenceSummaryRow {
    pub id: String,
    /// The evidence type, when registered. `UNKNOWN` is stated, not guessed
    /// (§12.2).
    pub kind: String,
    pub packets: Vec<EvidenceRef>,
    pub related_findings: Vec<String>,
}

/// Chapter 10's row: what the capture cannot show, stated before any
/// recommendation (REQ-007 §10).
pub struct LimitationRow {
    pub kind: String,
    pub explanation: String,
}

/// Chapter 11's row (§8.10): a next step tied to the finding or limitation
/// that justifies it — never detached advice.
pub struct RecommendationRow {
    pub kind: String,
    pub text: String,
    /// What justifies the advice: `FINDING ff-…` or a limitation reference.
    pub source: String,
    pub evidence: Vec<(EvidenceId, EvidenceRef)>,
}

/// One chapter's presence in the document (§8.1, §17).
#[derive(Clone, Copy, Debug)]
pub struct ReportChapter {
    pub section: ReportSection,
    pub state: ChapterState,
}

/// Whether a chapter rendered, or why its input never arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChapterState {
    Rendered,
    Unavailable(&'static str),
}

impl TroubleshootingReport {
    /// The twelve chapters, in presentation order, each stating whether it
    /// rendered or why it could not. The list is complete by construction: a
    /// silently missing chapter would read as a clean capture where nothing
    /// ran.
    pub fn chapters(&self) -> Vec<ReportChapter> {
        ReportSection::ALL
            .iter()
            .copied()
            .map(|section| {
                let state = match section {
                    ReportSection::OverallAssessment if !self.diagnosis_ran => {
                        ChapterState::Unavailable("未执行诊断：无法给出捕获级总体判定")
                    }
                    ReportSection::FaultDiagnosis if !self.diagnosis_ran => {
                        ChapterState::Unavailable("未执行诊断：无假设、反证与结论可陈述")
                    }
                    ReportSection::Recommendations if !self.diagnosis_ran => {
                        ChapterState::Unavailable("未执行诊断：不提供脱离诊断事实的泛化建议")
                    }
                    _ => ChapterState::Rendered,
                };
                ReportChapter { section, state }
            })
            .collect()
    }
}

/// The validation outcome (§10.2). An error stops the report from shipping;
/// a warning must be reflected in the report's own limitation statements.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    /// When validation ran. `None` states that no clock was injected —
    /// unknown is never fabricated (§12.2).
    pub validated_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AnomalyEntityReference, ConfidenceLevel, EventSource, EventType, Severity, TimelineEvent,
        TimelineEventId, TimelineId, TimelineQuality, TimelineScope,
    };

    fn sample() -> TroubleshootingReport {
        TroubleshootingReport {
            report_id: "report-diag-001".to_owned(),
            report_version: REPORT_VERSION,
            analysis_id: "diag-001".to_owned(),
            capture_id: "a.pcap".to_owned(),
            overall_status: "FAULT_IDENTIFIED".to_owned(),
            diagnosis_ran: true,
            executive: ExecutiveSummary {
                status: "FAULT_IDENTIFIED".to_owned(),
                state_line: "定位到路径不可达".to_owned(),
                primary_finding: Some(PrimaryFindingDigest {
                    title: "TCP 连接建立失败".to_owned(),
                    domain: "NETWORK_PATH".to_owned(),
                    confidence: "medium".to_owned(),
                }),
                anomaly_count: 1,
                finding_count: 1,
            },
            capture_information: CaptureInformation {
                capture_id: "a.pcap".to_owned(),
                file_format: Some("pcap".to_owned()),
                packet_count: 10,
                observed_time_range: None,
                grade: CaptureQualityGrade::Good,
                limitations: Vec::new(),
            },
            analysis_scope: AnalysisScopeStatement {
                capture_id: "a.pcap".to_owned(),
                filter: None,
                record_limit: None,
                records_processed: 10,
                records_failed: 0,
                not_attempted: Vec::new(),
            },
            key_observations: Vec::new(),
            timeline: Timeline::new(
                TimelineId::new("timeline-diag-001").expect("valid id"),
                "diag-001",
                "a.pcap",
                TimelineScope::Capture,
                Vec::new(),
                TimelineQuality::High,
            )
            .expect("valid timeline"),
            anomaly_summary: Vec::new(),
            fault_findings: Vec::new(),
            hypotheses: Vec::new(),
            evidence_summary: Vec::new(),
            diagnostic_limitations: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    #[test]
    fn the_twelve_chapters_are_always_present_in_order() {
        let report = sample();
        let chapters = report.chapters();
        assert_eq!(chapters.len(), 12);
        for (index, chapter) in chapters.iter().enumerate() {
            assert_eq!(chapter.section.number(), (index + 1) as u8);
        }
        for chapter in &chapters {
            assert_eq!(chapter.state, ChapterState::Rendered, "{chapter:?}");
        }
    }

    #[test]
    fn chapters_without_a_diagnosis_state_why_their_input_never_arrived() {
        let mut report = sample();
        report.diagnosis_ran = false;
        report.overall_status = "PARTIAL_ANALYSIS".to_owned();
        let chapters = report.chapters();
        let unavailable: Vec<_> = chapters
            .iter()
            .filter(|chapter| chapter.state != ChapterState::Rendered)
            .collect();
        assert_eq!(
            unavailable
                .iter()
                .map(|chapter| chapter.section)
                .collect::<Vec<_>>(),
            vec![
                ReportSection::OverallAssessment,
                ReportSection::FaultDiagnosis,
                ReportSection::Recommendations,
            ]
        );
        // 显式缺席都带原因——不是空字符串的沉默。
        for chapter in &unavailable {
            let ChapterState::Unavailable(reason) = chapter.state else {
                unreachable!("filtered above");
            };
            assert!(!reason.is_empty());
        }
        // 捕获信息、时间线与限制章不受影响：它们的信息仍然成立。
        for section in [
            ReportSection::CaptureInformation,
            ReportSection::CommunicationTimeline,
            ReportSection::DiagnosticLimitations,
        ] {
            let chapter = chapters
                .iter()
                .find(|chapter| chapter.section == section)
                .expect("chapter present");
            assert_eq!(chapter.state, ChapterState::Rendered);
        }
    }

    #[test]
    fn the_format_version_is_stable() {
        assert_eq!(REPORT_VERSION, "1.0");
        assert_eq!(sample().report_version, "1.0");
        // 报告文档自身不携带时间线事件类型以外的推断：章节状态只是枚举。
        let event = TimelineEvent::new(
            TimelineEventId::new("evt-0001").expect("valid id"),
            None,
            EventType::FaultFindingCreated,
            EventSource::Diagnostic,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".to_owned(),
            },
            "诊断结论",
            Vec::new(),
            Severity::Info,
            ConfidenceLevel::Unassessable,
            1,
        )
        .expect("valid event");
        assert_eq!(event.sequence, 1);
    }
}
