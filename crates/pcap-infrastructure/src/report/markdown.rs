//! The Markdown report renderer (PCAP-SD-007 §11).
//!
//! The template is a straight transcription of §11.2: the twelve chapters in
//! order, the OBS-001 / FINDING-001 / EVD-001 anchors, the timeline and
//! anomaly tables, and an explicit statement for a chapter whose input never
//! arrived (§17) — never a silently missing section. No third-party markdown
//! library: the output is plain text with the template's own tables.
use pcap_domain::{
    ChapterState, DomainError, EvidenceId, EvidenceRef, ReportSection, TroubleshootingReport,
};

use super::json::timestamp_label;

/// Renders the report as Markdown, refusing any output beyond the
/// `[report] max_markdown_bytes` ceiling (§16.2).
pub struct MarkdownRenderer {
    max_bytes: usize,
}

impl MarkdownRenderer {
    pub fn new(max_bytes: usize) -> Self {
        Self { max_bytes }
    }

    pub fn render(&self, report: &TroubleshootingReport) -> Result<String, DomainError> {
        let mut out = String::new();
        out.push_str("# Network Troubleshooting Report\n\n");
        out.push_str(&format!("- Report ID: {}\n", report.report_id));
        out.push_str(&format!("- Format Version: {}\n", report.report_version));
        out.push_str(&format!("- Analysis: {}\n", report.analysis_id));
        out.push_str(&format!("- Capture: {}\n\n", report.capture_id));

        let chapters = report.chapters();
        for chapter in &chapters {
            self.chapter(&mut out, report, chapter.section, chapter.state);
        }

        if out.len() > self.max_bytes {
            return Err(DomainError::InvalidValue {
                field: "markdown_output",
                value: format!(
                    "{} 字节超出 max_markdown_bytes 上限 {}",
                    out.len(),
                    self.max_bytes
                ),
            });
        }
        Ok(out)
    }

    fn chapter(
        &self,
        out: &mut String,
        report: &TroubleshootingReport,
        section: ReportSection,
        state: ChapterState,
    ) {
        out.push_str(&format!(
            "\n## {}. {}\n\n",
            section.number(),
            section.title()
        ));
        if let ChapterState::Unavailable(reason) = state {
            // 显式缺席写进正文——读者拿到的是「不可用」与原因，不是空白。
            out.push_str(&format!("> 本章不可用：{reason}\n"));
            return;
        }
        match section {
            ReportSection::ExecutiveSummary => {
                out.push_str(&format!("- Status: {}\n", report.executive.status));
                out.push_str(&format!("- 结论一句话：{}\n", report.executive.state_line));
                match &report.executive.primary_finding {
                    Some(finding) => out.push_str(&format!(
                        "- 主发现：{}（域 {}，置信 {}）\n",
                        finding.title, finding.domain, finding.confidence
                    )),
                    None => out.push_str("- 主发现：无\n"),
                }
                out.push_str(&format!(
                    "- Anomalies: {} / Findings: {}\n",
                    report.executive.anomaly_count, report.executive.finding_count
                ));
            }
            ReportSection::CaptureInformation => {
                let info = &report.capture_information;
                out.push_str(&format!("- Capture: {}\n", info.capture_id));
                out.push_str(&format!(
                    "- File Format: {}\n",
                    info.file_format.as_deref().unwrap_or("未读出")
                ));
                out.push_str(&format!("- Packet Count: {}\n", info.packet_count));
                out.push_str(&format!(
                    "- Time Range: {}\n",
                    info.observed_time_range
                        .map(|(first, last)| format!(
                            "{} ~ {}",
                            timestamp_label(first),
                            timestamp_label(last)
                        ))
                        .unwrap_or_else(|| "未读出".to_owned())
                ));
                out.push_str(&format!(
                    "- Capture Quality: {}（{} 档）\n",
                    info.grade.as_str(),
                    info.grade.letter()
                ));
                for limitation in &info.limitations {
                    out.push_str(&format!("  - {limitation}\n"));
                }
            }
            ReportSection::AnalysisScope => {
                let scope = &report.analysis_scope;
                out.push_str(&format!("- Capture: {}\n", scope.capture_id));
                out.push_str(&format!(
                    "- Filter: {}\n",
                    scope.filter.as_deref().unwrap_or("无")
                ));
                out.push_str(&format!(
                    "- Record Limit: {}\n",
                    scope
                        .record_limit
                        .map(|limit| limit.to_string())
                        .unwrap_or_else(|| "无".to_owned())
                ));
                out.push_str(&format!(
                    "- Records Processed: {}（失败 {}）\n",
                    scope.records_processed, scope.records_failed
                ));
                if scope.not_attempted.is_empty() {
                    out.push_str("- 未尝试项：无\n");
                }
                for line in &scope.not_attempted {
                    out.push_str(&format!("- 未尝试：{line}\n"));
                }
            }
            ReportSection::OverallAssessment => {
                out.push_str(&format!("- 总体判定：{}\n", report.overall_status));
                out.push_str(&format!("- 判定依据：{}\n", report.executive.state_line));
            }
            ReportSection::KeyObservations => {
                if report.key_observations.is_empty() {
                    out.push_str("（无）\n");
                }
                for observation in &report.key_observations {
                    out.push_str(&format!(
                        "### {}\n\n- {}：{}\n- Severity: {} / Confidence: {}\n- Evidence: {}\n",
                        observation.id,
                        observation.id,
                        observation.description,
                        observation.severity,
                        observation.confidence,
                        cite(&observation.evidence),
                    ));
                }
            }
            ReportSection::CommunicationTimeline => {
                out.push_str(&format!(
                    "- Scope: {} / Quality: {}（排序质量，非诊断置信）\n\n",
                    report.timeline.scope.as_str(),
                    report.timeline.quality.as_str()
                ));
                if report.timeline.events.is_empty() {
                    out.push_str("（无事件）\n");
                    return;
                }
                out.push_str("| Time | Event | Entity | Evidence |\n");
                out.push_str("|---|---|---|---|\n");
                for event in &report.timeline.events {
                    out.push_str(&format!(
                        "| {} | {} | {} | {} |\n",
                        event
                            .timestamp
                            .map(timestamp_label)
                            .unwrap_or_else(|| "未读出".to_owned()),
                        event.description,
                        event.entity_reference,
                        event
                            .evidence_references
                            .iter()
                            .map(|reference| format!(
                                "{} #{}",
                                reference.capture_id(),
                                reference.packet_number()
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            ReportSection::AnomalyAnalysis => {
                if report.anomaly_summary.is_empty() {
                    out.push_str("（无）\n");
                    return;
                }
                out.push_str("| ID | Type | Severity | Count | Evidence |\n");
                out.push_str("|---|---|---|---|---|\n");
                for row in &report.anomaly_summary {
                    out.push_str(&format!(
                        "| {} | {} | {} | {} | {} |\n",
                        row.id,
                        row.kind,
                        row.severity,
                        row.count,
                        cite(&row.evidence)
                    ));
                }
            }
            ReportSection::FaultDiagnosis => {
                if report.fault_findings.is_empty() && report.hypotheses.is_empty() {
                    out.push_str("（无）\n");
                    return;
                }
                for (index, finding) in report.fault_findings.iter().enumerate() {
                    out.push_str(&format!(
                        "### FINDING-{:03} {}\n\n",
                        index + 1,
                        finding.title
                    ));
                    out.push_str(&format!(
                        "- Domain: {} / Finding: {} / Confidence: {}\n",
                        finding.domain, finding.id, finding.confidence
                    ));
                    out.push_str(&format!("- 结论：{}\n", finding.description));
                    out.push_str(&format!("- Supporting: {}\n", cite(&finding.supporting)));
                    out.push_str(&format!("- Counter: {}\n", cite(&finding.counter)));
                    out.push_str(&format!(
                        "- Competing hypotheses: {}\n",
                        if finding.competing_hypotheses.is_empty() {
                            "无".to_owned()
                        } else {
                            finding.competing_hypotheses.join(", ")
                        }
                    ));
                    for limitation in &finding.limitations {
                        out.push_str(&format!("  - {limitation}\n"));
                    }
                }
                if !report.hypotheses.is_empty() {
                    out.push_str("\n| ID | Title | Domain | Status |\n");
                    out.push_str("|---|---|---|---|\n");
                    for row in &report.hypotheses {
                        out.push_str(&format!(
                            "| {} | {} | {} | {} |\n",
                            row.id, row.title, row.domain, row.status
                        ));
                    }
                }
            }
            ReportSection::Evidence => {
                if report.evidence_summary.is_empty() {
                    out.push_str("（无）\n");
                }
                for (index, row) in report.evidence_summary.iter().enumerate() {
                    out.push_str(&format!("### EVD-{:03} {}\n\n", index + 1, row.id));
                    out.push_str(&format!("- Kind: {}\n", row.kind));
                    out.push_str(&format!(
                        "- Packets: {}\n",
                        row.packets
                            .iter()
                            .map(|reference| format!(
                                "{} #{}",
                                reference.capture_id(),
                                reference.packet_number()
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                    out.push_str(&format!(
                        "- Related findings: {}\n",
                        if row.related_findings.is_empty() {
                            "无".to_owned()
                        } else {
                            row.related_findings.join(", ")
                        }
                    ));
                }
            }
            ReportSection::DiagnosticLimitations => {
                if report.diagnostic_limitations.is_empty() {
                    out.push_str("（无）\n");
                }
                for row in &report.diagnostic_limitations {
                    out.push_str(&format!("- [{}] {}\n", row.kind, row.explanation));
                }
            }
            ReportSection::Recommendations => {
                if report.recommendations.is_empty() {
                    out.push_str("（无）\n");
                }
                for row in &report.recommendations {
                    out.push_str(&format!(
                        "- [{}] {}（依据 {}；Evidence: {}）\n",
                        row.kind,
                        row.text,
                        row.source,
                        cite(&row.evidence)
                    ));
                }
            }
            ReportSection::Appendix => {
                out.push_str(&format!("- 报告格式版本：{}\n", report.report_version));
                out.push_str(
                    "- 机器可读视图由 JSON 渲染器输出；本 Markdown 视图与结构化视图分离（§12.2）。\n",
                );
            }
        }
    }
}

/// `evd-00001 (a.pcap #9)` — the citation a reader can follow to the packet.
fn cite(cited: &[(EvidenceId, EvidenceRef)]) -> String {
    if cited.is_empty() {
        return "无".to_owned();
    }
    cited
        .iter()
        .map(|(id, reference)| {
            format!(
                "{} ({} #{})",
                id.as_str(),
                reference.capture_id(),
                reference.packet_number()
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnalysisScopeStatement, CaptureInformation, CaptureQualityGrade, ConfidenceLevel,
        EventSource, EventType, ExecutiveSummary, KeyObservation, PacketTimestamp, Severity,
        Timeline, TimelineEvent, TimelineEventId, TimelineId, TimelineQuality, TimelineScope,
    };

    fn report(diagnosis_ran: bool) -> TroubleshootingReport {
        let event = TimelineEvent::new(
            TimelineEventId::new("evt-p000001").expect("valid id"),
            Some(PacketTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 0,
            }),
            EventType::ConnectionAttempt,
            EventSource::Packet,
            pcap_domain::AnomalyEntityReference::Packet {
                capture_id: "a.pcap".to_owned(),
                packet_number: 9,
            },
            "SYN 发出".to_owned(),
            vec![EvidenceRef::new("a.pcap", 9).expect("citable")],
            Severity::Info,
            ConfidenceLevel::Medium,
            0,
        )
        .expect("valid event");
        TroubleshootingReport {
            report_id: "report-diag-001".to_owned(),
            report_version: pcap_domain::REPORT_VERSION,
            analysis_id: "diag-001".to_owned(),
            capture_id: "a.pcap".to_owned(),
            overall_status: if diagnosis_ran {
                "ANOMALIES_IDENTIFIED".to_owned()
            } else {
                "PARTIAL_ANALYSIS".to_owned()
            },
            diagnosis_ran,
            executive: ExecutiveSummary {
                status: if diagnosis_ran {
                    "ANOMALIES_IDENTIFIED".to_owned()
                } else {
                    "PARTIAL_ANALYSIS".to_owned()
                },
                state_line: "检测层报告 1 个异常".to_owned(),
                primary_finding: None,
                anomaly_count: 1,
                finding_count: 0,
            },
            capture_information: CaptureInformation {
                capture_id: "a.pcap".to_owned(),
                file_format: None,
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
            key_observations: vec![KeyObservation {
                id: "OBS-001".to_owned(),
                description: "捕获质量 GOOD（B 档）".to_owned(),
                severity: Severity::Low.as_str().to_owned(),
                confidence: ConfidenceLevel::Medium.as_str().to_owned(),
                evidence: vec![(
                    EvidenceId::new("evd-00001").expect("valid id"),
                    EvidenceRef::new("a.pcap", 9).expect("citable"),
                )],
            }],
            timeline: Timeline::new(
                TimelineId::new("timeline-diag-001").expect("valid id"),
                "diag-001",
                "a.pcap",
                TimelineScope::Capture,
                vec![event],
                TimelineQuality::High,
            )
            .expect("valid timeline"),
            anomaly_summary: vec![pcap_domain::AnomalySummaryRow {
                id: "1".to_owned(),
                kind: "TCP_RETRANSMISSION".to_owned(),
                severity: Severity::Medium.as_str().to_owned(),
                count: 1,
                evidence: Vec::new(),
            }],
            fault_findings: Vec::new(),
            hypotheses: Vec::new(),
            evidence_summary: vec![pcap_domain::EvidenceSummaryRow {
                id: "evd-00001".to_owned(),
                kind: "UNKNOWN".to_owned(),
                packets: vec![EvidenceRef::new("a.pcap", 9).expect("citable")],
                related_findings: Vec::new(),
            }],
            diagnostic_limitations: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    #[test]
    fn all_twelve_chapters_render_in_order() {
        let text = MarkdownRenderer::new(1 << 22)
            .render(&report(true))
            .expect("renders");
        for section in ReportSection::ALL {
            let heading = format!("## {}. {}", section.number(), section.title());
            assert!(text.contains(&heading), "missing heading: {heading}");
        }
        // 章节次序是模板的一部分（§11.2）。
        let first = text.find("## 1. Executive Summary").expect("chapter 1");
        let last = text.find("## 12. Appendix").expect("chapter 12");
        assert!(first < last);
    }

    #[test]
    fn unavailable_chapters_state_their_reason_inline() {
        let text = MarkdownRenderer::new(1 << 22)
            .render(&report(false))
            .expect("renders");
        for section in [
            ReportSection::OverallAssessment,
            ReportSection::FaultDiagnosis,
            ReportSection::Recommendations,
        ] {
            let heading = format!("## {}. {}", section.number(), section.title());
            let position = text.find(&heading).expect("chapter present");
            // 按字符截断，不在多字节中文字符中间切。
            let rest: String = text[position..].chars().take(160).collect();
            assert!(rest.contains("本章不可用"), "{heading} 缺少不可用声明");
        }
    }

    #[test]
    fn anchors_and_citations_follow_the_template() {
        let text = MarkdownRenderer::new(1 << 22)
            .render(&report(true))
            .expect("renders");
        assert!(text.contains("### OBS-001"));
        assert!(text.contains("evd-00001 (a.pcap #9)"));
        assert!(text.contains("| Time | Event | Entity | Evidence |"));
        assert!(text.contains("| ID | Type | Severity | Count | Evidence |"));
        assert!(text.contains("EVD-"));
    }

    #[test]
    fn the_byte_ceiling_refuses_and_says_so() {
        let error = MarkdownRenderer::new(200)
            .render(&report(true))
            .expect_err("over the ceiling");
        assert!(error.to_string().contains("max_markdown_bytes"));
    }
}
