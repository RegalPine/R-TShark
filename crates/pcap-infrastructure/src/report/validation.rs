//! Report validation (PCAP-SD-007 §10).
//!
//! The twelve §10.1 rules run over the filled document; an error stops the
//! report from shipping (§10.2), a warning must be reflected in the report's
//! own limitation statements. No clock is injected: `validated_at` stays
//! `None` rather than fabricating a moment (§12.2).
use std::collections::BTreeSet;

use pcap_domain::{EvidenceRef, PacketTimestamp, ReportValidationResult, TroubleshootingReport};

/// §10.1 rule 4's six-value status vocabulary (SD-006 §13).
const STATUSES: [&str; 6] = [
    "FAULT_IDENTIFIED",
    "ANOMALIES_IDENTIFIED",
    "NO_ANOMALY_OBSERVED",
    "INDETERMINATE",
    "PARTIAL_ANALYSIS",
    "ANALYSIS_FAILED",
];

/// Runs the twelve rules, in rule order, over the report.
pub fn validate_report(report: &TroubleshootingReport) -> ReportValidationResult {
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // 规则 1：报告身份存在。
    if report.report_id.trim().is_empty() {
        errors.push("规则 1：报告缺少 report_id".to_owned());
    }
    // 规则 2：捕获引用有效。
    if report.capture_id.trim().is_empty() {
        errors.push("规则 2：报告缺少捕获引用 capture_id".to_owned());
    }
    // 规则 3：分析范围明确，且与报告引用同一捕获。
    if report.analysis_scope.capture_id.trim().is_empty() {
        errors.push("规则 3：分析范围未写明捕获".to_owned());
    } else if report.analysis_scope.capture_id != report.capture_id {
        errors.push("规则 3：分析范围的捕获与报告引用不一致".to_owned());
    }
    if report.analysis_scope.records_processed == 0 && report.analysis_scope.records_failed == 0 {
        warnings.push("规则 3：分析范围显示未处理任何记录".to_owned());
    }
    // 规则 4：总体状态在六值词表内。
    if !STATUSES.contains(&report.overall_status.as_str()) {
        errors.push(format!(
            "规则 4：overall_status {} 不在六值词表内",
            report.overall_status
        ));
    }
    // 规则 5：结论引用有效——被点名的竞争假设都列在假设章。
    let hypothesis_ids: BTreeSet<&str> = report
        .hypotheses
        .iter()
        .map(|row| row.id.as_str())
        .collect();
    for finding in &report.fault_findings {
        if finding.id.trim().is_empty() {
            errors.push("规则 5：结论缺少 id".to_owned());
        }
        for hypothesis in &finding.competing_hypotheses {
            if !hypothesis_ids.contains(hypothesis.as_str()) {
                errors.push(format!(
                    "规则 5：结论 {} 引用了未列出的假设 {}",
                    finding.id, hypothesis
                ));
            }
        }
    }
    // 规则 6：每一条证据引用都绑定到报告的捕获且指到具体报文。
    for (context, reference) in references(report) {
        check_reference(&mut errors, &context, &report.capture_id, reference);
    }
    // 规则 7：时间线范围合法——起点不晚于终点，事件时间不越界。
    if let (Some(start), Some(end)) = (report.timeline.start_time, report.timeline.end_time) {
        if later(start, end) {
            errors.push("规则 7：时间线范围起点晚于终点".to_owned());
        }
        for event in &report.timeline.events {
            if let Some(timestamp) = event.timestamp {
                if earlier(timestamp, start) || later(timestamp, end) {
                    errors.push(format!(
                        "规则 7：事件 {} 的时间落在时间线范围之外",
                        event.event_id.as_str()
                    ));
                }
            }
        }
    }
    let timed = report
        .timeline
        .events
        .iter()
        .filter(|event| event.timestamp.is_some())
        .count();
    if timed > 0 && (report.timeline.start_time.is_none() || report.timeline.end_time.is_none()) {
        warnings.push("规则 7：时间线存在带时间的事件，但范围未读出".to_owned());
    }
    // 规则 8：每个事件有来源标识且不重复。
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for event in &report.timeline.events {
        if event.event_id.as_str().trim().is_empty() {
            errors.push("规则 8：时间线事件缺少标识".to_owned());
        }
        if !seen.insert(event.event_id.as_str()) {
            errors.push(format!(
                "规则 8：时间线事件 {} 重复出现",
                event.event_id.as_str()
            ));
        }
    }
    // 规则 9：建议有来源依据，且依据能解析回结论章。
    let finding_ids: BTreeSet<&str> = report
        .fault_findings
        .iter()
        .map(|row| row.id.as_str())
        .collect();
    for recommendation in &report.recommendations {
        if recommendation.source.trim().is_empty() {
            errors.push("规则 9：建议缺少依据来源".to_owned());
        } else if let Some(id) = recommendation.source.strip_prefix("FINDING ") {
            if !finding_ids.contains(id) {
                errors.push(format!("规则 9：建议引用了不存在的结论 {id}"));
            }
        }
    }
    // 规则 10：限制陈述完整——种类与解释都写了。
    for row in &report.diagnostic_limitations {
        if row.kind.trim().is_empty() {
            errors.push("规则 10：限制陈述缺少种类".to_owned());
        }
        if row.explanation.trim().is_empty() {
            errors.push("规则 10：限制陈述缺少解释".to_owned());
        }
    }
    // 规则 11：证据引用可追溯——被引用的 id 都登记在证据章。
    let registered: BTreeSet<&str> = report
        .evidence_summary
        .iter()
        .map(|row| row.id.as_str())
        .collect();
    let mut cited: BTreeSet<&str> = BTreeSet::new();
    for observation in &report.key_observations {
        for (id, _) in &observation.evidence {
            cited.insert(id.as_str());
        }
    }
    for row in &report.anomaly_summary {
        for (id, _) in &row.evidence {
            cited.insert(id.as_str());
        }
    }
    for finding in &report.fault_findings {
        for (id, _) in finding.supporting.iter().chain(finding.counter.iter()) {
            cited.insert(id.as_str());
        }
    }
    for recommendation in &report.recommendations {
        for (id, _) in &recommendation.evidence {
            cited.insert(id.as_str());
        }
    }
    for id in &cited {
        if !registered.contains(id) {
            errors.push(format!("规则 11：证据 {id} 被引用但未登记在证据章"));
        }
    }
    // 规则 12：报告格式版本明确。
    if report.report_version.trim().is_empty() {
        errors.push("规则 12：报告缺少格式版本".to_owned());
    }

    ReportValidationResult {
        valid: errors.is_empty(),
        errors,
        warnings,
        validated_at: None,
    }
}

/// Every packet reference the document carries, with the chapter context that
/// cites it (rule 6's walk).
fn references(report: &TroubleshootingReport) -> Vec<(String, &EvidenceRef)> {
    let mut all = Vec::new();
    for observation in &report.key_observations {
        for (_, reference) in &observation.evidence {
            all.push((format!("观察 {}", observation.id), reference));
        }
    }
    for row in &report.anomaly_summary {
        for (_, reference) in &row.evidence {
            all.push((format!("异常 {}", row.id), reference));
        }
    }
    for finding in &report.fault_findings {
        for (_, reference) in finding.supporting.iter().chain(finding.counter.iter()) {
            all.push((format!("结论 {}", finding.id), reference));
        }
    }
    for recommendation in &report.recommendations {
        for (_, reference) in &recommendation.evidence {
            all.push((format!("建议 {}", recommendation.source), reference));
        }
    }
    for row in &report.evidence_summary {
        for reference in &row.packets {
            all.push((format!("证据 {}", row.id), reference));
        }
    }
    for event in &report.timeline.events {
        for reference in &event.evidence_references {
            all.push((format!("事件 {}", event.event_id.as_str()), reference));
        }
    }
    all
}

fn check_reference(
    errors: &mut Vec<String>,
    context: &str,
    capture_id: &str,
    reference: &EvidenceRef,
) {
    if reference.capture_id() != capture_id {
        errors.push(format!(
            "规则 6：{} 的证据引用绑定到别的捕获 {}",
            context,
            reference.capture_id()
        ));
    }
    if reference.packet_number() == 0 {
        errors.push(format!("规则 6：{context} 的证据引用缺少报文号"));
    }
}

/// Field-wise timestamp comparison: `PacketTimestamp` orders by seconds then
/// nanoseconds, and the report carries no richer clock.
fn earlier(a: PacketTimestamp, b: PacketTimestamp) -> bool {
    a.seconds < b.seconds || (a.seconds == b.seconds && a.nanoseconds < b.nanoseconds)
}

fn later(a: PacketTimestamp, b: PacketTimestamp) -> bool {
    earlier(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnalysisScopeStatement, AnomalySummaryRow, CaptureInformation, CaptureQualityGrade,
        ConfidenceLevel, EventSource, EventType, ExecutiveSummary, FindingSummaryRow,
        KeyObservation, Severity, Timeline, TimelineEvent, TimelineEventId, TimelineId,
        TimelineQuality, TimelineScope,
    };

    fn timestamp(seconds: i64) -> PacketTimestamp {
        PacketTimestamp {
            seconds,
            nanoseconds: 0,
        }
    }

    fn citation(id: &str, packet: u64) -> (pcap_domain::EvidenceId, EvidenceRef) {
        (
            pcap_domain::EvidenceId::new(id).expect("valid id"),
            EvidenceRef::new("a.pcap", packet).expect("citable"),
        )
    }

    fn report() -> TroubleshootingReport {
        let event = TimelineEvent::new(
            TimelineEventId::new("evt-p000001").expect("valid id"),
            Some(timestamp(1_700_000_000)),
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
            overall_status: "ANOMALIES_IDENTIFIED".to_owned(),
            diagnosis_ran: false,
            executive: ExecutiveSummary {
                status: "PARTIAL_ANALYSIS".to_owned(),
                state_line: "检测层报告 1 个异常".to_owned(),
                primary_finding: None,
                anomaly_count: 1,
                finding_count: 0,
            },
            capture_information: CaptureInformation {
                capture_id: "a.pcap".to_owned(),
                file_format: Some("pcap".to_owned()),
                packet_count: 10,
                observed_time_range: Some((timestamp(1_700_000_000), timestamp(1_700_000_060))),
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
                evidence: vec![citation("evd-00001", 9)],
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
            anomaly_summary: vec![AnomalySummaryRow {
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
    fn a_complete_report_passes_all_twelve_rules() {
        let result = validate_report(&report());
        assert!(
            result.valid,
            "errors: {:?}, warnings: {:?}",
            result.errors, result.warnings
        );
        // 未注入时钟：validated_at 保持 None，而不是编造一个时刻（§12.2）。
        assert_eq!(result.validated_at, None);
    }

    #[test]
    fn broken_identity_and_vocabulary_are_errors() {
        let mut report = report();
        report.report_id = String::new();
        report.overall_status = "MAGIC".to_owned();
        let result = validate_report(&report);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("规则 1")));
        assert!(result.errors.iter().any(|e| e.contains("规则 4")));
    }

    #[test]
    fn dangling_hypothesis_and_recommendation_references_are_errors() {
        let mut report = report();
        report.fault_findings = vec![FindingSummaryRow {
            id: "ff-001".to_owned(),
            domain: "NETWORK_PATH".to_owned(),
            title: "标题".to_owned(),
            description: "结论".to_owned(),
            confidence: "medium".to_owned(),
            supporting: Vec::new(),
            counter: Vec::new(),
            competing_hypotheses: vec!["HYP-TCP-404".to_owned()],
            limitations: Vec::new(),
        }];
        let result = validate_report(&report);
        assert!(result.errors.iter().any(|e| e.contains("规则 5")));
        // 建议引用不存在的结论也被规则 9 拦下。
        report.recommendations = vec![pcap_domain::RecommendationRow {
            kind: "VERIFY_NETWORK_PATH".to_owned(),
            text: "核查路径".to_owned(),
            source: "FINDING ff-404".to_owned(),
            evidence: Vec::new(),
        }];
        let result = validate_report(&report);
        assert!(result.errors.iter().any(|e| e.contains("规则 9")));
    }

    #[test]
    fn unregistered_cited_evidence_is_an_error() {
        let mut report = report();
        report.key_observations[0].evidence = vec![citation("evd-00002", 9)];
        let result = validate_report(&report);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("规则 11")));
    }

    #[test]
    fn a_foreign_capture_reference_is_an_error() {
        let mut report = report();
        report.evidence_summary[0].packets = vec![EvidenceRef::new("b.pcap", 1).expect("citable")];
        let result = validate_report(&report);
        assert!(result.errors.iter().any(|e| e.contains("规则 6")));
    }

    #[test]
    fn thin_timelines_warn_instead_of_failing() {
        // 空范围与未处理记录是完整性的弱点——警告，不阻止输出（§10.2）。
        let mut report = report();
        report.analysis_scope.records_processed = 0;
        report.timeline.start_time = None;
        report.timeline.end_time = None;
        let result = validate_report(&report);
        assert!(result.valid);
        assert!(result.warnings.iter().any(|w| w.contains("规则 3")));
        assert!(result.warnings.iter().any(|w| w.contains("规则 7")));
    }
}
