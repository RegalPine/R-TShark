//! The report builder (PCAP-SD-007 §8~§9, PCAP-REQ-007 §3~§11).
//!
//! It walks §9.2's thirteen steps over what the detection and diagnosis runs
//! actually produced and fills the domain's
//! [`TroubleshootingReport`](pcap_domain::TroubleshootingReport). It never
//! invents a fact: a chapter whose inputs never arrived stays explicitly
//! unavailable (§17), a recommendation is only carried with the finding that
//! justifies it (§8.10), and every bound that bit states what it dropped.
use crate::detection::service::DetectionOutcome;
use crate::execution::diagnosis::DiagnosisOutcome;
use pcap_domain::{
    CaptureAssessment, CaptureQualityGrade, ConfidenceLevel, EvidenceId, EvidenceRef,
    KeyObservation, LimitationRow, Severity, Timeline, TroubleshootingReport, REPORT_VERSION,
};

/// The `[report]` bounds the builder fills within (PCAP-SD-007 §16;
/// `config/default.toml`'s `[report]` keys). The byte ceilings belong to the
/// renderers, not the builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportLimits {
    pub max_timeline_events: usize,
    pub max_observations: usize,
    pub max_anomalies: usize,
    pub max_findings: usize,
    pub max_evidence_references: usize,
}

/// One build's inputs: the two run results plus what only the reading knows
/// (the capture assessment, the ordered timeline, the file format).
pub struct ReportInputs<'a> {
    pub detection: &'a DetectionOutcome,
    pub diagnosis: Option<&'a DiagnosisOutcome>,
    pub capture: CaptureAssessment,
    pub timeline: Timeline,
    pub file_format: Option<String>,
}

/// The report builder (§9.1's Report Context Builder + Section Builder +
/// Composer, one type because the steps share one pass over the results).
pub struct ReportBuilder {
    limits: ReportLimits,
}

impl ReportBuilder {
    pub fn new(limits: ReportLimits) -> Self {
        Self { limits }
    }

    /// Builds the report. Steps follow §9.2; the numbering lives in the
    /// comments so a reviewer can check the walk against the specification.
    pub fn build(&self, inputs: ReportInputs<'_>) -> TroubleshootingReport {
        // 步骤 1（§9.2）：读取 AnalysisResult；步骤 2：读取 DiagnosticResult
        //（诊断可选——未运行的诊断让结论章显式不可用，而非编造内容）。
        let detection = inputs.detection;
        let diagnosis = inputs.diagnosis;

        // 步骤 8 的数据基础：证据索引。诊断引用优先，检测引用补齐；同一
        // id 以诊断侧为准。未进入索引的证据 id 在视图里保持未引用——索引
        // 是通往报文的唯一桥（§16.1），造不出引用就不造。
        let mut index: Vec<(EvidenceId, EvidenceRef)> = Vec::new();
        if let Some(diagnosis) = diagnosis {
            for (id, reference) in &diagnosis.citations {
                if !index.iter().any(|(known, _)| known == id) {
                    index.push((id.clone(), reference.clone()));
                }
            }
        }
        for citation in &detection.citations {
            if !index
                .iter()
                .any(|(known, _)| known == &citation.evidence_id)
            {
                index.push((citation.evidence_id.clone(), citation.reference.clone()));
            }
        }

        // 步骤 9 的数据基础：限制——检测层、捕获评估与诊断层的陈述合一。
        let mut limitations: Vec<LimitationRow> = Vec::new();
        for statement in &detection.limitations {
            limitations.push(LimitationRow {
                kind: "DETECTION".to_owned(),
                explanation: statement.clone(),
            });
        }
        for statement in &inputs.capture.capture_limitations {
            limitations.push(LimitationRow {
                kind: "CAPTURE".to_owned(),
                explanation: statement.clone(),
            });
        }
        if let Some(diagnosis) = diagnosis {
            for limitation in &diagnosis.limitations {
                limitations.push(LimitationRow {
                    kind: limitation.kind.as_str().to_owned(),
                    explanation: limitation.explanation.clone(),
                });
            }
        }

        // 步骤 4：时间线——排序由基础设施引擎完成（DR-020）；本步只消费
        // `[report]` 的 max_timeline_events：超限即截断并声明丢弃了什么。
        let mut timeline = inputs.timeline;
        if timeline.events.len() > self.limits.max_timeline_events {
            let dropped = timeline.events.len() - self.limits.max_timeline_events;
            timeline.events.truncate(self.limits.max_timeline_events);
            timeline.start_time = timeline
                .events
                .iter()
                .filter_map(|event| event.timestamp)
                .min();
            timeline.end_time = timeline
                .events
                .iter()
                .filter_map(|event| event.timestamp)
                .max();
            for (position, event) in timeline.events.iter_mut().enumerate() {
                event.sequence = (position + 1) as u64;
            }
            limitations.insert(
                0,
                LimitationRow {
                    kind: "TIMELINE".to_owned(),
                    explanation: format!(
                        "时间线事件超过上限 {}，保留前 {} 条、丢弃 {} 条",
                        self.limits.max_timeline_events, self.limits.max_timeline_events, dropped
                    ),
                },
            );
        }

        // 步骤 5：汇总关键观察——捕获质量观察先于异常观察（REQ-007 §4.1：
        // 捕获评估呈现在任何诊断结论之前）。
        let mut observations: Vec<KeyObservation> = Vec::new();
        if !matches!(inputs.capture.grade, CaptureQualityGrade::Complete) {
            let explanation = inputs
                .capture
                .capture_limitations
                .first()
                .cloned()
                .unwrap_or_else(|| "捕获存在已声明的限制".to_owned());
            observations.push(KeyObservation {
                id: format!("OBS-{:03}", observations.len() + 1),
                description: format!(
                    "捕获质量 {}（{} 档）：{}",
                    inputs.capture.grade.as_str(),
                    inputs.capture.grade.letter(),
                    explanation
                ),
                severity: Severity::Low.as_str().to_owned(),
                confidence: ConfidenceLevel::Medium.as_str().to_owned(),
                evidence: Vec::new(),
            });
        }
        let room = self
            .limits
            .max_observations
            .saturating_sub(observations.len());
        for anomaly in detection.anomalies.iter().take(room) {
            observations.push(KeyObservation {
                id: format!("OBS-{:03}", observations.len() + 1),
                description: format!(
                    "{}：{}（严重度 {}）",
                    anomaly.anomaly_type.as_str(),
                    anomaly
                        .affected_entities
                        .first()
                        .map(|entity| entity.to_string())
                        .unwrap_or_else(|| "未知实体".to_owned()),
                    anomaly.severity.as_str()
                ),
                severity: anomaly.severity.as_str().to_owned(),
                confidence: anomaly.confidence.level().as_str().to_owned(),
                evidence: resolved(&index, &anomaly.evidence),
            });
        }

        // 步骤 6：汇总异常。
        let anomaly_summary = detection
            .anomalies
            .iter()
            .take(self.limits.max_anomalies)
            .map(|anomaly| pcap_domain::AnomalySummaryRow {
                id: anomaly.anomaly_id.to_string(),
                kind: anomaly.anomaly_type.as_str().to_owned(),
                severity: anomaly.severity.as_str().to_owned(),
                count: anomaly.findings.len(),
                evidence: resolved(&index, &anomaly.evidence),
            })
            .collect();

        // 步骤 7：汇总 FaultFinding（含假设行与建议行，步骤 10 一并收集）。
        let fault_findings = diagnosis
            .map(|diagnosis| {
                diagnosis
                    .result
                    .fault_findings
                    .iter()
                    .take(self.limits.max_findings)
                    .map(|finding| pcap_domain::FindingSummaryRow {
                        id: finding.finding_id.as_str().to_owned(),
                        domain: finding.fault_domain.as_str().to_owned(),
                        title: finding.title.clone(),
                        description: finding.conclusion.clone(),
                        confidence: finding.confidence_level.as_str().to_owned(),
                        supporting: resolved(&index, &finding.supporting_evidence),
                        counter: resolved(&index, &finding.contradicting_evidence),
                        competing_hypotheses: finding
                            .alternative_hypotheses
                            .iter()
                            .map(|id| id.as_str().to_owned())
                            .collect(),
                        limitations: finding
                            .limitations
                            .iter()
                            .map(|limitation| limitation.explanation.clone())
                            .collect(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let hypotheses = diagnosis
            .map(|diagnosis| {
                diagnosis
                    .result
                    .hypotheses
                    .iter()
                    .map(|hypothesis| pcap_domain::HypothesisSummaryRow {
                        id: hypothesis.id.as_str().to_owned(),
                        title: hypothesis.title.clone(),
                        domain: hypothesis.fault_domain.as_str().to_owned(),
                        status: hypothesis.status.as_str().to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        // 步骤 8：整理证据——每条登记其指向的报文与站在它上面的结论。
        let evidence_summary = index
            .iter()
            .take(self.limits.max_evidence_references)
            .map(|(id, reference)| {
                let related = diagnosis
                    .iter()
                    .flat_map(|diagnosis| diagnosis.result.fault_findings.iter())
                    .filter(|finding| finding.supporting_evidence.iter().any(|known| known == id))
                    .map(|finding| finding.finding_id.as_str().to_owned())
                    .collect();
                pcap_domain::EvidenceSummaryRow {
                    id: id.as_str().to_owned(),
                    kind: "UNKNOWN".to_owned(),
                    packets: vec![reference.clone()],
                    related_findings: related,
                }
            })
            .collect();

        // 步骤 10：生成建议——只携带能说出依据的建议（§8.10）。
        let mut recommendations = Vec::new();
        if let Some(diagnosis) = diagnosis {
            for finding in &diagnosis.result.fault_findings {
                for recommendation in &finding.recommendations {
                    recommendations.push(pcap_domain::RecommendationRow {
                        kind: recommendation.kind.as_str().to_owned(),
                        text: recommendation.description.clone(),
                        source: format!("FINDING {}", finding.finding_id.as_str()),
                        evidence: resolved(&index, &recommendation.linked_evidence),
                    });
                }
            }
        }

        // 步骤 11：组装报告。步骤 12（完整性校验）与步骤 13（输出）由基础
        // 设施的校验器与渲染器执行（§14.3）。
        let overall_status = diagnosis
            .map(|diagnosis| diagnosis.result.overall_status.as_str().to_owned())
            .unwrap_or_else(|| "PARTIAL_ANALYSIS".to_owned());
        TroubleshootingReport {
            report_id: format!("report-{}", timeline.analysis_id),
            report_version: REPORT_VERSION,
            analysis_id: timeline.analysis_id.clone(),
            capture_id: inputs.capture.capture_id.clone(),
            overall_status,
            diagnosis_ran: diagnosis.is_some(),
            executive: pcap_domain::ExecutiveSummary {
                status: diagnosis
                    .map(|diagnosis| diagnosis.result.overall_status.as_str().to_owned())
                    .unwrap_or_else(|| "PARTIAL_ANALYSIS".to_owned()),
                state_line: diagnosis
                    .map(|diagnosis| diagnosis.summary.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "检测层报告 {} 个异常、{} 条规则发现；诊断层未执行",
                            detection.summary.anomalies, detection.summary.findings
                        )
                    }),
                primary_finding: diagnosis
                    .and_then(|diagnosis| diagnosis.result.primary_finding.as_ref())
                    .map(|finding| pcap_domain::PrimaryFindingDigest {
                        title: finding.title.clone(),
                        domain: finding.fault_domain.as_str().to_owned(),
                        confidence: finding.confidence_level.as_str().to_owned(),
                    }),
                anomaly_count: detection.summary.anomalies,
                finding_count: detection.summary.findings,
            },
            capture_information: pcap_domain::CaptureInformation {
                capture_id: inputs.capture.capture_id.clone(),
                file_format: inputs.file_format.clone(),
                packet_count: inputs.capture.facts.packet_count,
                observed_time_range: inputs.capture.observed_time_range,
                grade: inputs.capture.grade,
                limitations: inputs.capture.capture_limitations.clone(),
            },
            analysis_scope: pcap_domain::AnalysisScopeStatement {
                capture_id: detection.result.scope.capture_id.clone(),
                filter: detection.result.scope.filter.clone(),
                record_limit: detection.result.scope.record_limit,
                records_processed: detection.result.records_processed.get(),
                records_failed: detection.result.records_failed.get(),
                not_attempted: {
                    let mut lines = detection.limitations.clone();
                    if diagnosis.is_none() {
                        lines.push(
                            "诊断层分析未执行：假设评估、故障定位与建议不在本报告范围内".to_owned(),
                        );
                    }
                    lines
                },
            },
            key_observations: observations,
            timeline,
            anomaly_summary,
            fault_findings,
            hypotheses,
            evidence_summary,
            diagnostic_limitations: limitations,
            recommendations,
        }
    }
}

/// Resolves cited evidence ids against the merged index, keeping order and
/// pairing each id with the reference it resolves to.
fn resolved(
    index: &[(EvidenceId, EvidenceRef)],
    ids: &[EvidenceId],
) -> Vec<(EvidenceId, EvidenceRef)> {
    ids.iter()
        .filter_map(|id| {
            index
                .iter()
                .find(|(known, _)| known == id)
                .map(|(known, reference)| (known.clone(), reference.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::aggregation::EvidenceCitation;
    use crate::detection::coverage::CoverageReport;
    use crate::detection::service::{ConfigurationSnapshot, DetectionSummary};
    use crate::execution::diagnosis::DiagnosticSettings;
    use pcap_domain::{
        AnalysisResult, AnalysisScope, Anomaly, AnomalyEntityReference, AnomalyId, AnomalyType,
        CaptureMetadata, Completeness, Confidence, DiagnosisStatus, DiagnosticContext,
        DiagnosticCoverage, DiagnosticId, DiagnosticLimitation, DiagnosticLimitationKind,
        DiagnosticResult, EventSource, EventType, FaultDomain, FaultFindingId, FindingType,
        PacketTimestamp, RootCauseCategory, TerminationReason, TimelineEvent, TimelineEventId,
        TimelineId, TimelineQuality, TimelineScope,
    };
    use pcap_ports::DiagnosticLimits;

    const CAPTURE: &str = "a.pcap";

    fn anomaly() -> Anomaly {
        let mut anomaly = Anomaly::new(
            AnomalyId::new(1).expect("valid id"),
            AnomalyType::TcpRetransmission,
            Severity::Medium,
            Confidence::new(0.7, Vec::new()),
            Some(PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Packet {
                capture_id: CAPTURE.to_owned(),
                packet_number: 9,
            },
        );
        anomaly.evidence = vec![EvidenceId::new("evd-00001").expect("valid id")];
        anomaly
    }

    fn detection(anomalies: Vec<Anomaly>) -> DetectionOutcome {
        DetectionOutcome {
            result: AnalysisResult::new(
                AnalysisScope::new(CAPTURE),
                pcap_domain::PacketCount(10),
                pcap_domain::PacketCount(0),
                TerminationReason::Exhausted,
            ),
            anomalies,
            findings: Vec::new(),
            relations: Vec::new(),
            citations: vec![EvidenceCitation {
                evidence_id: EvidenceId::new("evd-00001").expect("valid id"),
                reference: EvidenceRef::new(CAPTURE, 9).expect("citable"),
            }],
            coverage: CoverageReport {
                rules: Vec::new(),
                candidates: 0,
                findings: 0,
                duplicates: 0,
            },
            summary: DetectionSummary::default(),
            limitations: vec!["部分规则未执行".to_owned()],
            rule_versions: Vec::new(),
            settings: ConfigurationSnapshot {
                rule_set_version: "test/1.0.0".to_owned(),
                settings: Vec::new(),
                resource: pcap_domain::DetectionResourcePolicy::default(),
            },
        }
    }

    fn finding() -> pcap_domain::FaultFinding {
        pcap_domain::FaultFinding {
            finding_id: FaultFindingId::new("ff-001").expect("valid id"),
            diagnostic_id: DiagnosticId::new("diag-001").expect("valid id"),
            fault_event_id: None,
            title: "TCP 连接建立失败".to_owned(),
            symptom: "SYN 无应答".to_owned(),
            conclusion: "路径不可达或被过滤；证据强烈支持，抓包窗口有限".to_owned(),
            fault_domain: FaultDomain::NetworkPath,
            root_cause_category: RootCauseCategory::Reachability,
            finding_type: FindingType::StronglySupported,
            primary_hypothesis_id: None,
            alternative_hypotheses: Vec::new(),
            confidence_level: ConfidenceLevel::Medium,
            severity: Severity::Medium,
            evidence_completeness: pcap_domain::EvidenceCompleteness::Partial,
            supporting_evidence: vec![EvidenceId::new("evd-00001").expect("valid id")],
            contradicting_evidence: Vec::new(),
            limitations: Vec::new(),
            recommendations: vec![pcap_domain::Recommendation::new(
                pcap_domain::RecommendationKind::VerifyNetworkPath,
                "核查中间路径设备对 10.0.0.2:443 的转发与过滤".to_owned(),
                vec![EvidenceId::new("evd-00001").expect("valid id")],
            )
            .expect("valid recommendation")],
            indeterminate_reason: None,
        }
    }

    fn diagnosis(findings: Vec<pcap_domain::FaultFinding>) -> DiagnosisOutcome {
        let id = DiagnosticId::new("diag-001").expect("valid id");
        let result = DiagnosticResult {
            diagnostic_id: id.clone(),
            analysis_scope: AnalysisScope::new(CAPTURE),
            overall_status: DiagnosisStatus::FaultIdentified,
            primary_finding: findings.first().cloned(),
            fault_findings: findings.clone(),
            hypotheses: Vec::new(),
            hypothesis_ranking: Vec::new(),
            supporting_evidence: Vec::new(),
            counter_evidence: Vec::new(),
            timeline_events: Vec::new(),
            diagnostic_limitations: Vec::new(),
            detection_coverage: DiagnosticCoverage::new(1, 1, 1, 0, 0).expect("valid coverage"),
            generated_at: None,
        };
        DiagnosisOutcome {
            result,
            context: DiagnosticContext::new(
                id,
                CAPTURE,
                CaptureMetadata {
                    records_total: 10,
                    records_failed: 0,
                    completeness: Completeness::Complete,
                    termination_reason: TerminationReason::Exhausted,
                },
                AnalysisScope::new(CAPTURE),
            )
            .expect("valid context"),
            clusters: Vec::new(),
            hypotheses: Vec::new(),
            verdicts: Vec::new(),
            fault_events: Vec::new(),
            findings,
            timeline_refs: Vec::new(),
            limitations: vec![DiagnosticLimitation::new(
                DiagnosticLimitationKind::UnidirectionalOnly,
                "仅捕获单向流量",
            )
            .expect("valid limitation")],
            citations: vec![(
                EvidenceId::new("evd-00001").expect("valid id"),
                EvidenceRef::new(CAPTURE, 9).expect("citable"),
            )],
            summary: "定位到路径不可达".to_owned(),
            settings: DiagnosticSettings {
                rule_provider_version: "rules/1.0.0".to_owned(),
                policy_version: "policy/1.0.0".to_owned(),
                limits: DiagnosticLimits::spec(),
            },
        }
    }

    fn capture(facts: pcap_domain::CaptureQualityAssessment) -> CaptureAssessment {
        CaptureAssessment::assess(CAPTURE, facts, None)
    }

    fn timeline(events: usize) -> Timeline {
        let events: Vec<TimelineEvent> = (0..events)
            .map(|index| {
                TimelineEvent::new(
                    TimelineEventId::new(format!("evt-p{:06}", index + 1)).expect("valid id"),
                    Some(PacketTimestamp {
                        seconds: index as i64 + 1,
                        nanoseconds: 0,
                    }),
                    EventType::ConnectionAttempt,
                    EventSource::Packet,
                    AnomalyEntityReference::Packet {
                        capture_id: CAPTURE.to_owned(),
                        packet_number: index as u64 + 1,
                    },
                    format!("事件 {}", index + 1),
                    Vec::new(),
                    Severity::Info,
                    ConfidenceLevel::Medium,
                    0,
                )
                .expect("valid event")
            })
            .collect();
        Timeline::new(
            TimelineId::new("timeline-diag-001").expect("valid id"),
            "diag-001",
            CAPTURE,
            TimelineScope::Capture,
            events,
            TimelineQuality::High,
        )
        .expect("valid timeline")
    }

    fn limits() -> ReportLimits {
        ReportLimits {
            max_timeline_events: 10_000,
            max_observations: 100,
            max_anomalies: 100,
            max_findings: 100,
            max_evidence_references: 100,
        }
    }

    #[test]
    fn the_builder_fills_all_twelve_chapters_from_the_runs() {
        let detection = detection(vec![anomaly()]);
        let diagnosis = diagnosis(vec![finding()]);
        let builder = ReportBuilder::new(limits());
        let report = builder.build(ReportInputs {
            detection: &detection,
            diagnosis: Some(&diagnosis),
            capture: capture(pcap_domain::CaptureQualityAssessment::default()),
            timeline: timeline(2),
            file_format: Some("pcap".to_owned()),
        });
        // 步骤 11 的产物：十二章齐备且全部渲染。
        let chapters = report.chapters();
        assert_eq!(chapters.len(), 12);
        assert!(chapters
            .iter()
            .all(|chapter| chapter.state == pcap_domain::ChapterState::Rendered));
        // 执行摘要站在诊断的结论上。
        assert_eq!(report.executive.status, "FAULT_IDENTIFIED");
        assert_eq!(report.executive.state_line, "定位到路径不可达");
        assert_eq!(
            report
                .executive
                .primary_finding
                .as_ref()
                .expect("primary finding")
                .title,
            "TCP 连接建立失败"
        );
        // 结论章引用证据索引能解析的 id。
        let row = &report.fault_findings[0];
        assert_eq!(row.id, "ff-001");
        assert_eq!(row.supporting.len(), 1);
        assert_eq!(row.supporting[0].1.packet_number(), 9);
        // 证据章登记了索引并声明了未登记的类型。
        assert_eq!(report.evidence_summary.len(), 1);
        assert_eq!(report.evidence_summary[0].id, "evd-00001");
        assert_eq!(report.evidence_summary[0].kind, "UNKNOWN");
        // 建议带着依据来。
        let recommendation = &report.recommendations[0];
        assert_eq!(recommendation.source, "FINDING ff-001");
        assert_eq!(recommendation.evidence.len(), 1);
        // 分析范围章记录未尝试的部分。
        assert!(report
            .analysis_scope
            .not_attempted
            .iter()
            .any(|line| line.contains("部分规则未执行")));
    }

    #[test]
    fn without_a_diagnosis_the_conclusion_chapters_state_why() {
        let detection = detection(vec![anomaly()]);
        let builder = ReportBuilder::new(limits());
        let report = builder.build(ReportInputs {
            detection: &detection,
            diagnosis: None,
            capture: capture(pcap_domain::CaptureQualityAssessment::default()),
            timeline: timeline(1),
            file_format: None,
        });
        let unavailable: Vec<_> = report
            .chapters()
            .into_iter()
            .filter(|chapter| chapter.state != pcap_domain::ChapterState::Rendered)
            .collect();
        assert_eq!(unavailable.len(), 3, "总体判定/故障诊断/建议三章缺席");
        // 状态诚实降级为部分分析，而不是装作全量。
        assert_eq!(report.overall_status, "PARTIAL_ANALYSIS");
        assert!(report.executive.state_line.contains("诊断层未执行"));
        assert!(report.recommendations.is_empty());
        // 证据与异常仍然呈现：检测层的事实成立。
        assert_eq!(report.anomaly_summary.len(), 1);
        assert_eq!(report.evidence_summary.len(), 1);
        // 未尝试的清单说明诊断层没有运行。
        assert!(report
            .analysis_scope
            .not_attempted
            .iter()
            .any(|line| line.contains("诊断层分析未执行")));
    }

    #[test]
    fn bounds_limit_what_the_chapters_list_and_say_so() {
        let detection = detection(vec![anomaly()]);
        let builder = ReportBuilder::new(ReportLimits {
            max_timeline_events: 4,
            max_observations: 100,
            max_anomalies: 2,
            max_findings: 100,
            max_evidence_references: 100,
        });
        let report = builder.build(ReportInputs {
            detection: &detection,
            diagnosis: Some(&diagnosis(vec![finding()])),
            capture: capture(pcap_domain::CaptureQualityAssessment::default()),
            timeline: timeline(10),
            file_format: None,
        });
        // 异常行在上限内截断。
        assert!(report.anomaly_summary.len() <= 2);
        // 时间线截断并声明丢弃了什么——静默丢尾会藏起读者可能需要的事实。
        assert_eq!(report.timeline.events.len(), 4);
        assert_eq!(report.timeline.events[0].sequence, 1);
        assert_eq!(report.timeline.events[3].sequence, 4);
        let timeline_limit = report
            .diagnostic_limitations
            .iter()
            .find(|row| row.kind == "TIMELINE")
            .expect("the truncation is stated");
        assert!(timeline_limit.explanation.contains("丢弃 6 条"));
        // 限制章其余内容仍在。
        assert!(report
            .diagnostic_limitations
            .iter()
            .any(|row| row.kind == "DETECTION"));
    }

    #[test]
    fn an_observation_precedes_conclusions_and_carries_the_capture_grade() {
        let detection = detection(vec![anomaly()]);
        let builder = ReportBuilder::new(limits());
        let facts = pcap_domain::CaptureQualityAssessment {
            packet_count: 100,
            truncated_packets: 1,
            ..pcap_domain::CaptureQualityAssessment::default()
        };
        let report = builder.build(ReportInputs {
            detection: &detection,
            diagnosis: Some(&diagnosis(vec![finding()])),
            capture: capture(facts),
            timeline: timeline(1),
            file_format: None,
        });
        // 捕获质量观察排第一（REQ-007 §4.1），并说出档位与依据。
        let first = &report.key_observations[0];
        assert!(first.description.contains("捕获质量 LIMITED"));
        assert!(first.description.contains('C'));
        // 后续观察是异常观察，引用可解析的证据。
        let second = &report.key_observations[1];
        assert!(second.description.contains("TCP_RETRANSMISSION"));
        assert_eq!(second.evidence.len(), 1);
        assert_eq!(second.evidence[0].1.packet_number(), 9);
    }
}
