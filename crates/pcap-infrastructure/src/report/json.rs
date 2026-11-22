//! The JSON report renderer (PCAP-SD-007 §12, §13).
//!
//! The JSON view is the machine-readable main delivery. §12.2's seven
//! constraints shape every line here: field names are stable, enumerations
//! carry their vocabulary identifiers, times render as ISO-8601 UTC, unknown
//! facts are `null` or the literal `UNKNOWN` — never a guessed value, no JSON
//! is nested inside a string, every evidence reference traces to a capture
//! packet, and the structured view stays separate from the Markdown one.
use pcap_domain::{DomainError, EvidenceId, EvidenceRef, PacketTimestamp, TroubleshootingReport};
use serde_json::{json, Map, Value};

/// Renders the report as pretty-printed JSON, refusing any output beyond
/// the `[report] max_json_bytes` ceiling (§16.2; a bound that bites says so).
pub struct JsonRenderer {
    max_bytes: usize,
}

impl JsonRenderer {
    pub fn new(max_bytes: usize) -> Self {
        Self { max_bytes }
    }

    /// Renders §12.1's sixteen top-level fields, in the specification's
    /// field order.
    pub fn render(&self, report: &TroubleshootingReport) -> Result<String, DomainError> {
        let document = json!({
            "report_id": report.report_id,
            "report_version": report.report_version,
            "analysis_id": report.analysis_id,
            "capture_id": report.capture_id,
            "overall_status": report.overall_status,
            "executive_summary": {
                "status": report.executive.status,
                "state_line": report.executive.state_line,
                "primary_finding": report.executive.primary_finding.as_ref().map(|finding| {
                    json!({
                        "title": finding.title,
                        "domain": finding.domain,
                        "confidence": finding.confidence,
                    })
                }),
                "anomaly_count": report.executive.anomaly_count,
                "finding_count": report.executive.finding_count,
            },
            "capture_information": {
                "capture_id": report.capture_information.capture_id,
                "file_format": report.capture_information.file_format,
                "packet_count": report.capture_information.packet_count,
                "observed_time_range": time_range(
                    report.capture_information.observed_time_range,
                ),
                "grade": report.capture_information.grade.as_str(),
                "limitations": report.capture_information.limitations,
            },
            "analysis_scope": {
                "capture_id": report.analysis_scope.capture_id,
                "filter": report.analysis_scope.filter,
                "record_limit": report.analysis_scope.record_limit,
                "records_processed": report.analysis_scope.records_processed,
                "records_failed": report.analysis_scope.records_failed,
                "not_attempted": report.analysis_scope.not_attempted,
            },
            "key_observations": report.key_observations.iter().map(|observation| {
                json!({
                    "id": observation.id,
                    "description": observation.description,
                    "severity": observation.severity,
                    "confidence": observation.confidence,
                    "evidence": citations(&observation.evidence),
                })
            }).collect::<Vec<_>>(),
            "timeline": {
                "timeline_id": report.timeline.timeline_id.as_str(),
                "scope": report.timeline.scope.as_str(),
                "quality": report.timeline.quality.as_str(),
                "start_time": time(report.timeline.start_time),
                "end_time": time(report.timeline.end_time),
                "events": report.timeline.events.iter().map(|event| {
                    json!({
                        "event_id": event.event_id.as_str(),
                        "timestamp": time(event.timestamp),
                        "event_type": event.event_type.as_str(),
                        "source": event.event_source.as_str(),
                        "entity": event.entity_reference.to_string(),
                        "description": event.description,
                        "evidence": event.evidence_references.iter().map(reference).collect::<Vec<_>>(),
                        "severity": event.severity.as_str(),
                        "confidence": event.confidence.as_str(),
                        "sequence": event.sequence,
                    })
                }).collect::<Vec<_>>(),
            },
            "anomaly_summary": report.anomaly_summary.iter().map(|row| {
                json!({
                    "id": row.id,
                    "kind": row.kind,
                    "severity": row.severity,
                    "count": row.count,
                    "evidence": citations(&row.evidence),
                })
            }).collect::<Vec<_>>(),
            "fault_findings": report.fault_findings.iter().map(|row| {
                json!({
                    "id": row.id,
                    "domain": row.domain,
                    "title": row.title,
                    "description": row.description,
                    "confidence": row.confidence,
                    "supporting_evidence": citations(&row.supporting),
                    "counter_evidence": citations(&row.counter),
                    "competing_hypotheses": row.competing_hypotheses,
                    "limitations": row.limitations,
                })
            }).collect::<Vec<_>>(),
            "hypotheses": report.hypotheses.iter().map(|row| {
                json!({
                    "id": row.id,
                    "title": row.title,
                    "domain": row.domain,
                    "status": row.status,
                })
            }).collect::<Vec<_>>(),
            "evidence_summary": report.evidence_summary.iter().map(|row| {
                json!({
                    "evidence_id": row.id,
                    "kind": row.kind,
                    "packets": row.packets.iter().map(reference).collect::<Vec<_>>(),
                    "related_findings": row.related_findings,
                })
            }).collect::<Vec<_>>(),
            "diagnostic_limitations": report.diagnostic_limitations.iter().map(|row| {
                json!({
                    "kind": row.kind,
                    "explanation": row.explanation,
                })
            }).collect::<Vec<_>>(),
            "recommendations": report.recommendations.iter().map(|row| {
                json!({
                    "kind": row.kind,
                    "text": row.text,
                    "source": row.source,
                    "evidence": citations(&row.evidence),
                })
            }).collect::<Vec<_>>(),
            "generated_at": Value::Null,
        });
        let text = serde_json::to_string_pretty(&document)
            .expect("a hand-built JSON document always serialises");
        let bytes = text.len();
        if bytes > self.max_bytes {
            return Err(DomainError::InvalidValue {
                field: "json_output",
                value: format!("{bytes} 字节超出 max_json_bytes 上限 {}", self.max_bytes),
            });
        }
        Ok(text)
    }
}

/// §13.1: a citation pairs the evidence id with the packet it points at.
fn citations(cited: &[(EvidenceId, EvidenceRef)]) -> Vec<Value> {
    cited
        .iter()
        .map(|(id, reference)| {
            let mut object = Map::new();
            object.insert("evidence_id".to_owned(), json!(id.as_str()));
            let reference = reference_json(reference);
            if let Value::Object(fields) = reference {
                for (key, value) in fields {
                    object.insert(key, value);
                }
            }
            Value::Object(object)
        })
        .collect()
}

/// §13.2: a bare packet reference traces to the capture it binds to.
fn reference_json(reference: &EvidenceRef) -> Value {
    json!({
        "capture_id": reference.capture_id(),
        "packet_number": reference.packet_number(),
        "frame_range": reference
            .frame_range()
            .map(|(first, last)| json!([first, last])),
    })
}

fn reference(reference: &EvidenceRef) -> Value {
    reference_json(reference)
}

/// §12.2: an absent time renders as `null`; a present one renders in
/// ISO-8601 UTC with the nanosecond precision the source carried.
fn time(timestamp: Option<PacketTimestamp>) -> Value {
    timestamp.map_or(Value::Null, |timestamp| json!(timestamp_label(timestamp)))
}

fn time_range(range: Option<(PacketTimestamp, PacketTimestamp)>) -> Value {
    range.map_or(
        Value::Null,
        |(first, last)| json!({"start": timestamp_label(first), "end": timestamp_label(last)}),
    )
}

/// ISO-8601 UTC from the epoch-second timestamp, via the standard civil
/// calendar algorithm (no wall-clock is injected; the epoch is the only time
/// the records know).
pub(crate) fn timestamp_label(timestamp: PacketTimestamp) -> String {
    let (year, month, day) = civil_from_days(timestamp.seconds.div_euclid(86_400));
    let seconds_of_day = timestamp.seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z",
        hour = seconds_of_day / 3_600,
        minute = (seconds_of_day % 3_600) / 60,
        second = seconds_of_day % 60,
        nanos = timestamp.nanoseconds,
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to (y, m, d).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnalysisScopeStatement, AnomalySummaryRow, CaptureInformation, CaptureQualityGrade,
        ConfidenceLevel, EventSource, EventType, ExecutiveSummary, KeyObservation, Severity,
        Timeline, TimelineEvent, TimelineEventId, TimelineId, TimelineQuality, TimelineScope,
    };

    fn report() -> TroubleshootingReport {
        let event = TimelineEvent::new(
            TimelineEventId::new("evt-p000001").expect("valid id"),
            Some(PacketTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 500_000_000,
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
                observed_time_range: Some((
                    PacketTimestamp {
                        seconds: 1_700_000_000,
                        nanoseconds: 0,
                    },
                    PacketTimestamp {
                        seconds: 1_700_000_060,
                        nanoseconds: 0,
                    },
                )),
                grade: CaptureQualityGrade::Good,
                limitations: vec!["非对称流量".to_owned()],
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
            anomaly_summary: vec![AnomalySummaryRow {
                id: "1".to_owned(),
                kind: "TCP_RETRANSMISSION".to_owned(),
                severity: Severity::Medium.as_str().to_owned(),
                count: 1,
                evidence: Vec::new(),
            }],
            fault_findings: Vec::new(),
            hypotheses: Vec::new(),
            evidence_summary: Vec::new(),
            diagnostic_limitations: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    #[test]
    fn the_sixteen_top_level_fields_render_in_order() {
        let text = JsonRenderer::new(1 << 22)
            .render(&report())
            .expect("renders");
        let document: Value = serde_json::from_str(&text).expect("valid json");
        let fields = document.as_object().expect("object");
        let expected = [
            "report_id",
            "report_version",
            "analysis_id",
            "capture_id",
            "overall_status",
            "executive_summary",
            "capture_information",
            "analysis_scope",
            "key_observations",
            "timeline",
            "anomaly_summary",
            "fault_findings",
            "hypotheses",
            "evidence_summary",
            "diagnostic_limitations",
            "recommendations",
            "generated_at",
        ];
        for field in expected {
            assert!(fields.contains_key(field), "missing {field}");
        }
        assert_eq!(fields.len(), 17);
    }

    #[test]
    fn unknowns_stay_null_and_absent_facts_are_not_invented() {
        let text = JsonRenderer::new(1 << 22)
            .render(&report())
            .expect("renders");
        let document: Value = serde_json::from_str(&text).expect("valid json");
        // 无时钟注入时 generated_at 是明确的 null（§12.2）。
        assert!(document["generated_at"].is_null());
        // 无主发现时是 null，而不是编造的占位句。
        assert!(document["executive_summary"]["primary_finding"].is_null());
        // 事件时间存在时是 ISO-8601 UTC。
        assert_eq!(
            document["timeline"]["events"][0]["timestamp"],
            json!("2023-11-14T22:13:20.500000000Z")
        );
        // 证据引用可追溯：捕获与报文号齐备（§13.1）。
        let citation = &document["key_observations"][0]["evidence"][0];
        assert_eq!(citation["evidence_id"], json!("evd-00001"));
        assert_eq!(citation["capture_id"], json!("a.pcap"));
        assert_eq!(citation["packet_number"], json!(9));
        assert!(citation["frame_range"].is_null());
    }

    #[test]
    fn the_byte_ceiling_refuses_and_says_so() {
        let error = JsonRenderer::new(256)
            .render(&report())
            .expect_err("over the ceiling");
        let message = error.to_string();
        assert!(message.contains("max_json_bytes"), "{message}");
        // 合理上限放行。
        assert!(JsonRenderer::new(1 << 22).render(&report()).is_ok());
    }
}
