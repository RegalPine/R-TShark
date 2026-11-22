//! Data sufficiency and the capture assessment a report must state
//! (PCAP-REQ-004 §7.6, PCAP-REQ-007 §4, PCAP-SD-007 §6).
//!
//! Two duties live here and are easy to confuse. Data sufficiency states
//! what the capture can and cannot show — each statement is a fact the run
//! observed or a gap it could not close. The capture assessment grades the
//! *capture*, and REQ-007 §4.3 forbids reading that grade as diagnostic
//! confidence: a B-grade capture with one fully visible DNS response still
//! lets that one fact carry high confidence.
use crate::{CaptureQualityAssessment, ObservationDirectionality, PacketTimestamp};
use std::fmt;

/// The six data-sufficiency statements of PCAP-REQ-004 §7.6. A report makes
/// all six, affirmative or not — silence on one would read as "checked, no
/// problem" where nothing was checked at all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataSufficiency {
    /// Whether frames were stored shorter than they were on the wire.
    pub capture_truncated: bool,
    /// Whether the capture's scope misses part of the fault window.
    pub capture_scope_insufficient: bool,
    /// Whether only one direction of a conversation was captured.
    pub asymmetric_traffic: bool,
    /// Whether encryption hides fields a conclusion would need.
    pub encrypted_visibility: bool,
    /// Whether requests or responses of seen transactions are missing.
    pub missing_request_or_response: bool,
    /// What the current PCAP cannot prove. A claim that is missing here is
    /// not a claim that was proven — it is one nobody stated (§7.6).
    pub unprovable_matters: Vec<String>,
}

/// One data-sufficiency statement, ready for a report line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SufficiencyStatement {
    /// The stable kind label (`CAPTURE_TRUNCATED`, ...).
    pub kind: &'static str,
    /// Whether the condition holds in this capture.
    pub applies: bool,
    /// What the statement says, in a reader-facing sentence.
    pub explanation: String,
}

impl DataSufficiency {
    /// True when none of the five conditions limits the capture and nothing
    /// was declared unprovable.
    pub fn is_sufficient(&self) -> bool {
        !self.capture_truncated
            && !self.capture_scope_insufficient
            && !self.asymmetric_traffic
            && !self.encrypted_visibility
            && !self.missing_request_or_response
            && self.unprovable_matters.is_empty()
    }

    /// All six statements, in §7.6's order, each with its reader-facing
    /// sentence. The list is complete by construction: a report renders it
    /// whole, and a condition that does not apply says so.
    pub fn statements(&self) -> Vec<SufficiencyStatement> {
        vec![
            SufficiencyStatement {
                kind: "CAPTURE_TRUNCATED",
                applies: self.capture_truncated,
                explanation: if self.capture_truncated {
                    "存在捕获截断：被截断的字段不参与结论，相关观察按实际可读内容降级。".into()
                } else {
                    "未观察到捕获截断。".into()
                },
            },
            SufficiencyStatement {
                kind: "CAPTURE_SCOPE_INSUFFICIENT",
                applies: self.capture_scope_insufficient,
                explanation: if self.capture_scope_insufficient {
                    "捕获范围不足：故障窗口可能未被完整覆盖，时间线只陈述已捕获部分。".into()
                } else {
                    "未观察到捕获范围不足。".into()
                },
            },
            SufficiencyStatement {
                kind: "ASYMMETRIC_TRAFFIC",
                applies: self.asymmetric_traffic,
                explanation: if self.asymmetric_traffic {
                    "存在非对称流量：对端行为无法由单向数据证实，相关假设保留为未决。".into()
                } else {
                    "未观察到非对称流量。".into()
                },
            },
            SufficiencyStatement {
                kind: "ENCRYPTED_VISIBILITY",
                applies: self.encrypted_visibility,
                explanation: if self.encrypted_visibility {
                    "存在加密可见性限制：密文之后的字段不可读，结论仅基于可见握手与计时。".into()
                } else {
                    "未观察到加密可见性限制。".into()
                },
            },
            SufficiencyStatement {
                kind: "MISSING_REQUEST_OR_RESPONSE",
                applies: self.missing_request_or_response,
                explanation: if self.missing_request_or_response {
                    "存在请求或响应缺失：缺失一侧的行为不自动记为故障，按缺失陈述。".into()
                } else {
                    "未观察到请求或响应缺失。".into()
                },
            },
        ]
        .into_iter()
        .chain(
            self.unprovable_matters
                .iter()
                .map(|matter| SufficiencyStatement {
                    kind: "UNPROVABLE",
                    applies: true,
                    explanation: format!("无法由当前 PCAP 证明：{matter}"),
                }),
        )
        .collect()
    }
}

/// The capture quality grade of PCAP-REQ-007 §4.2. It speaks about the
/// *capture*, never about a fault: §4.3 forbids substituting it for a
/// diagnostic confidence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CaptureQualityGrade {
    /// Key data is sufficiently covered.
    #[default]
    Complete,
    /// A few non-critical gaps exist.
    Good,
    /// Key data has gaps.
    Limited,
    /// Data quality seriously hampers diagnosis.
    Poor,
    /// The quality cannot be assessed (§4.2: an unknown metric is UNKNOWN,
    /// never silently zero).
    Unknown,
}

impl CaptureQualityGrade {
    /// The five §4.2 levels, best to unassessable.
    pub const ALL: &'static [Self] = &[
        Self::Complete,
        Self::Good,
        Self::Limited,
        Self::Poor,
        Self::Unknown,
    ];

    /// The level name §4.2's table states.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Good => "GOOD",
            Self::Limited => "LIMITED",
            Self::Poor => "POOR",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// The grade letter §4.2's table uses.
    pub const fn letter(self) -> char {
        match self {
            Self::Complete => 'A',
            Self::Good => 'B',
            Self::Limited => 'C',
            Self::Poor => 'D',
            Self::Unknown => 'U',
        }
    }
}

impl fmt::Display for CaptureQualityGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The capture assessment a report presents before any diagnosis
/// (PCAP-REQ-007 §4.1). It wraps the measured facts the detection run
/// produced, grades them per §4.2, and lists the capture limitations a
/// reader needs before trusting anything else on the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureAssessment {
    /// The capture this assessment speaks about (§13.2: packet references
    /// bind to one capture; so does the grade).
    pub capture_id: String,
    /// The measured facts (§4.1's counters and coverage columns).
    pub facts: CaptureQualityAssessment,
    /// The §4.2 grade the facts earned.
    pub grade: CaptureQualityGrade,
    /// The observed time range (§4.1's capture_start/capture_end); `None`
    /// when the capture carries no usable timestamps.
    pub observed_time_range: Option<(PacketTimestamp, PacketTimestamp)>,
    /// The capture limitations (§4.1's `capture_limitations`), stated so a
    /// reader knows what the grade already priced in.
    pub capture_limitations: Vec<String>,
}

impl CaptureAssessment {
    /// Grades the measured facts and derives the limitation statements
    /// (PCAP-REQ-007 §4.2). The grade weighs the factors §4.2 lists —
    /// direction coverage, handshake visibility, truncation, filtering and
    /// drop signals — and never the packet count alone.
    pub fn assess(
        capture_id: impl Into<String>,
        facts: CaptureQualityAssessment,
        observed_time_range: Option<(PacketTimestamp, PacketTimestamp)>,
    ) -> Self {
        let grade = grade_of(&facts);
        let capture_limitations = limitations_of(&facts);
        Self {
            capture_id: capture_id.into(),
            facts,
            grade,
            observed_time_range,
            capture_limitations,
        }
    }
}

/// The §4.2 grade of the measured facts. Every rule names the factor it
/// reads, so a reviewer can check the grade against the raw counters.
fn grade_of(facts: &CaptureQualityAssessment) -> CaptureQualityGrade {
    // Nothing was measured at all: the grade is UNKNOWN, not zero (§4.2).
    if facts.packet_count == 0 {
        return CaptureQualityGrade::Unknown;
    }
    let total = facts.packet_count.max(1);
    // A quarter of the capture failing or truncated seriously hampers
    // anything the report would claim (§4.2's D level).
    if facts.failed_packets * 4 >= total || facts.truncated_packets * 4 >= total {
        return CaptureQualityGrade::Poor;
    }
    let limited = facts.truncated_packets > 0
        || facts.partial_packets > 0
        || facts.failed_packets > 0
        || facts.directionality == ObservationDirectionality::Unidirectional
        || facts.mid_capture_start == Some(true)
        || facts.interface_drops.unwrap_or(0) > 0;
    if limited {
        return CaptureQualityGrade::Limited;
    }
    match facts.directionality {
        // Both handshake directions seen, no defects: the capture covers the
        // facts a diagnosis needs.
        ObservationDirectionality::Bidirectional => CaptureQualityGrade::Complete,
        // Clean but one-sided visibility of the handshake itself (UDP-only or
        // not assessable): usable, with the gap stated.
        _ => CaptureQualityGrade::Good,
    }
}

/// The limitation statements the measured facts already carry (§4.1's
/// `capture_limitations`). Each one is a fact, never a suspicion.
fn limitations_of(facts: &CaptureQualityAssessment) -> Vec<String> {
    let mut limitations = Vec::new();
    if facts.truncated_packets > 0 {
        limitations.push(format!(
            "存在 {} 个截断报文：截断部分不参与结论",
            facts.truncated_packets
        ));
    }
    if facts.partial_packets > 0 {
        limitations.push(format!(
            "存在 {} 个部分可读报文：缺失字段按缺失陈述",
            facts.partial_packets
        ));
    }
    if facts.failed_packets > 0 {
        limitations.push(format!(
            "存在 {} 个无法解析报文：其内容不参与任何结论",
            facts.failed_packets
        ));
    }
    if facts.directionality == ObservationDirectionality::Unidirectional {
        limitations.push("仅捕获单向流量：对端行为不可证实".into());
    }
    if facts.mid_capture_start == Some(true) {
        limitations.push("捕获可能始于会话中段：连接建立过程不可见".into());
    }
    if let Some(drops) = facts.interface_drops {
        if drops > 0 {
            limitations.push(format!("采集源报告接口丢包 {drops} 个"));
        }
    }
    if facts.tcp_packets == 0 && facts.packet_count > 0 {
        limitations.push("未观察到 TCP：连接级质量因素不可评估".into());
    }
    limitations
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> CaptureQualityAssessment {
        CaptureQualityAssessment {
            packet_count: 100,
            truncated_packets: 0,
            partial_packets: 0,
            failed_packets: 0,
            tcp_packets: 100,
            syn_packets: 3,
            syn_ack_packets: 3,
            directionality: ObservationDirectionality::Bidirectional,
            mid_capture_start: Some(false),
            interface_drops: None,
            content_hash: None,
        }
    }

    #[test]
    fn the_six_statements_render_whether_or_not_they_apply() {
        let sufficiency = DataSufficiency::default();
        let statements = sufficiency.statements();
        // §7.6 names six statements; five are conditions, the sixth grows
        // with every unprovable matter. With nothing wrong, all five
        // conditions still appear, saying so.
        assert_eq!(statements.len(), 5);
        assert_eq!(statements[0].kind, "CAPTURE_TRUNCATED");
        assert!(!statements[0].applies);
        assert!(sufficiency.is_sufficient());

        let full = DataSufficiency {
            capture_truncated: true,
            capture_scope_insufficient: true,
            asymmetric_traffic: true,
            encrypted_visibility: true,
            missing_request_or_response: true,
            unprovable_matters: vec!["服务端进程是否存活".into()],
        };
        let statements = full.statements();
        assert_eq!(statements.len(), 6);
        assert!(statements[5].kind == "UNPROVABLE");
        assert!(statements[5].explanation.contains("服务端进程是否存活"));
        assert!(!full.is_sufficient());
    }

    #[test]
    fn the_grades_are_the_specification_levels() {
        assert_eq!(CaptureQualityGrade::ALL.len(), 5);
        assert_eq!(
            CaptureQualityGrade::default(),
            CaptureQualityGrade::Complete
        );
        assert_eq!(CaptureQualityGrade::Complete.letter(), 'A');
        assert_eq!(CaptureQualityGrade::Limited.as_str(), "LIMITED");
        assert_eq!(CaptureQualityGrade::Unknown.letter(), 'U');
    }

    #[test]
    fn an_empty_capture_is_unknown_not_zero() {
        // §4.2: an unknown metric is UNKNOWN, never silently zero.
        let empty = CaptureQualityAssessment::default();
        assert_eq!(grade_of(&empty), CaptureQualityGrade::Unknown);
    }

    #[test]
    fn grades_follow_the_factors_not_the_packet_count() {
        // A quarter truncated reads as POOR regardless of how many packets
        // the capture holds.
        let mut severe = facts();
        severe.truncated_packets = 25;
        assert_eq!(grade_of(&severe), CaptureQualityGrade::Poor);

        // One truncation or a one-way capture is a C: key data has a gap.
        let mut single = facts();
        single.truncated_packets = 1;
        assert_eq!(grade_of(&single), CaptureQualityGrade::Limited);
        let mut one_way = facts();
        one_way.directionality = ObservationDirectionality::Unidirectional;
        assert_eq!(grade_of(&one_way), CaptureQualityGrade::Limited);

        // Clean but handshake-visibility unknown stays B, not A.
        let mut udp_only = facts();
        udp_only.syn_packets = 0;
        udp_only.syn_ack_packets = 0;
        udp_only.directionality = ObservationDirectionality::NotAssessable;
        assert_eq!(grade_of(&udp_only), CaptureQualityGrade::Good);

        // Both directions, nothing wrong: A.
        assert_eq!(grade_of(&facts()), CaptureQualityGrade::Complete);
    }

    #[test]
    fn limitations_state_the_measured_gaps() {
        let mut one_way = facts();
        one_way.directionality = ObservationDirectionality::Unidirectional;
        one_way.truncated_packets = 2;
        one_way.interface_drops = Some(7);
        let assessment = CaptureAssessment::assess("a.pcap", one_way, None);
        assert_eq!(assessment.grade, CaptureQualityGrade::Limited);
        assert!(assessment
            .capture_limitations
            .iter()
            .any(|line| line.contains("截断")));
        assert!(assessment
            .capture_limitations
            .iter()
            .any(|line| line.contains("单向")));
        assert!(assessment
            .capture_limitations
            .iter()
            .any(|line| line.contains("丢包")));
    }

    #[test]
    fn a_grade_is_not_a_confidence() {
        // §4.3: the capture grade never substitutes for a diagnostic
        // confidence. The vocabularies stay separate — a B capture with one
        // fully visible fact lets that fact carry high confidence, and the
        // grade has no conversion into any confidence band.
        assert_eq!(CaptureQualityGrade::Good.letter(), 'B');
        assert_ne!(CaptureQualityGrade::Good.as_str(), "MEDIUM");
    }
}
