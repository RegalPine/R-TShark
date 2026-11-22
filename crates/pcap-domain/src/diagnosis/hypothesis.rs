//! Fault hypotheses: candidate explanations that evidence may support,
//! weaken or keep open (PCAP-SD-006 §4.3/§4.4/§6, PCAP-REQ-006 §5).
//!
//! Templates are candidate explanations only — they never auto-confirm a
//! fault (PCAP-SD-006 §6.3). Status changes must not overwrite the evaluation
//! history; the hypothesis carries the current state and the evaluator keeps
//! the record of how it was reached (PCAP-SD-006 §4.4).
use super::confidence::ValidationStatus;
use super::context::DiagnosticId;
use super::fault_event::{FaultDomain, FaultEventId};
use super::finding::RootCauseCategory;
use crate::evidence::reference::{EvidenceSourceRef, EvidenceType};
use crate::{ConfidenceLevel, DomainError, EvidenceId, Timestamp};
use std::fmt;

/// Identifier of one hypothesis.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HypothesisId(String);

impl HypothesisId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("hypothesis id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HypothesisId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle states of a hypothesis (PCAP-SD-006 §4.4). The REQ-006 §5.3
/// names (PROPOSED, UNDER_EVALUATION) are presentation aliases of GENERATED
/// and EVALUATING (PCAP-PLAN-001 DR-018).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HypothesisStatus {
    /// Generated, no evidence has weighed on it yet.
    #[default]
    Generated,
    /// Evaluation is in progress.
    Evaluating,
    /// Evidence supports it and no counter-evidence outweighs it.
    Supported,
    /// Counter-evidence has weakened it; it is kept, not deleted.
    Weakened,
    /// Evidence has excluded it.
    Rejected,
    /// The evidence cannot decide it either way.
    Inconclusive,
    /// Selected as the current primary explanation.
    Selected,
    /// Replaced by a newer diagnostic outcome.
    Superseded,
}

impl HypothesisStatus {
    pub const ALL: &'static [Self] = &[
        Self::Generated,
        Self::Evaluating,
        Self::Supported,
        Self::Weakened,
        Self::Rejected,
        Self::Inconclusive,
        Self::Selected,
        Self::Superseded,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generated => "GENERATED",
            Self::Evaluating => "EVALUATING",
            Self::Supported => "SUPPORTED",
            Self::Weakened => "WEAKENED",
            Self::Rejected => "REJECTED",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Selected => "SELECTED",
            Self::Superseded => "SUPERSEDED",
        }
    }

    /// Whether a status may directly follow another. The states are not a
    /// one-way latch: later evidence may re-open a weakened or rejected
    /// hypothesis, but a superseded hypothesis stays superseded — its story
    /// was replaced, not continued.
    pub const fn can_follow(self, next: Self) -> bool {
        use HypothesisStatus::*;
        match self {
            Generated => matches!(next, Evaluating | Superseded),
            Evaluating => matches!(
                next,
                Supported | Weakened | Rejected | Inconclusive | Evaluating
            ),
            Supported | Weakened => matches!(
                next,
                Supported | Weakened | Rejected | Inconclusive | Selected | Superseded
            ),
            Rejected => matches!(
                next,
                Supported | Weakened | Inconclusive | Rejected | Superseded
            ),
            Inconclusive => matches!(
                next,
                Evaluating | Supported | Weakened | Rejected | Superseded
            ),
            Selected => matches!(
                next,
                Supported | Weakened | Rejected | Inconclusive | Superseded
            ),
            Superseded => false,
        }
    }
}

impl fmt::Display for HypothesisStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a hypothesis came into being (PCAP-SD-006 §4.3). The MVP requires
/// deterministic rule and behaviour analysis only; no LLM generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum GenerationMethod {
    #[default]
    RuleBased,
    BehaviorBased,
    CorrelationBased,
}

impl GenerationMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuleBased => "RULE_BASED",
            Self::BehaviorBased => "BEHAVIOR_BASED",
            Self::CorrelationBased => "CORRELATION_BASED",
        }
    }
}

impl fmt::Display for GenerationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The observation a template arms on (PCAP-SD-006 §6.3 trigger column).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TemplateTrigger {
    /// SYN retransmitted and no SYN-ACK observed.
    SynRetransmissionWithoutSynAck,
    /// Data retransmitted several times.
    MultipleDataRetransmissions,
    /// Zero Window persists.
    PersistentZeroWindow,
    /// A RST appears after the connection was established.
    ResetAfterEstablished,
    /// A DNS request has no matching response.
    DnsRequestWithoutResponse,
    /// DNS answered SERVFAIL.
    DnsServfail,
    /// The TLS handshake did not complete.
    TlsHandshakeIncomplete,
    /// An HTTP request has no response.
    HttpRequestWithoutResponse,
    /// HTTP answered 5xx.
    HttpServerError,
    /// The capture only holds one direction.
    OneWayCapture,
}

/// One template of the ten hypothesis generation rules
/// (PCAP-SD-006 §6.3, PCAP-PLAN-001 A4.3). Templates are static knowledge:
/// the rule engine arms them on observations, the evaluator weighs evidence.
#[derive(Clone, Copy, Debug)]
pub struct HypothesisTemplate {
    /// The generation rule id, e.g. `HYP-TCP-001`.
    pub rule_id: &'static str,
    pub trigger: TemplateTrigger,
    /// The domain the hypothesis *questions*; a template never asserts it.
    pub fault_domain: FaultDomain,
    pub title: &'static str,
    pub description: &'static str,
    /// The evidence kinds a meaningful evaluation needs.
    pub required_evidence: &'static [EvidenceType],
    /// What would weaken the hypothesis if observed.
    pub typical_counter: &'static str,
}

impl HypothesisTemplate {
    /// The ten templates, in specification order (PCAP-SD-006 §6.3).
    pub const ALL: &'static [Self] = &[
        Self {
            rule_id: "HYP-TCP-001",
            trigger: TemplateTrigger::SynRetransmissionWithoutSynAck,
            fault_domain: FaultDomain::NetworkPath,
            title: "对端未及时响应或连接路径存在问题",
            description: "SYN 被重传且未观察到 SYN-ACK，连接建立阶段未完成。",
            required_evidence: &[EvidenceType::PacketReference, EvidenceType::FlowObservation],
            typical_counter: "SYN-ACK 在后续窗口内被观察到",
        },
        Self {
            rule_id: "HYP-TCP-002",
            trigger: TemplateTrigger::MultipleDataRetransmissions,
            fault_domain: FaultDomain::NetworkPath,
            title: "数据传输过程存在异常",
            description: "同一流内多次出现数据重传，传输过程可能存在丢失或乱序。",
            required_evidence: &[EvidenceType::FlowObservation, EvidenceType::PacketReference],
            typical_counter: "流在无新的重传情况下完成传输",
        },
        Self {
            rule_id: "HYP-TCP-003",
            trigger: TemplateTrigger::PersistentZeroWindow,
            fault_domain: FaultDomain::Server,
            title: "接收端接收能力受限",
            description: "零窗口持续通告，接收端无法及时消费数据。",
            required_evidence: &[
                EvidenceType::PacketReference,
                EvidenceType::SessionObservation,
            ],
            typical_counter: "窗口重新张开且积压数据被消费",
        },
        Self {
            // A single RST must not be read straight as a firewall or server
            // fault (PCAP-REQ-006 §3.1.3), so the template only questions.
            rule_id: "HYP-TCP-004",
            trigger: TemplateTrigger::ResetAfterEstablished,
            fault_domain: FaultDomain::Unknown,
            title: "连接被异常终止",
            description: "连接建立后出现 RST，终止来源需要进一步证据。",
            required_evidence: &[EvidenceType::PacketReference],
            typical_counter: "观察到正常的 FIN 关闭序列",
        },
        Self {
            rule_id: "HYP-DNS-001",
            trigger: TemplateTrigger::DnsRequestWithoutResponse,
            fault_domain: FaultDomain::Dns,
            title: "DNS 响应不可观察或事务未完成",
            description: "DNS 请求无匹配响应，事务未在观察范围内完成。",
            required_evidence: &[EvidenceType::ProtocolExchange],
            typical_counter: "匹配的响应被观察到且耗时在正常范围",
        },
        Self {
            rule_id: "HYP-DNS-002",
            trigger: TemplateTrigger::DnsServfail,
            fault_domain: FaultDomain::Dns,
            title: "DNS 解析服务处理失败",
            description: "DNS 返回 SERVFAIL，解析服务处理该查询失败。",
            required_evidence: &[
                EvidenceType::ProtocolExchange,
                EvidenceType::PacketReference,
            ],
            typical_counter: "随后的重试得到成功应答",
        },
        Self {
            rule_id: "HYP-TLS-001",
            trigger: TemplateTrigger::TlsHandshakeIncomplete,
            fault_domain: FaultDomain::TlsSecurity,
            title: "TLS 协商过程失败或中断",
            description: "TLS 握手未完成，协商过程失败或被中断。",
            required_evidence: &[
                EvidenceType::ProtocolExchange,
                EvidenceType::PacketReference,
            ],
            typical_counter: "后续尝试中握手完成",
        },
        Self {
            rule_id: "HYP-HTTP-001",
            trigger: TemplateTrigger::HttpRequestWithoutResponse,
            fault_domain: FaultDomain::Application,
            title: "应用响应未在观察范围内出现",
            // An absent response must not be read as "never sent"
            // (PCAP-REQ-006 §3.1.3).
            description: "HTTP 请求无匹配响应，响应未出现在观察范围内。",
            required_evidence: &[EvidenceType::ProtocolExchange],
            typical_counter: "匹配的响应在观察范围内被观察到",
        },
        Self {
            rule_id: "HYP-HTTP-002",
            trigger: TemplateTrigger::HttpServerError,
            fault_domain: FaultDomain::Application,
            title: "服务端或上游处理出现错误",
            description: "HTTP 返回 5xx，服务端或上游处理该请求出错。",
            required_evidence: &[
                EvidenceType::ProtocolExchange,
                EvidenceType::PacketReference,
            ],
            typical_counter: "重试同一请求得到成功响应",
        },
        Self {
            rule_id: "HYP-CAP-001",
            trigger: TemplateTrigger::OneWayCapture,
            fault_domain: FaultDomain::CaptureQuality,
            title: "当前证据可能不足以定位通信故障",
            description: "捕获只有单向流量，缺少必要的响应证据。",
            required_evidence: &[EvidenceType::PacketReference],
            typical_counter: "存在双向流量且方向完整性得到确认",
        },
    ];

    /// Looks a template up by its generation rule id.
    pub fn by_rule_id(rule_id: &str) -> Option<&'static Self> {
        Self::ALL
            .iter()
            .find(|template| template.rule_id == rule_id)
    }
}

/// Maps an aggregate evidence verdict onto the hypothesis lifecycle
/// (PCAP-PLAN-001 DR-019). `REJECTED` and `SELECTED` are resolver decisions
/// that weigh competing hypotheses, not verdict mappings; a contradicted
/// hypothesis lands as WEAKENED and is only excluded when the resolver
/// decides so.
pub const fn verdict_to_status(verdict: ValidationStatus) -> HypothesisStatus {
    match verdict {
        ValidationStatus::Proposed => HypothesisStatus::Generated,
        ValidationStatus::Supported => HypothesisStatus::Supported,
        ValidationStatus::Contradicted => HypothesisStatus::Weakened,
        ValidationStatus::Inconclusive => HypothesisStatus::Inconclusive,
        ValidationStatus::Unverifiable => HypothesisStatus::Inconclusive,
    }
}

/// The fault hypothesis (PCAP-REQ-006 §5.2 twelve attributes, extended with
/// the PCAP-SD-006 §4.3 identity and provenance fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultHypothesis {
    pub id: HypothesisId,
    pub diagnostic_id: DiagnosticId,
    pub event_id: Option<FaultEventId>,
    pub hypothesis_type: String,
    pub fault_domain: FaultDomain,
    pub root_cause_category: RootCauseCategory,
    pub title: String,
    pub description: String,
    pub affected_entity: Option<EvidenceSourceRef>,
    pub generation_method: GenerationMethod,
    /// The generation rule that produced the hypothesis, when rule-based.
    pub template_rule: Option<&'static str>,
    pub status: HypothesisStatus,
    pub priority: u32,
    pub created_at: Timestamp,
    pub supporting_evidence: Vec<EvidenceId>,
    pub contradicting_evidence: Vec<EvidenceId>,
    /// What the evaluation needed but could not observe.
    pub missing_evidence: Vec<String>,
    /// Assumptions the hypothesis rests on, stated explicitly.
    pub assumptions: Vec<String>,
    pub confidence: ConfidenceLevel,
}

impl FaultHypothesis {
    /// A manually built hypothesis. It starts unassessed: confidence is
    /// UNASSESSABLE because no evidence has weighed on it yet
    /// (PCAP-SD-006 §9.1).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: HypothesisId,
        diagnostic_id: DiagnosticId,
        hypothesis_type: impl Into<String>,
        fault_domain: FaultDomain,
        root_cause_category: RootCauseCategory,
        title: impl Into<String>,
        description: impl Into<String>,
        generation_method: GenerationMethod,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        let title = title.into();
        if title.trim().is_empty() {
            return Err(DomainError::empty("hypothesis title"));
        }
        Ok(Self {
            id,
            diagnostic_id,
            event_id: None,
            hypothesis_type: hypothesis_type.into(),
            fault_domain,
            root_cause_category,
            title,
            description: description.into(),
            affected_entity: None,
            generation_method,
            template_rule: None,
            status: HypothesisStatus::Generated,
            priority: 0,
            created_at,
            supporting_evidence: Vec::new(),
            contradicting_evidence: Vec::new(),
            missing_evidence: Vec::new(),
            assumptions: Vec::new(),
            confidence: ConfidenceLevel::Unassessable,
        })
    }

    /// Arms one of the ten templates (PCAP-SD-006 §6). A template hypothesis
    /// is always a candidate: it starts GENERATED, UNASSESSABLE and without a
    /// committed root-cause category.
    pub fn from_template(
        template: &'static HypothesisTemplate,
        id: HypothesisId,
        diagnostic_id: DiagnosticId,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            diagnostic_id,
            event_id: None,
            hypothesis_type: template.rule_id.to_owned(),
            fault_domain: template.fault_domain,
            root_cause_category: RootCauseCategory::Unknown,
            title: template.title.to_owned(),
            description: template.description.to_owned(),
            affected_entity: None,
            generation_method: GenerationMethod::RuleBased,
            template_rule: Some(template.rule_id),
            status: HypothesisStatus::Generated,
            priority: 0,
            created_at,
            supporting_evidence: Vec::new(),
            contradicting_evidence: Vec::new(),
            missing_evidence: Vec::new(),
            assumptions: Vec::new(),
            confidence: ConfidenceLevel::Unassessable,
        }
    }

    /// Moves the hypothesis to `next`, refusing illegal transitions
    /// (PCAP-SD-006 §4.4). The caller keeps the evaluation history.
    pub fn transition_to(&mut self, next: HypothesisStatus) -> Result<(), DomainError> {
        if !self.status.can_follow(next) {
            return Err(DomainError::illegal_transition(
                self.status.as_str(),
                next.as_str(),
            ));
        }
        self.status = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnosis::context::DiagnosticId;

    fn diagnostic() -> DiagnosticId {
        DiagnosticId::new("diag-0001").expect("valid diagnostic id")
    }

    fn hypothesis() -> FaultHypothesis {
        FaultHypothesis::new(
            HypothesisId::new("h-1").expect("valid id"),
            diagnostic(),
            "manual",
            FaultDomain::Server,
            RootCauseCategory::Unknown,
            "服务端未监听目标端口",
            "目标端口未观察到监听行为的证据",
            GenerationMethod::BehaviorBased,
            Timestamp::micros(1_000),
        )
        .expect("valid hypothesis")
    }

    #[test]
    fn all_states_have_specification_labels() {
        assert_eq!(HypothesisStatus::ALL.len(), 8);
        for status in HypothesisStatus::ALL.iter().copied() {
            assert_eq!(status.to_string(), status.as_str());
        }
        assert_eq!(HypothesisStatus::default(), HypothesisStatus::Generated);
        assert_eq!(
            GenerationMethod::CorrelationBased.to_string(),
            "CORRELATION_BASED"
        );
    }

    #[test]
    fn transitions_allow_reevaluation_but_not_resurrection() {
        assert!(HypothesisStatus::Generated.can_follow(HypothesisStatus::Evaluating));
        assert!(HypothesisStatus::Evaluating.can_follow(HypothesisStatus::Supported));
        assert!(HypothesisStatus::Supported.can_follow(HypothesisStatus::Weakened));
        assert!(HypothesisStatus::Rejected.can_follow(HypothesisStatus::Supported));
        assert!(HypothesisStatus::Supported.can_follow(HypothesisStatus::Selected));
        assert!(!HypothesisStatus::Superseded.can_follow(HypothesisStatus::Evaluating));
        assert!(!HypothesisStatus::Generated.can_follow(HypothesisStatus::Selected));

        let mut h = hypothesis();
        h.transition_to(HypothesisStatus::Evaluating)
            .expect("generated evaluates");
        h.transition_to(HypothesisStatus::Supported)
            .expect("supported");
        assert!(matches!(
            h.transition_to(HypothesisStatus::Generated),
            Err(DomainError::IllegalTransition { .. })
        ));
    }

    #[test]
    fn the_ten_templates_are_unique_and_specification_named() {
        assert_eq!(HypothesisTemplate::ALL.len(), 10);
        let mut ids: Vec<_> = HypothesisTemplate::ALL.iter().map(|t| t.rule_id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 10);
        for expected in [
            "HYP-TCP-001",
            "HYP-TCP-002",
            "HYP-TCP-003",
            "HYP-TCP-004",
            "HYP-DNS-001",
            "HYP-DNS-002",
            "HYP-TLS-001",
            "HYP-HTTP-001",
            "HYP-HTTP-002",
            "HYP-CAP-001",
        ] {
            assert!(
                HypothesisTemplate::by_rule_id(expected).is_some(),
                "{expected}"
            );
        }
        // A single RST never asserts a firewall or server fault, so the
        // template questions UNKNOWN instead (PCAP-REQ-006 §3.1.3).
        assert_eq!(
            HypothesisTemplate::by_rule_id("HYP-TCP-004")
                .expect("tcp-004")
                .fault_domain,
            FaultDomain::Unknown
        );
        assert_eq!(
            HypothesisTemplate::by_rule_id("HYP-CAP-001")
                .expect("cap-001")
                .fault_domain,
            FaultDomain::CaptureQuality
        );
    }

    #[test]
    fn verdicts_map_onto_the_lifecycle() {
        assert_eq!(
            verdict_to_status(ValidationStatus::Proposed),
            HypothesisStatus::Generated
        );
        assert_eq!(
            verdict_to_status(ValidationStatus::Supported),
            HypothesisStatus::Supported
        );
        assert_eq!(
            verdict_to_status(ValidationStatus::Contradicted),
            HypothesisStatus::Weakened
        );
        assert_eq!(
            verdict_to_status(ValidationStatus::Inconclusive),
            HypothesisStatus::Inconclusive
        );
        assert_eq!(
            verdict_to_status(ValidationStatus::Unverifiable),
            HypothesisStatus::Inconclusive
        );
    }

    #[test]
    fn template_hypotheses_start_as_unassessed_candidates() {
        let template = HypothesisTemplate::by_rule_id("HYP-DNS-002").expect("dns-002 template");
        let h = FaultHypothesis::from_template(
            template,
            HypothesisId::new("h-2").expect("valid id"),
            diagnostic(),
            Timestamp::micros(5_000),
        );
        assert_eq!(h.status, HypothesisStatus::Generated);
        assert_eq!(h.confidence, ConfidenceLevel::Unassessable);
        assert_eq!(h.root_cause_category, RootCauseCategory::Unknown);
        assert_eq!(h.generation_method, GenerationMethod::RuleBased);
        assert_eq!(h.template_rule, Some("HYP-DNS-002"));
        assert_eq!(h.fault_domain, FaultDomain::Dns);
    }

    #[test]
    fn manual_hypotheses_reject_blank_titles() {
        assert!(matches!(
            FaultHypothesis::new(
                HypothesisId::new("h-3").expect("valid id"),
                diagnostic(),
                "manual",
                FaultDomain::Client,
                RootCauseCategory::Unknown,
                " ",
                "无标题",
                GenerationMethod::BehaviorBased,
                Timestamp::micros(1),
            ),
            Err(DomainError::Empty { .. })
        ));
    }
}
