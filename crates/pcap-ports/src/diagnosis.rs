//! Diagnostic intelligence ports (PCAP-SD-006 §14.3).
//!
//! Six capabilities feed one diagnosis run: the anomaly facts the detection
//! pipeline produced, the evidence index it issued, the session and protocol
//! exchange facts that give the anomalies their context, the hypothesis
//! templates the generation rules arm, and the scoring policy that weighs
//! evidence into a net score and a ranking. Every port speaks domain types
//! only, and every read is a synchronous snapshot: a diagnosis judges the
//! finished facts of a detection run, it never streams or re-reads a capture.
//!
//! The supply-side types defined here — [`HypothesisFacts`],
//! [`HypothesisCandidate`], [`EvidenceContribution`],
//! [`HypothesisCandidateScore`] and [`DiagnosticLimits`] — are the vocabulary
//! those snapshots travel in. They own no behaviour: the orchestration stays
//! with the application (§14.2) and the rule and policy implementations stay
//! with infrastructure (§14.4, PCAP-PLAN-001 DR-020).
use pcap_domain::{
    Anomaly, AnomalyFinding, AnomalyRelation, CaptureQualityAssessment, DiagnosticCoverage,
    DnsExchange, EvidenceCompleteness, EvidenceId, EvidenceRef, HttpExchange, HypothesisId,
    HypothesisTemplate, TcpSessionObservation, TlsExchange,
};

/// The anomaly facts a diagnosis builds its hypotheses on (PCAP-SD-006 §5.1).
///
/// A plain snapshot of domain values: the provider hands the whole set over
/// and the diagnosis works on its own copy, so two runs never share state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HypothesisFacts {
    /// The reported anomalies, most severe first.
    pub anomalies: Vec<Anomaly>,
    /// Every finding the detection run produced, in run order.
    pub findings: Vec<AnomalyFinding>,
    /// The relations the detection's correlation engine stated
    /// (PCAP-SD-005 §15.4).
    pub relations: Vec<AnomalyRelation>,
    /// What the detection judged and what it could not.
    pub coverage: DiagnosticCoverage,
    /// Capture-level quality, when the detection measured it.
    pub capture_quality: Option<CaptureQualityAssessment>,
}

impl HypothesisFacts {
    /// Whether the run observed anything at all. A run with no anomalies has
    /// nothing for the rules to arm on, and the diagnosis says so honestly
    /// instead of generating hypotheses from silence (§18.2's red line).
    pub fn observed_anything(&self) -> bool {
        !self.anomalies.is_empty()
    }
}

/// One hypothesis the generation rules armed (PCAP-SD-006 §6.3).
///
/// The template is the rule's static knowledge; the anomalies are the
/// observations that triggered it, in detection order, referenced by id so
/// the caller resolves them from the facts it holds. A candidate never
/// asserts a root cause: it questions a fault domain and waits for evidence.
#[derive(Clone, Debug)]
pub struct HypothesisCandidate {
    /// The template the run armed.
    pub template: &'static HypothesisTemplate,
    /// The anomalies that triggered it, in detection order.
    pub anomalies: Vec<pcap_domain::AnomalyId>,
}

/// Which way one piece of evidence speaks about a hypothesis (§7.2~§7.4).
///
/// Neutral evidence is kept, never dropped: it travels in the detail so the
/// reader can see what was looked at and weighed nothing (§7.5 constraint 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceDirection {
    /// The observation matches the hypothesis (§7.2).
    Support,
    /// The observation weakens or excludes it (§7.3).
    Counter,
    /// The observation says nothing about this hypothesis either way.
    Neutral,
}

impl EvidenceDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Support => "SUPPORT",
            Self::Counter => "COUNTER",
            Self::Neutral => "NEUTRAL",
        }
    }
}

/// How hard one piece of evidence pushes (PCAP-SD-006 §7.5's weight table).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvidenceStrength {
    /// Weight 3: a complete, high-severity observation.
    Strong,
    /// Weight 2: a complete observation of ordinary weight.
    #[default]
    Moderate,
    /// Weight 1: partial, ambiguous or low-weight observation.
    Weak,
}

impl EvidenceStrength {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strong => "STRONG",
            Self::Moderate => "MODERATE",
            Self::Weak => "WEAK",
        }
    }
}

impl EvidenceStrength {
    /// The strength ladder as an orderable rank: STRONG above MODERATE above
    /// WEAK. The declaration order serves `as_str`; comparisons go through
    /// this rank so the ordering never depends on declaration order.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Strong => 2,
            Self::Moderate => 1,
            Self::Weak => 0,
        }
    }
}

impl PartialOrd for EvidenceStrength {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EvidenceStrength {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl EvidenceRelevance {
    /// The relevance ladder as an orderable rank: HIGH above MEDIUM above
    /// LOW (§7.5's relevance table).
    pub const fn rank(self) -> u8 {
        match self {
            Self::High => 2,
            Self::Medium => 1,
            Self::Low => 0,
        }
    }
}

impl PartialOrd for EvidenceRelevance {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EvidenceRelevance {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// How close one piece of evidence sits to the hypothesis it is weighed for
/// (PCAP-SD-006 §7.5's relevance factor table).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvidenceRelevance {
    /// Factor 1.0: the evidence names the same entity the hypothesis questions.
    #[default]
    High,
    /// Factor 0.6: the evidence shares the capture scope but not the entity.
    Medium,
    /// Factor 0.3: context evidence kept for the record.
    Low,
}

impl EvidenceRelevance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
}

/// One piece of evidence's weighed contribution to one hypothesis
/// (PCAP-SD-006 §7.5 constraint 6: the detail is retained beside the score).
///
/// The direction, strength and relevance are the evaluator's judgement; the
/// independence group is what stops the same underlying observation from
/// being counted twice (§7.5 constraints 2~3): contributions that share a
/// group — a derived metric and the packet it was derived from — are counted
/// once, at their strongest, by the scoring policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceContribution {
    /// The evidence id the run issued; ids trace back to locators through the
    /// citations the evidence provider hands out.
    pub evidence_id: EvidenceId,
    pub direction: EvidenceDirection,
    pub strength: EvidenceStrength,
    pub relevance: EvidenceRelevance,
    /// Independent-evidence group key, `None` when the contribution shares no
    /// underlying observation with any other.
    pub independence_group: Option<String>,
}

impl EvidenceContribution {
    /// The weight the §7.5 table assigns before relevance and independence
    /// are applied. The scoring policy multiplies and sums; this mapping is
    /// the shared vocabulary both sides read.
    pub fn base_weight(&self) -> i64 {
        match self.strength {
            EvidenceStrength::Strong => 3,
            EvidenceStrength::Moderate => 2,
            EvidenceStrength::Weak => 1,
        }
    }
}

/// The support and counter totals a policy's weighting produced
/// (PCAP-SD-006 §7.5). The net score is their difference; both sides stay
/// named so the ranking can compare strength per direction (§8.3 dimensions
/// two and three).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreTally {
    pub support: i64,
    pub counter: i64,
}

impl ScoreTally {
    /// `net_score = support − counter` (§7.5).
    pub const fn net(self) -> i64 {
        self.support - self.counter
    }
}

/// One candidate's evaluation, as §8.2 states it, reduced to the scalars the
/// ranking policy compares. A plain value struct: the policy is a pure
/// function of these numbers, so the same input always yields the same order
/// (PCAP-SD-006 §16.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HypothesisCandidateScore {
    pub hypothesis_id: HypothesisId,
    /// Σ(support weight × relevance), after the policy's own independence
    /// handling.
    pub support_score: i64,
    /// Σ(counter weight × relevance), same handling.
    pub counter_score: i64,
    /// `support_score − counter_score` (§7.5). A comparator between
    /// hypotheses in one scope, never a probability (§7.5 constraint 5).
    pub net_score: i64,
    /// How many contributions observed the phenomenon directly.
    pub direct_evidence_count: usize,
    pub counter_evidence_count: usize,
    pub evidence_completeness: EvidenceCompleteness,
    /// Questions the evaluation could not close (§8.2).
    pub unresolved_questions: usize,
    /// How many of the run's anomalies this candidate's triggering set
    /// explains (§8.3 comparison dimension five).
    pub covered_anomalies: usize,
    /// How many anomalies the run observed in total, the denominator of the
    /// coverage comparison (§8.3 dimension five).
    pub observed_anomalies: usize,
}

/// The resource bounds one diagnosis runs under (PCAP-SD-006 §16.2,
/// PCAP-PLAN-001 `[diagnostic]` keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosticLimits {
    /// Hypotheses one run may carry.
    pub max_hypotheses: usize,
    /// Evidence contributions one hypothesis may weigh.
    pub max_evidence_per_hypothesis: usize,
    /// Timeline events one run may order; the timeline engine truncates at
    /// this bound and states what it dropped (PCAP-SD-007 §5).
    pub max_timeline_events: usize,
    /// Wall-clock seconds one diagnosis may spend.
    pub max_diagnostic_duration_seconds: u64,
    /// Diagnoses admitted at once; `start_diagnosis` takes the stricter of
    /// this and the task registry's own global bound (PCAP-SD-006 §16.2).
    pub max_concurrent_diagnostics: usize,
}

impl DiagnosticLimits {
    /// The §16.2 specification defaults — the same numbers
    /// `config/default.toml` ships under `[diagnostic]`.
    pub const fn spec() -> Self {
        Self {
            max_hypotheses: 100,
            max_evidence_per_hypothesis: 100,
            max_timeline_events: 10_000,
            max_diagnostic_duration_seconds: 300,
            max_concurrent_diagnostics: 2,
        }
    }
}

/// Supplies the anomaly facts a diagnosis builds on (PCAP-SD-006 §14.3).
///
/// The implementation wraps the detection outcome of one run; the diagnosis
/// never reaches into the detection layer's types.
pub trait AnomalyFindingProvider: Send + Sync {
    /// Every finding the detection run produced, in run order.
    fn findings(&self) -> Vec<AnomalyFinding>;
    /// The reported anomalies, most severe first.
    fn anomalies(&self) -> Vec<Anomaly>;
    /// The relations the detection's correlation engine stated
    /// (PCAP-SD-005 §15.4).
    fn relations(&self) -> Vec<AnomalyRelation>;
    /// What the detection judged and what it could not.
    fn detection_coverage(&self) -> DiagnosticCoverage;

    /// The whole snapshot at once, as the context builder consumes it.
    fn facts(&self) -> HypothesisFacts {
        HypothesisFacts {
            anomalies: self.anomalies(),
            findings: self.findings(),
            relations: self.relations(),
            coverage: self.detection_coverage(),
            capture_quality: None,
        }
    }
}

/// Supplies the evidence index the detection run issued, with the capture
/// facts a diagnosis needs to state its limits (PCAP-SD-006 §14.3).
pub trait EvidenceProvider: Send + Sync {
    /// The evidence ids the run issued, each with the locator it resolves to,
    /// in first-appearance order (PCAP-SD-011 §2.3's numbering). The diagnosis
    /// cites these ids and never invents new ones.
    fn citations(&self) -> Vec<(EvidenceId, EvidenceRef)>;
    /// Capture-level quality the diagnosis inherits, when measured.
    fn capture_quality(&self) -> Option<CaptureQualityAssessment>;
    /// Statements the detection run made about its own limits, carried into
    /// the diagnosis so a partial read is never mistaken for a clean one.
    fn run_limitations(&self) -> Vec<String>;
}

/// Supplies the TCP session facts that put anomalies in context
/// (PCAP-SD-006 §14.3). Sessions are read from the finished session analysis,
/// not re-derived.
pub trait SessionProvider: Send + Sync {
    /// Observed TCP sessions, heaviest first, within the tracking cap.
    fn sessions(&self) -> Vec<TcpSessionObservation>;
}

/// Supplies the reconstructed protocol exchanges (PCAP-SD-006 §14.3).
pub trait ProtocolExchangeProvider: Send + Sync {
    /// DNS transactions, in capture order.
    fn dns_exchanges(&self) -> Vec<DnsExchange>;
    /// TLS handshakes, in capture order.
    fn tls_exchanges(&self) -> Vec<TlsExchange>;
    /// HTTP interactions, in capture order.
    fn http_exchanges(&self) -> Vec<HttpExchange>;
}

/// Supplies the hypothesis generation rules (PCAP-SD-006 §14.3). The
/// implementation registers the templates; the diagnosis arms them.
pub trait HypothesisRuleProvider: Send + Sync {
    /// The generation rule set's own version, recorded with the run for the
    /// determinism claim (PCAP-SD-006 §16.3).
    fn provider_version(&self) -> &str;
    /// Arms the templates the anomaly facts trigger (PCAP-SD-006 §6.3). One
    /// candidate per template and phenomena group; a template that nothing
    /// triggers stays out, and a template triggered repeatedly keeps the
    /// triggering anomalies together on one candidate.
    fn candidates(&self, facts: &HypothesisFacts) -> Vec<HypothesisCandidate>;
}

/// The scoring policy: weights evidence into a net score and orders the
/// competing hypotheses (PCAP-SD-006 §14.3, PCAP-PLAN-001 DR-020).
///
/// The application calls this trait; the implementation owns the weight table
/// and the six constraints of §7.5. The score compares hypotheses inside one
/// diagnostic scope only, it is never a probability, and the contribution
/// detail the caller passed in stays with the caller (§7.5 constraints 1, 5
/// and 6).
pub trait DiagnosticPolicyProvider: Send + Sync {
    /// The policy's own version, recorded with the run (§16.3).
    fn policy_version(&self) -> &str;
    /// The resource bounds one run executes under (§16.2).
    fn limits(&self) -> DiagnosticLimits;
    /// Weights the contributions into the support and counter totals of §7.5,
    /// with the duplicate-evidence constraints handled inside: contributions
    /// that share an independence group are counted once, at their strongest,
    /// and neutral contributions weigh nothing (§7.5 constraints 2~4).
    fn tally(&self, contributions: &[EvidenceContribution]) -> ScoreTally;

    /// `net_score = support − counter` over the contributions (§7.5). A
    /// comparator between hypotheses in one scope, never a probability
    /// (§7.5 constraint 5).
    fn net_score(&self, contributions: &[EvidenceContribution]) -> i64 {
        self.tally(contributions).net()
    }
    /// Orders the candidates by the six comparison dimensions of §8.3. The
    /// implementation must keep ties: a stable order that reports every equal
    /// candidate instead of forcing one answer (§8.4).
    fn rank(&self, candidates: Vec<HypothesisCandidateScore>) -> Vec<HypothesisCandidateScore>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{AnomalyId, EvidenceType, FaultDomain, TemplateTrigger};

    #[test]
    fn weights_follow_the_specification_table() {
        // PCAP-SD-006 §7.5: STRONG=3, MODERATE=2, WEAK=1.
        let strong = EvidenceContribution {
            evidence_id: EvidenceId::new("evd-00001").expect("valid id"),
            direction: EvidenceDirection::Support,
            strength: EvidenceStrength::Strong,
            relevance: EvidenceRelevance::High,
            independence_group: None,
        };
        let moderate = EvidenceContribution {
            strength: EvidenceStrength::Moderate,
            ..strong.clone()
        };
        let weak = EvidenceContribution {
            strength: EvidenceStrength::Weak,
            ..strong.clone()
        };
        assert_eq!(strong.base_weight(), 3);
        assert_eq!(moderate.base_weight(), 2);
        assert_eq!(weak.base_weight(), 1);
        assert_eq!(strong.direction.as_str(), "SUPPORT");
    }

    #[test]
    fn the_candidate_holds_its_template_and_triggers() {
        let template = pcap_domain::HypothesisTemplate::by_rule_id("HYP-TCP-001").expect("tcp-001");
        let candidate = HypothesisCandidate {
            template,
            anomalies: vec![AnomalyId::new(1).expect("valid id")],
        };
        assert_eq!(
            candidate.template.trigger,
            TemplateTrigger::SynRetransmissionWithoutSynAck
        );
        assert_eq!(candidate.template.fault_domain, FaultDomain::NetworkPath);
        assert!(candidate
            .template
            .required_evidence
            .contains(&EvidenceType::PacketReference));
    }
}
