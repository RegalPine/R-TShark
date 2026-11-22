//! The execution semantics of one rule evaluation (PCAP-SD-005 §6, §18.2).
//!
//! A rule is never asked to decide "normal" from missing input. [`RuleOutcome`]
//! keeps the three states the specification names, and the orchestrator maps
//! them onto the coverage report: a rule that was not executed, and a rule whose
//! input could not support a judgement, are counted separately from a rule that
//! judged its input and found nothing (§5.5, §18.2 — the red line that forbids
//! presenting an unknown as a zero).
use pcap_domain::anomaly::rules::evaluate;
use pcap_domain::{
    AnomalyType, CaptureQualityAssessment, DetectionRule, DetectionThresholds, DnsExchange,
    FindingQuality, FlowKey, HttpExchange, ObservationType, ObservationWindow, PacketTimestamp,
    RuleExecutionScope, RuleGroup, RuleHit, RuleInput, TcpBehaviourFact, TlsExchange,
    TransportFlowSummary,
};

/// Why a rule did not run at all, which coverage must never fold into "clean".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// Configuration disabled the rule (§12's `enabled_rules` resolution).
    Disabled,
    /// The request's protocol or anomaly-type filter excluded it (REQ-003 §4.1).
    OutsideRequestScope,
    /// The observation produced no entity of the rule's scope: the run held
    /// nothing of that kind, which says something about the traffic and
    /// nothing about the rule's input.
    NoCandidates,
}

impl SkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::OutsideRequestScope => "outside_request_scope",
            Self::NoCandidates => "no_candidates",
        }
    }
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The three states one rule evaluation can end in (§6.2).
#[derive(Clone, Debug, PartialEq)]
pub enum RuleOutcome {
    /// The rule judged its input. Empty `findings` means it judged and found
    /// nothing, the only state a report may present as clean; `unresolved`
    /// keeps the inputs it could not judge, so a partial run is never read as
    /// a complete one.
    Detected {
        findings: Vec<RuleHit>,
        unresolved: Vec<String>,
    },
    /// The rule never ran in this run.
    Skipped { reason: SkipReason },
    /// The rule ran but the facts it declares as required were not there, so
    /// no verdict about the anomaly is available (§6.3).
    InsufficientData {
        missing: Vec<ObservationType>,
        reasons: Vec<String>,
    },
}

impl RuleOutcome {
    /// Whether the rule was executed at all: only `Skipped` was not.
    pub const fn executed(&self) -> bool {
        !matches!(self, Self::Skipped { .. })
    }

    /// Whether the run may state that this anomaly was not observed. Anything
    /// skipped, unsupported or partly unresolved keeps this false (§18.2).
    pub fn proved_absent(&self) -> bool {
        matches!(
            self,
            Self::Detected { findings, unresolved } if findings.is_empty() && unresolved.is_empty()
        )
    }

    /// The hits the rule produced, empty for the states that produced none.
    pub fn findings(&self) -> &[RuleHit] {
        match self {
            Self::Detected { findings, .. } => findings,
            _ => &[],
        }
    }

    /// Why part of the rule's work could not be judged, for the coverage
    /// report's statements.
    pub fn limitations(&self) -> &[String] {
        match self {
            Self::Detected { unresolved, .. } => unresolved,
            Self::InsufficientData { reasons, .. } => reasons,
            Self::Skipped { .. } => &[],
        }
    }
}

/// One flow's reduced facts, the input the transport and performance scopes
/// judge (§5.4).
#[derive(Clone, Copy, Debug)]
pub struct FlowObservation<'a> {
    pub flow: &'a FlowKey,
    pub summary: &'a TransportFlowSummary,
    pub facts: &'a [TcpBehaviourFact],
}

/// What the request constrained the run to (REQ-003 §4.1). The time range is
/// applied to the findings, not to the inputs: excluding an unstamped finding
/// would turn a missing timestamp into a claim that the anomaly is absent.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestFilter<'a> {
    /// Protocol names, lowercase; `None` or empty accepts every protocol.
    pub protocols: Option<&'a [String]>,
    /// Anomaly types the client asked for; `None` or empty accepts every type.
    pub anomaly_types: Option<&'a [AnomalyType]>,
    /// Only findings stamped inside this window are reported.
    pub time_range: Option<(PacketTimestamp, PacketTimestamp)>,
}

/// The facts one detection run may read, as the rule set's declared inputs
/// consume them (§6.2). It borrows: a run never copies a flow or an exchange.
#[derive(Clone, Debug)]
pub struct EvaluationContext<'a> {
    capture_id: &'a str,
    window: ObservationWindow,
    flows: Vec<FlowObservation<'a>>,
    dns: &'a [DnsExchange],
    tls: &'a [TlsExchange],
    http: &'a [HttpExchange],
    quality: Option<&'a CaptureQualityAssessment>,
    filter: RequestFilter<'a>,
    /// Whether the deployment produced the transport facts at all. A capture
    /// with no TCP flow and a run without the observation port are different
    /// statements, and coverage must be able to tell them apart (§18.2).
    transport_provided: bool,
    /// Whether the exchange reconstruction ran.
    exchanges_provided: bool,
}

impl<'a> EvaluationContext<'a> {
    /// A context that holds nothing yet, bounded by the given observation
    /// window; each family of facts is attached as the pipelines finish it.
    pub fn new(capture_id: &'a str, window: ObservationWindow) -> Self {
        Self {
            capture_id,
            window,
            flows: Vec::new(),
            dns: &[],
            tls: &[],
            http: &[],
            quality: None,
            filter: RequestFilter::default(),
            transport_provided: false,
            exchanges_provided: false,
        }
    }

    pub fn with_flows(mut self, flows: Vec<FlowObservation<'a>>) -> Self {
        self.flows = flows;
        self.transport_provided = true;
        self
    }

    pub fn with_exchanges(
        mut self,
        dns: &'a [DnsExchange],
        tls: &'a [TlsExchange],
        http: &'a [HttpExchange],
    ) -> Self {
        self.dns = dns;
        self.tls = tls;
        self.http = http;
        self.exchanges_provided = true;
        self
    }

    pub fn with_quality(mut self, quality: &'a CaptureQualityAssessment) -> Self {
        self.quality = Some(quality);
        self
    }

    pub fn with_filter(mut self, filter: RequestFilter<'a>) -> Self {
        self.filter = filter;
        self
    }

    pub const fn window(&self) -> ObservationWindow {
        self.window
    }

    pub const fn quality(&self) -> Option<&'a CaptureQualityAssessment> {
        self.quality
    }

    /// The protocol a rule belongs to, for the request's protocol filter. The
    /// group is the specification's own partition (§5.2), and a performance
    /// rule reads TCP, so it is filtered as TCP is.
    pub fn protocol_of(rule: &DetectionRule) -> &'static str {
        match rule.rule_id.group() {
            Some(RuleGroup::Tcp) | Some(RuleGroup::Performance) => "tcp",
            Some(RuleGroup::Dns) => "dns",
            Some(RuleGroup::Tls) => "tls",
            Some(RuleGroup::Http) => "http",
            Some(RuleGroup::Capture) | None => "capture",
        }
    }

    /// Whether the request left this rule in scope (§4.1's filters). A filter
    /// that names nothing of one protocol does not disable its rules; it means
    /// the run was not asked to judge them, which coverage reports as skipped.
    pub fn selects(&self, rule: &DetectionRule) -> bool {
        if let Some(protocols) = self.filter.protocols {
            if !protocols.is_empty() && !protocols.iter().any(|p| p == Self::protocol_of(rule)) {
                return false;
            }
        }
        if let Some(types) = self.filter.anomaly_types {
            if !types.is_empty() && !types.contains(&rule.anomaly_type) {
                return false;
            }
        }
        true
    }

    /// The requested window, for the orchestrator that filters findings.
    pub const fn time_range(&self) -> Option<(PacketTimestamp, PacketTimestamp)> {
        self.filter.time_range
    }

    /// Whether the run was given the fact family this rule reads. Without it
    /// the rule cannot be reported as having judged nothing about real traffic:
    /// it was not run at all (§18.2).
    fn family_available(&self, rule: &DetectionRule) -> bool {
        if required_of(rule, ObservationType::CaptureQuality) {
            return self.quality.is_some();
        }
        match rule.execution_scope {
            RuleExecutionScope::Packet
            | RuleExecutionScope::Flow
            | RuleExecutionScope::TransportSession => self.transport_provided,
            RuleExecutionScope::ApplicationSession | RuleExecutionScope::ProtocolExchange => {
                self.exchanges_provided
            }
            RuleExecutionScope::Capture | RuleExecutionScope::CrossEntity => true,
        }
    }

    /// Every object the rule can be judged against (§5.4's scope decides which
    /// reduced fact family is handed to it).
    pub fn inputs_for(&self, rule: &DetectionRule) -> Vec<RuleInput<'a>> {
        if !self.selects(rule) {
            return Vec::new();
        }
        match rule.execution_scope {
            RuleExecutionScope::Packet | RuleExecutionScope::TransportSession => self
                .flows
                .iter()
                .map(|flow| RuleInput::Transport {
                    capture_id: self.capture_id,
                    flow: flow.flow,
                    summary: flow.summary,
                    facts: flow.facts,
                    window: self.window,
                })
                .collect(),
            RuleExecutionScope::Flow => self
                .flows
                .iter()
                .map(|flow| RuleInput::Rtt {
                    capture_id: self.capture_id,
                    flow: flow.flow,
                    summary: flow.summary,
                    statistics: &flow.summary.rtt,
                    window: self.window,
                })
                .collect(),
            RuleExecutionScope::ProtocolExchange | RuleExecutionScope::ApplicationSession => {
                self.exchange_inputs(rule)
            }
            RuleExecutionScope::Capture | RuleExecutionScope::CrossEntity => self
                .quality
                .map(|quality| RuleInput::Capture {
                    capture_id: self.capture_id,
                    quality,
                    window: self.window,
                })
                .into_iter()
                .collect(),
        }
    }

    /// The exchange objects one protocol's rules read. `ApplicationSession`
    /// and `ProtocolExchange` both read the reconstructed records; the scope
    /// only states what the rule is judging (§5.4).
    fn exchange_inputs(&self, rule: &DetectionRule) -> Vec<RuleInput<'a>> {
        let group = rule.rule_id.group();
        let mut inputs: Vec<RuleInput<'a>> = Vec::new();
        if group == Some(RuleGroup::Dns) {
            inputs.extend(self.dns.iter().map(|exchange| RuleInput::Dns {
                capture_id: self.capture_id,
                exchange,
                window: self.window,
            }));
        }
        if group == Some(RuleGroup::Tls) {
            inputs.extend(self.tls.iter().map(|exchange| RuleInput::Tls {
                capture_id: self.capture_id,
                exchange,
                window: self.window,
            }));
        }
        if group == Some(RuleGroup::Http) {
            inputs.extend(self.http.iter().map(|exchange| RuleInput::Http {
                capture_id: self.capture_id,
                exchange,
                window: self.window,
            }));
        }
        inputs
    }
}

/// The observations a rule declares as required, for the coverage report.
fn required_observations(rule: &DetectionRule) -> Vec<ObservationType> {
    let mut types: Vec<ObservationType> = rule
        .input_requirements
        .iter()
        .filter(|requirement| requirement.required)
        .map(|requirement| requirement.observation_type)
        .collect();
    types.sort();
    types.dedup();
    types
}

/// Whether the rule needs one specific observation at all.
fn required_of(rule: &DetectionRule, kind: ObservationType) -> bool {
    required_observations(rule).contains(&kind)
}

/// Executes one rule definition against one context (§6.2's three states).
pub fn execute_rule(
    rule: &DetectionRule,
    context: &EvaluationContext<'_>,
    thresholds: &DetectionThresholds,
) -> RuleOutcome {
    if !rule.enabled {
        return RuleOutcome::Skipped {
            reason: SkipReason::Disabled,
        };
    }
    if !context.selects(rule) {
        return RuleOutcome::Skipped {
            reason: SkipReason::OutsideRequestScope,
        };
    }
    let inputs = context.inputs_for(rule);
    if inputs.is_empty() {
        if !context.family_available(rule) {
            return RuleOutcome::InsufficientData {
                missing: required_observations(rule),
                reasons: vec![format!(
                    "{} reads {} facts this run was not given, so the rule was not judged",
                    rule.rule_id,
                    EvaluationContext::protocol_of(rule)
                )],
            };
        }
        return RuleOutcome::Skipped {
            reason: SkipReason::NoCandidates,
        };
    }
    let mut findings: Vec<RuleHit> = Vec::new();
    let mut unresolved: Vec<String> = Vec::new();
    let mut missing: Vec<ObservationType> = Vec::new();
    for input in inputs {
        let gaps = input.missing_required(&rule.input_requirements);
        if !gaps.is_empty() {
            let named = gaps
                .iter()
                .copied()
                .map(ObservationType::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            missing.extend(gaps);
            unresolved.push(format!("{}: the input did not carry {named}", rule.rule_id));
            continue;
        }
        for hit in evaluate(rule, &input, thresholds) {
            if hit.quality == FindingQuality::InsufficientData {
                unresolved.push(hit.description);
            } else {
                findings.push(hit);
            }
        }
    }
    if findings.is_empty() && !unresolved.is_empty() {
        missing.sort();
        missing.dedup();
        return RuleOutcome::InsufficientData {
            missing,
            reasons: unresolved,
        };
    }
    RuleOutcome::Detected {
        findings,
        unresolved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, Endpoint, ObservationDirectionality, ObservationRequirement,
        RuleId, RuleVersion, Severity, SeverityPolicy, TransportFlowState,
    };

    /// A window that states nothing about elapsed time: these tests judge §6.2's
    /// three states, not the thresholds that read a clock from the window.
    fn window() -> ObservationWindow {
        ObservationWindow::new(None, false)
    }

    fn rule(
        group: RuleGroup,
        number: u32,
        kind: AnomalyType,
        scope: RuleExecutionScope,
        required: &[ObservationType],
    ) -> DetectionRule {
        DetectionRule::new(
            RuleId::new(group, number).expect("a valid id"),
            format!("rule {number}"),
            "for the execution-semantics tests",
            kind,
            RuleVersion::INITIAL,
            SeverityPolicy::new(Severity::Medium),
            scope,
            required
                .iter()
                .copied()
                .map(ObservationRequirement::required)
                .collect(),
        )
    }

    /// A TCP rule whose declared input the transport family can supply.
    fn transport_rule() -> DetectionRule {
        rule(
            RuleGroup::Tcp,
            1,
            AnomalyType::TcpRetransmission,
            RuleExecutionScope::TransportSession,
            &[ObservationType::TransportSummary],
        )
    }

    /// The one frozen capture rule, whose whole input a test can hand over.
    fn capture_rule() -> DetectionRule {
        rule(
            RuleGroup::Capture,
            1,
            AnomalyType::CaptureIncomplete,
            RuleExecutionScope::Capture,
            &[ObservationType::CaptureQuality],
        )
    }

    /// A capture whose only defect is that `defect` records arrived cut short.
    fn quality(defect: u64) -> CaptureQualityAssessment {
        CaptureQualityAssessment {
            packet_count: 500,
            truncated_packets: defect,
            partial_packets: 0,
            failed_packets: 0,
            tcp_packets: 200,
            syn_packets: 10,
            syn_ack_packets: 10,
            directionality: ObservationDirectionality::Bidirectional,
            mid_capture_start: Some(false),
            interface_drops: Some(0),
            content_hash: None,
        }
    }

    fn flow_key() -> FlowKey {
        FlowKey::observed(
            Endpoint::network("10.0.0.1".to_string(), Some(5000)),
            Endpoint::network("10.0.0.2".to_string(), Some(443)),
            "tcp",
        )
        .expect("distinct endpoints")
    }

    /// A run the transport pipeline completed for one conversation.
    fn transport_run<'a>(
        key: &'a FlowKey,
        summary: &'a TransportFlowSummary,
        facts: &'a [TcpBehaviourFact],
    ) -> EvaluationContext<'a> {
        EvaluationContext::new("a.pcap", window()).with_flows(vec![FlowObservation {
            flow: key,
            summary,
            facts,
        }])
    }

    fn judged(rule: &DetectionRule, context: &EvaluationContext<'_>) -> RuleOutcome {
        execute_rule(rule, context, &DetectionThresholds::default())
    }

    #[test]
    fn a_disabled_rule_is_not_executed_and_cannot_report_absence() {
        let mut subject = transport_rule();
        subject.enabled = false;
        // The family is there and a candidate is there, so only the
        // configuration can be what kept the rule out of the run.
        let key = flow_key();
        let summary = TransportFlowState::new().finish();
        let facts: Vec<TcpBehaviourFact> = Vec::new();
        let outcome = judged(&subject, &transport_run(&key, &summary, &facts));
        assert_eq!(
            outcome,
            RuleOutcome::Skipped {
                reason: SkipReason::Disabled
            }
        );
        assert!(!outcome.executed());
        assert!(
            !outcome.proved_absent(),
            "§18.2: a rule that never ran says nothing about normality"
        );
        assert!(outcome.findings().is_empty());
        assert!(outcome.limitations().is_empty());
    }

    #[test]
    fn a_request_that_named_other_protocols_skips_without_judging() {
        let subject = transport_rule();
        let protocols = ["dns".to_string()];
        let context = EvaluationContext::new("a.pcap", window()).with_filter(RequestFilter {
            protocols: Some(&protocols),
            ..RequestFilter::default()
        });
        assert_eq!(
            judged(&subject, &context),
            RuleOutcome::Skipped {
                reason: SkipReason::OutsideRequestScope
            }
        );
        let wanted = [AnomalyType::DnsTimeout];
        let typed = EvaluationContext::new("a.pcap", window()).with_filter(RequestFilter {
            anomaly_types: Some(&wanted),
            ..RequestFilter::default()
        });
        assert!(!typed.selects(&subject));
        // A filter that names nothing asks for everything: reading an empty
        // list as "nothing was wanted" would skip the whole rule set and still
        // print a coverage report that looks judged.
        let nothing: Vec<String> = Vec::new();
        let types: Vec<AnomalyType> = Vec::new();
        let open = EvaluationContext::new("a.pcap", window()).with_filter(RequestFilter {
            protocols: Some(&nothing),
            anomaly_types: Some(&types),
            ..RequestFilter::default()
        });
        assert!(open.selects(&subject));
    }

    #[test]
    fn a_fact_family_the_run_never_produced_leaves_the_rule_unjudged() {
        let subject = transport_rule();
        // No transport stage ran at all, which is a different statement from a
        // capture that held no TCP conversation (§18.2).
        let outcome = judged(&subject, &EvaluationContext::new("a.pcap", window()));
        let RuleOutcome::InsufficientData { missing, reasons } = &outcome else {
            panic!("a run without the facts a rule reads judged nothing: {outcome:?}");
        };
        assert_eq!(*missing, vec![ObservationType::TransportSummary]);
        assert_eq!(reasons.len(), 1);
        assert!(
            reasons[0].contains("tcp"),
            "the limitation names the family that was absent: {}",
            reasons[0]
        );
        assert!(!outcome.proved_absent());
        assert!(outcome.findings().is_empty());
    }

    #[test]
    fn a_family_that_was_read_and_held_nothing_is_stated_apart() {
        let subject = transport_rule();
        let context = EvaluationContext::new("a.pcap", window()).with_flows(Vec::new());
        let outcome = judged(&subject, &context);
        assert_eq!(
            outcome,
            RuleOutcome::Skipped {
                reason: SkipReason::NoCandidates
            },
            "the facts were produced, so this is not insufficient data"
        );
        assert!(!outcome.executed());
        assert!(!outcome.proved_absent());
    }

    #[test]
    fn a_candidate_missing_a_required_fact_is_not_judged_and_says_which_fact() {
        // A flow-level rule that also reads behaviour facts: the reduced RTT
        // input cannot answer for them, so the rule reports the gap instead of
        // concluding that the phenomenon is absent (§6.3).
        let subject = rule(
            RuleGroup::Performance,
            1,
            AnomalyType::HighRetransmissionRate,
            RuleExecutionScope::Flow,
            &[
                ObservationType::RttStatistics,
                ObservationType::TcpBehaviour,
            ],
        );
        let key = flow_key();
        let summary = TransportFlowState::new().finish();
        let facts: Vec<TcpBehaviourFact> = Vec::new();
        let outcome = judged(&subject, &transport_run(&key, &summary, &facts));
        let RuleOutcome::InsufficientData { missing, reasons } = &outcome else {
            panic!("RTT statistics cannot supply behaviour facts: {outcome:?}");
        };
        assert_eq!(*missing, vec![ObservationType::TcpBehaviour]);
        assert!(
            reasons[0].contains("tcp_behaviour"),
            "the limitation names the fact the input did not carry: {}",
            reasons[0]
        );
        assert!(!outcome.proved_absent());
    }

    #[test]
    fn a_defect_the_capture_rule_found_is_a_finding_not_an_absence() {
        let subject = capture_rule();
        let assessment = quality(12);
        let context = EvaluationContext::new("a.pcap", window()).with_quality(&assessment);
        let outcome = judged(&subject, &context);
        let RuleOutcome::Detected {
            findings,
            unresolved,
        } = &outcome
        else {
            panic!("a record delivered cut short is a statement: {outcome:?}");
        };
        assert_eq!(findings.len(), 1);
        assert!(unresolved.is_empty());
        assert_eq!(
            outcome.findings()[0].anomaly_type,
            AnomalyType::CaptureIncomplete
        );
        assert!(outcome.limitations().is_empty());
        assert!(!outcome.proved_absent());
    }

    #[test]
    fn only_a_judgement_that_found_nothing_and_left_nothing_is_clean() {
        let subject = capture_rule();
        let assessment = quality(0);
        let context = EvaluationContext::new("a.pcap", window()).with_quality(&assessment);
        let outcome = judged(&subject, &context);
        assert_eq!(
            outcome,
            RuleOutcome::Detected {
                findings: Vec::new(),
                unresolved: Vec::new(),
            }
        );
        assert!(
            outcome.proved_absent(),
            "the rule judged every candidate it was given and stated nothing"
        );
    }

    #[test]
    fn a_rule_that_could_judge_nothing_about_its_input_says_so_as_a_limitation() {
        let subject = capture_rule();
        let assessment = CaptureQualityAssessment {
            packet_count: 0,
            ..quality(0)
        };
        let context = EvaluationContext::new("a.pcap", window()).with_quality(&assessment);
        let outcome = judged(&subject, &context);
        let RuleOutcome::InsufficientData { missing, reasons } = &outcome else {
            panic!("an empty capture assesses nothing: {outcome:?}");
        };
        // Every declared fact was handed over; it is their content that carries
        // no verdict, so `missing` stays empty while the limitation is stated.
        assert!(missing.is_empty());
        assert_eq!(reasons.len(), 1);
        assert!(
            !outcome.proved_absent(),
            "§18.2: an unjudgeable input is not a zero"
        );
    }

    #[test]
    fn findings_and_unresolved_candidates_are_kept_apart_in_one_state() {
        let hit = RuleHit::new(
            RuleId::new(RuleGroup::Tcp, 1).expect("a valid id"),
            RuleVersion::INITIAL,
            AnomalyType::TcpRetransmission,
            Severity::Medium,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            "one retransmitted segment",
        );
        let partial = RuleOutcome::Detected {
            findings: vec![hit.clone()],
            unresolved: vec!["one flow carried no sequence space".to_string()],
        };
        assert_eq!(partial.findings().len(), 1);
        assert_eq!(partial.limitations().len(), 1);
        assert!(
            !partial.proved_absent(),
            "a settled part of a scope is not the whole of it"
        );
        let whole = RuleOutcome::Detected {
            findings: vec![hit],
            unresolved: Vec::new(),
        };
        assert!(whole.limitations().is_empty());
        assert!(
            !whole.proved_absent(),
            "a rule that reported the anomaly cannot also report it absent"
        );
    }

    #[test]
    fn a_performance_rule_is_filtered_as_the_traffic_it_reads() {
        let subject = rule(
            RuleGroup::Performance,
            2,
            AnomalyType::HighRtt,
            RuleExecutionScope::Flow,
            &[ObservationType::RttStatistics],
        );
        // §11's rules read the flow's own measurements, so a request narrowed to
        // TCP asks for them and a request narrowed to DNS does not.
        assert_eq!(EvaluationContext::protocol_of(&subject), "tcp");
        let tcp = ["tcp".to_string()];
        let dns = ["dns".to_string()];
        let broad = EvaluationContext::new("a.pcap", window()).with_filter(RequestFilter {
            protocols: Some(&tcp),
            ..RequestFilter::default()
        });
        let narrow = EvaluationContext::new("a.pcap", window()).with_filter(RequestFilter {
            protocols: Some(&dns),
            ..RequestFilter::default()
        });
        assert!(broad.selects(&subject));
        assert!(!narrow.selects(&subject));
        assert!(narrow.inputs_for(&subject).is_empty());
    }
}
