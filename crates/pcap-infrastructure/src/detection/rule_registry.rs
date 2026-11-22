//! The built-in detection rule registry (PCAP-SD-005 §5.1~§5.5, §12;
//! PCAP-PLAN-001 §5.2). It is the single source of truth for *which* rules
//! exist, what each one reports and what it needs to judge, so configuration,
//! the coverage report and the MCP tool all answer from one table instead of
//! three copies that can drift.
//!
//! The 31 built-ins are TCP 9 + DNS 6 + TLS 4 + HTTP 6 + PERF 5 + CAP 1, the
//! set PCAP-PLAN-001 §5.2 freezes: SD-005's 30 named rules plus the reserved
//! `PCAP-RULE-CAP-001`. Their judgement predicates arrive in A3.4~A3.8b; the
//! definitions here already state identity, scope, input dependency and
//! evidence policy, because those are what the planner, the coverage report
//! and `[detection]` configuration consume.
//!
//! Resolving a configuration never invents a rule: an id that is malformed or
//! unknown to the table is an error, which is how PCAP-PLAN-001 §11.6 D-04
//! ("`enabled_rules` and `rules` are strings, not `RuleId`s") gets closed.
use crate::DetectionConfig;
use pcap_domain::anomaly::category::AnomalyType;
use pcap_domain::anomaly::confidence::{ConfidencePolicy, SeverityPolicy};
use pcap_domain::anomaly::rule::{
    DetectionRule, ObservationRequirement, ObservationType, RuleExecutionScope, RuleGroup, RuleId,
    RuleVersion,
};
use pcap_domain::anomaly::rules::{
    DetectionResourcePolicy, DetectionThresholds, DnsThresholds, HttpThresholds,
    PerformanceThresholds, RuleTuningSnapshot, TcpThresholds, TlsThresholds,
};
use pcap_domain::anomaly::severity::Severity;
use pcap_domain::diagnosis::confidence::ConfidenceLevel;
use std::collections::{BTreeMap, BTreeSet};

/// The rule set version recorded when configuration leaves
/// `[detection] rule_set_version` empty. PCAP-SD-005 §12.1 makes it a string
/// and §5.3 makes a changed default threshold a configuration-version event,
/// so the built-in table ships one version and any tuning bumps it.
pub const DEFAULT_RULE_SET_VERSION: &str = "1.0.0";

/// Why a `[detection]` section could not be resolved into a rule set.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("rule id {0} is not spelled PCAP-RULE-<TCP|DNS|TLS|HTTP|PERF|CAP>-<NNN>")]
    MalformedRuleId(String),
    #[error("rule id {0} names no built-in rule")]
    UnknownRuleId(String),
    #[error("severity {value} of rule {rule} is not one of info, low, medium, high, critical")]
    InvalidSeverity { rule: String, value: String },
    #[error("{0}")]
    ZeroResourceBound(&'static str),
}

/// One row of the built-in table, in the order PCAP-SD-005 §5.2 groups them.
struct RuleSpec {
    group: RuleGroup,
    number: u32,
    name: &'static str,
    description: &'static str,
    anomaly_type: AnomalyType,
    severity: Severity,
    /// Whether context may raise a finding above `severity`. PCAP-SD-005 §13.4
    /// forbids a lone HTTP 500 or a lone RST from reaching Critical, so those
    /// rows say `false`.
    escalation: bool,
    confidence: ConfidenceLevel,
    scope: RuleExecutionScope,
    /// The observations the rule cannot judge without, then the ones it uses
    /// when present (§5.5). A rule with an unmet required input answers with
    /// insufficient data, never with "normal".
    required: &'static [ObservationType],
    optional: &'static [ObservationType],
}

use ObservationType::{
    CaptureQuality, DnsExchange, HttpExchange, RttStatistics, TcpBehaviour, TlsExchange,
    TransportSummary,
};
use RuleExecutionScope::{ApplicationSession, Capture, Flow, ProtocolExchange, TransportSession};

/// The complete built-in table. Every row is one of PCAP-PLAN-001 §5.2's 31
/// rules, in that document's order, which is also the deterministic order a
/// coverage report lists them in.
const BUILTIN: &[RuleSpec] = &[
    // ---- TCP, PCAP-SD-005 §7 ----
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 1,
        name: "TCP SYN Retransmission",
        description: "a SYN observed again in the same connection attempt (§7.1)",
        anomaly_type: AnomalyType::TcpRetransmission,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 2,
        name: "TCP Handshake Incomplete",
        description: "no complete three-way handshake, including a connect attempt that outlived its timeout (§7.2, §4 item 10)",
        anomaly_type: AnomalyType::TcpHandshakeIncomplete,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: TransportSession,
        required: &[TransportSummary],
        optional: &[TcpBehaviour],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 3,
        name: "TCP Retransmission",
        description: "a data segment observed again in the same sequence space (§7.3)",
        anomaly_type: AnomalyType::TcpRetransmission,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 4,
        name: "TCP Fast Retransmission",
        description: "a retransmission preceded by a duplicate-ACK run (§7.4)",
        anomaly_type: AnomalyType::TcpFastRetransmission,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::High,
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 5,
        name: "TCP Duplicate ACK",
        description: "acknowledgements that do not advance the sequence space (§7.5)",
        anomaly_type: AnomalyType::TcpDuplicateAck,
        severity: Severity::Low,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 6,
        name: "TCP Out-of-order",
        description: "segments observed out of sequence-space order (§7.6)",
        anomaly_type: AnomalyType::TcpOutOfOrder,
        severity: Severity::Low,
        escalation: true,
        // Reading order off a capture is the fragile part: file order is not
        // wire order (§7.6), so the baseline stays low.
        confidence: ConfidenceLevel::Low,
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 7,
        name: "TCP Reset",
        description: "a reset terminated the connection (§7.7)",
        anomaly_type: AnomalyType::TcpReset,
        severity: Severity::Medium,
        // §7.7 and §13.4: not every RST is an incident, and one RST must not
        // escalate to Critical on its own.
        escalation: false,
        confidence: ConfidenceLevel::High,
        scope: TransportSession,
        required: &[TcpBehaviour],
        optional: &[TransportSummary],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 8,
        name: "TCP Zero Window",
        description: "the receiver advertised a zero window (§7.8)",
        anomaly_type: AnomalyType::TcpZeroWindow,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::High,
        scope: TransportSession,
        required: &[TcpBehaviour],
        optional: &[TransportSummary],
    },
    RuleSpec {
        group: RuleGroup::Tcp,
        number: 9,
        name: "TCP Window Full",
        description: "the sender appears to have exhausted the advertised window (§7.9)",
        anomaly_type: AnomalyType::TcpWindowFull,
        severity: Severity::Low,
        escalation: true,
        // §7.9 asks for enough window and ACK observation before claiming it.
        confidence: ConfidenceLevel::Medium,
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    // ---- DNS, PCAP-SD-005 §8 ----
    RuleSpec {
        group: RuleGroup::Dns,
        number: 1,
        name: "DNS Query Timeout",
        description: "a query whose response never arrived inside the budget (§8.1)",
        anomaly_type: AnomalyType::DnsTimeout,
        severity: Severity::High,
        escalation: true,
        // An absent answer is inferred from the exchange state, so the
        // baseline is the middle band until correlation strengthens it.
        confidence: ConfidenceLevel::Medium,
        scope: ProtocolExchange,
        required: &[DnsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Dns,
        number: 2,
        name: "DNS NXDOMAIN",
        description: "a response carrying NXDOMAIN (§8.2)",
        anomaly_type: AnomalyType::DnsNxDomain,
        severity: Severity::Medium,
        // NXDOMAIN is a valid answer, not a protocol failure; it should not
        // escalate into a system-level finding by itself.
        escalation: false,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[DnsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Dns,
        number: 3,
        name: "DNS SERVFAIL",
        description: "a response carrying SERVFAIL (§8.3)",
        anomaly_type: AnomalyType::DnsServFail,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[DnsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Dns,
        number: 4,
        name: "DNS REFUSED",
        description: "a response carrying REFUSED (§8.4, beyond PCAP-REQ-004 §4)",
        anomaly_type: AnomalyType::DnsRefused,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[DnsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Dns,
        number: 5,
        name: "DNS Retry",
        description: "the same query observed again (§8.5)",
        anomaly_type: AnomalyType::DnsRetry,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: ProtocolExchange,
        required: &[DnsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Dns,
        number: 6,
        name: "DNS Slow Response",
        description: "a response slower than the configured budget (§8.6)",
        anomaly_type: AnomalyType::DnsSlowResponse,
        severity: Severity::Low,
        escalation: true,
        // The round trip is measured directly on the exchange.
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[DnsExchange],
        optional: &[],
    },
    // ---- TLS, PCAP-SD-005 §9 ----
    RuleSpec {
        group: RuleGroup::Tls,
        number: 1,
        name: "TLS Handshake Incomplete",
        description: "a handshake that never reached a completed state (§9.1)",
        anomaly_type: AnomalyType::TlsHandshakeIncomplete,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        // §5.4 places the handshake as a whole in the application session.
        scope: ApplicationSession,
        required: &[TlsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tls,
        number: 2,
        name: "TLS Handshake Timeout",
        description: "a handshake still pending when its budget expired (§9.2)",
        anomaly_type: AnomalyType::TlsHandshakeTimeout,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: ApplicationSession,
        required: &[TlsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tls,
        number: 3,
        name: "TLS Alert",
        description: "an alert record observed during the session (§9.3)",
        anomaly_type: AnomalyType::TlsAlert,
        severity: Severity::Medium,
        // A warning-level alert, including a clean close_notify, is normal
        // traffic; only context may raise it.
        escalation: false,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[TlsExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Tls,
        number: 4,
        name: "TLS Negotiation Failure",
        description: "no cipher suite or protocol version both sides accepted (§9.4)",
        anomaly_type: AnomalyType::TlsNegotiationFailure,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: ApplicationSession,
        required: &[TlsExchange],
        optional: &[],
    },
    // ---- HTTP, PCAP-SD-005 §10 ----
    RuleSpec {
        group: RuleGroup::Http,
        number: 1,
        name: "HTTP Request Timeout",
        description: "a request whose response never arrived inside the budget (§10.1)",
        anomaly_type: AnomalyType::HttpRequestTimeout,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: ProtocolExchange,
        required: &[HttpExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Http,
        number: 2,
        name: "HTTP Response Incomplete",
        description: "a response that ended before it was complete (§10.2, beyond PCAP-REQ-004 §4)",
        anomaly_type: AnomalyType::HttpResponseIncomplete,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: ProtocolExchange,
        required: &[HttpExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Http,
        number: 3,
        name: "HTTP Unmatched Response",
        description: "a response with no request that can be paired to it (§10.3)",
        anomaly_type: AnomalyType::HttpUnmatchedResponse,
        severity: Severity::Medium,
        escalation: true,
        // §10.3: a capture started mid-conversation looks the same, so the
        // baseline is not the high band.
        confidence: ConfidenceLevel::Medium,
        scope: ProtocolExchange,
        required: &[HttpExchange],
        optional: &[CaptureQuality],
    },
    RuleSpec {
        group: RuleGroup::Http,
        number: 4,
        name: "HTTP Client Error",
        description: "a 4xx response status (§10.4)",
        anomaly_type: AnomalyType::HttpClientError,
        severity: Severity::Low,
        escalation: false,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[HttpExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Http,
        number: 5,
        name: "HTTP Server Error",
        description: "a 5xx response status (§10.5)",
        anomaly_type: AnomalyType::HttpServerError,
        severity: Severity::Medium,
        // §13.4 states outright that a single 500 must not default to Critical.
        escalation: false,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[HttpExchange],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Http,
        number: 6,
        name: "HTTP Slow Response",
        description: "a response slower than the configured budget (§10.6)",
        anomaly_type: AnomalyType::HttpSlowResponse,
        severity: Severity::Low,
        escalation: true,
        confidence: ConfidenceLevel::High,
        scope: ProtocolExchange,
        required: &[HttpExchange],
        optional: &[],
    },
    // ---- Performance, PCAP-SD-005 §11 ----
    RuleSpec {
        group: RuleGroup::Performance,
        number: 1,
        name: "High TCP Retransmission Rate",
        description: "the retransmitted share of eligible data segments exceeds its threshold (§11.1)",
        anomaly_type: AnomalyType::HighRetransmissionRate,
        severity: Severity::High,
        escalation: true,
        // A ratio over a window is a derived metric, not one observed frame.
        confidence: ConfidenceLevel::Medium,
        scope: Flow,
        required: &[TransportSummary],
        optional: &[TcpBehaviour],
    },
    RuleSpec {
        group: RuleGroup::Performance,
        number: 2,
        name: "High RTT",
        description: "the RTT statistics of a session exceed their threshold (§11.2)",
        anomaly_type: AnomalyType::HighRtt,
        severity: Severity::Medium,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        scope: Flow,
        required: &[RttStatistics],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Performance,
        number: 3,
        name: "Low Throughput",
        description: "the effective throughput of a flow falls under its threshold (§11.3)",
        anomaly_type: AnomalyType::LowThroughput,
        severity: Severity::Low,
        escalation: true,
        // Low throughput is often a property of the application, so the
        // baseline is deliberately modest.
        confidence: ConfidenceLevel::Low,
        scope: Flow,
        required: &[TransportSummary],
        optional: &[],
    },
    RuleSpec {
        group: RuleGroup::Performance,
        number: 4,
        name: "Long Idle Interval",
        description: "an unusually long silence in an otherwise live conversation (§11.4)",
        anomaly_type: AnomalyType::LongIdleInterval,
        severity: Severity::Info,
        escalation: true,
        // §11.4: this may be a keep-alive or ordinary business waiting, so it
        // starts as an observation, not an incident.
        confidence: ConfidenceLevel::Low,
        scope: Flow,
        required: &[TransportSummary],
        optional: &[TcpBehaviour],
    },
    RuleSpec {
        group: RuleGroup::Performance,
        number: 5,
        name: "Zero Window Persistence",
        description: "a zero-window advertisement that lasts beyond its threshold (§11.5)",
        anomaly_type: AnomalyType::TcpZeroWindow,
        severity: Severity::High,
        escalation: true,
        confidence: ConfidenceLevel::Medium,
        // §13.4 ranks a long zero window above a single one; the same type as
        // TCP-008 is deliberate, since §5.2 lets several rules report one type.
        scope: TransportSession,
        required: &[TransportSummary, TcpBehaviour],
        optional: &[],
    },
    // ---- Capture quality, PCAP-SD-005 §5 naming reservation, A3.8b ----
    RuleSpec {
        group: RuleGroup::Capture,
        number: 1,
        name: "Capture Incomplete",
        description: "the capture does not cover the communication it is read as covering (§5.2 reservation, supports EVD-006)",
        anomaly_type: AnomalyType::CaptureIncomplete,
        severity: Severity::Medium,
        escalation: true,
        // The quality assessment states its own basis, so the fact is direct.
        confidence: ConfidenceLevel::High,
        scope: Capture,
        required: &[CaptureQuality],
        optional: &[],
    },
];

/// The number of built-in rules, pinned to PCAP-PLAN-001 §5.2's frozen count.
pub const BUILTIN_RULE_COUNT: usize = 31;

const fn escalation_policy(severity: Severity, escalation: bool) -> SeverityPolicy {
    if escalation {
        SeverityPolicy::new(severity)
    } else {
        SeverityPolicy::fixed(severity)
    }
}

fn requirements(spec: &RuleSpec) -> Vec<ObservationRequirement> {
    let mut requirements: Vec<ObservationRequirement> = spec
        .required
        .iter()
        .copied()
        .map(ObservationRequirement::required)
        .collect();
    requirements.extend(
        spec.optional
            .iter()
            .copied()
            .map(ObservationRequirement::optional),
    );
    requirements
}

/// The built-in table read as a registry: every rule the engine ships with, in
/// its documented order, with the identity and evidence policy resolved.
#[derive(Clone, Debug)]
pub struct RuleRegistry {
    definitions: Vec<DetectionRule>,
}

impl RuleRegistry {
    /// The 31 built-in definitions. Deterministic: the same table in the same
    /// order on every call, so a coverage report never reorders itself.
    pub fn builtin() -> Self {
        let definitions: Vec<DetectionRule> = BUILTIN
            .iter()
            .map(|spec| {
                let rule_id = RuleId::new(spec.group, spec.number)
                    .expect("the built-in table only names valid rule ids");
                let mut rule = DetectionRule::new(
                    rule_id,
                    spec.name,
                    spec.description,
                    spec.anomaly_type,
                    RuleVersion::INITIAL,
                    escalation_policy(spec.severity, spec.escalation),
                    spec.scope,
                    requirements(spec),
                );
                rule.confidence_policy = ConfidencePolicy::new(spec.confidence);
                rule
            })
            .collect();
        debug_assert_eq!(definitions.len(), BUILTIN_RULE_COUNT);
        Self { definitions }
    }

    /// Every definition, enabled or not as configuration later decides.
    pub fn definitions(&self) -> &[DetectionRule] {
        &self.definitions
    }

    pub fn find(&self, rule_id: &RuleId) -> Option<&DetectionRule> {
        self.definitions
            .iter()
            .find(|rule| &rule.rule_id == rule_id)
    }

    /// Turns `[detection]` into the rule set one analysis runs: the built-in
    /// table filtered and tuned by configuration, plus the resolved threshold
    /// snapshot the predicates will read.
    pub fn resolve(&self, config: &DetectionConfig) -> Result<RuleSet, RegistryError> {
        let thresholds = self.thresholds_of(config)?;
        let resource = self.resource_of(config)?;
        let selector = self.selector_of(config)?;
        let mut rules = Vec::with_capacity(self.definitions.len());
        for definition in &self.definitions {
            let id = definition.rule_id.as_str();
            let tuning = config.rules.get(id);
            // An explicit `enabled_rules` list selects; a rule it does not
            // mention stays out even if its own block says `enabled = true`,
            // so a list is a narrowing device and never a widening one.
            let selected = selector
                .as_ref()
                .map(|listed| listed.contains(definition.rule_id.as_str()))
                .unwrap_or(true);
            let enabled = selected && tuning.map(|tuning| tuning.enabled).unwrap_or(true);
            let severity = match tuning.and_then(|tuning| tuning.severity.as_deref()) {
                Some(value) => {
                    value
                        .parse::<Severity>()
                        .map_err(|_| RegistryError::InvalidSeverity {
                            rule: id.to_owned(),
                            value: value.to_owned(),
                        })?
                }
                None => definition.severity_policy.base(),
            };
            let mut rule = definition.clone();
            rule.enabled = enabled;
            rule.severity_policy = definition.severity_policy.with_base(severity);
            rules.push(rule);
        }
        let rule_set_version = if config.rule_set_version.trim().is_empty() {
            DEFAULT_RULE_SET_VERSION.to_owned()
        } else {
            config.rule_set_version.trim().to_owned()
        };
        Ok(RuleSet {
            rules,
            thresholds,
            resource,
            rule_set_version,
        })
    }

    /// The execution bounds of §19.1: the §21 initial values, with every
    /// `[detection.resource]` key that was written overriding the one it
    /// names. A bound written as zero is refused instead of being obeyed —
    /// running with it would report nothing, which is a misconfiguration to
    /// surface, not a state to analyse in (PCAP-SD-005 §19.3).
    fn resource_of(
        &self,
        config: &DetectionConfig,
    ) -> Result<DetectionResourcePolicy, RegistryError> {
        let configured = &config.resource;
        let defaults = DetectionResourcePolicy::default();
        let policy = DetectionResourcePolicy {
            max_concurrent_rules: configured
                .max_concurrent_rules
                .unwrap_or(defaults.max_concurrent_rules),
            max_pending_findings: configured
                .max_pending_findings
                .unwrap_or(defaults.max_pending_findings),
            max_findings_per_entity: configured
                .max_findings_per_entity
                .unwrap_or(defaults.max_findings_per_entity),
            max_evidence_per_finding: configured
                .max_evidence_per_finding
                .unwrap_or(defaults.max_evidence_per_finding),
            max_correlation_candidates: configured
                .max_correlation_candidates
                .unwrap_or(defaults.max_correlation_candidates),
            // An unset duration stays unset: §19.1's bound only exists once
            // somebody chose it, and until PCAP-SD-012's budget lands (A5.7)
            // the task's own lifecycle is what bounds the run.
            maximum_execution_duration_ms: configured.maximum_execution_duration_ms,
        };
        policy
            .validate()
            .map_err(|error| RegistryError::ZeroResourceBound(error.field))?;
        Ok(policy)
    }

    /// The enabled-id selector, validated against the table. `None` means the
    /// configuration listed nothing and the whole built-in set runs.
    fn selector_of(
        &self,
        config: &DetectionConfig,
    ) -> Result<Option<BTreeSet<String>>, RegistryError> {
        if config.enabled_rules.is_empty() {
            return Ok(None);
        }
        let mut listed = BTreeSet::new();
        for value in &config.enabled_rules {
            let id = self.known_id(value)?;
            listed.insert(id.as_str().to_owned());
        }
        Ok(Some(listed))
    }

    /// Reads and validates one configured rule id: canonical spelling, and a
    /// rule this registry actually has (PCAP-PLAN-001 §11.6 D-04).
    fn known_id(&self, value: &str) -> Result<RuleId, RegistryError> {
        let id =
            RuleId::parse(value).map_err(|_| RegistryError::MalformedRuleId(value.to_owned()))?;
        if self.find(&id).is_none() {
            return Err(RegistryError::UnknownRuleId(value.to_owned()));
        }
        Ok(id)
    }

    /// The threshold snapshot: every `[detection.*]` group value, plus each
    /// `[detection.rules.<ID>]` block, keyed by its parsed rule identity.
    fn thresholds_of(
        &self,
        config: &DetectionConfig,
    ) -> Result<DetectionThresholds, RegistryError> {
        let mut per_rule: BTreeMap<RuleId, RuleTuningSnapshot> = BTreeMap::new();
        for (key, tuning) in &config.rules {
            let id = self.known_id(key)?;
            let severity =
                match tuning.severity.as_deref() {
                    Some(value) => Some(value.parse::<Severity>().map_err(|_| {
                        RegistryError::InvalidSeverity {
                            rule: key.clone(),
                            value: value.to_owned(),
                        }
                    })?),
                    None => None,
                };
            per_rule.insert(
                id,
                RuleTuningSnapshot {
                    enabled: Some(tuning.enabled),
                    severity,
                    timeout_ms: tuning.timeout_ms,
                    threshold_ms: tuning.threshold_ms,
                    min_occurrences: tuning.min_occurrences,
                },
            );
        }
        Ok(DetectionThresholds {
            tcp: TcpThresholds {
                minimum_retransmission_samples: config.tcp.minimum_retransmission_samples,
                retransmission_rate_threshold: config.tcp.retransmission_rate_threshold,
                duplicate_ack_threshold: config.tcp.duplicate_ack_threshold,
                high_rtt_threshold_ms: config.tcp.high_rtt_threshold_ms,
                zero_window_persistence_ms: config.tcp.zero_window_persistence_ms,
            },
            dns: DnsThresholds {
                udp_timeout_ms: config.dns.udp_timeout_ms,
                tcp_timeout_ms: config.dns.tcp_timeout_ms,
                slow_response_threshold_ms: config.dns.slow_response_threshold_ms,
                enable_retry_detection: config.dns.enable_retry_detection,
            },
            tls: TlsThresholds {
                handshake_timeout_ms: config.tls.handshake_timeout_ms,
                enable_alert_detection: config.tls.enable_alert_detection,
            },
            http: HttpThresholds {
                response_timeout_ms: config.http.response_timeout_ms,
                slow_response_threshold_ms: config.http.slow_response_threshold_ms,
                report_4xx: config.http.report_4xx,
                report_5xx: config.http.report_5xx,
            },
            performance: PerformanceThresholds {
                minimum_rtt_samples: config.performance.minimum_rtt_samples,
                high_rtt_threshold_ms: config.performance.high_rtt_threshold_ms,
                low_throughput_threshold_bps: config.performance.low_throughput_threshold_bps,
                minimum_payload_bytes: config.performance.minimum_payload_bytes,
            },
            per_rule,
        })
    }
}

/// The rule set one analysis runs with: the definitions as configuration left
/// them, the thresholds they read, the bounds the run executes under, and the
/// version to record alongside every finding (PCAP-SD-005 §12.6, "the finally
/// effective configuration must be recorded"; §12.1 makes §19.1's policy part
/// of that same configuration).
#[derive(Clone, Debug)]
pub struct RuleSet {
    rules: Vec<DetectionRule>,
    thresholds: DetectionThresholds,
    resource: DetectionResourcePolicy,
    rule_set_version: String,
}

impl RuleSet {
    pub fn rules(&self) -> &[DetectionRule] {
        &self.rules
    }

    /// Only the enabled rules, in table order: what the planner will run and
    /// what the coverage report counts as `enabled_rules` (§18.3).
    pub fn enabled(&self) -> impl Iterator<Item = &DetectionRule> {
        self.rules.iter().filter(|rule| rule.enabled)
    }

    pub fn enabled_count(&self) -> usize {
        self.enabled().count()
    }

    pub fn total_count(&self) -> usize {
        self.rules.len()
    }

    pub fn get(&self, rule_id: &RuleId) -> Option<&DetectionRule> {
        self.rules.iter().find(|rule| &rule.rule_id == rule_id)
    }

    /// Whether one rule runs at all. A rule configuration never mentions is
    /// not "not applicable"; the coverage report says which (§18.2).
    pub fn is_enabled(&self, rule_id: &RuleId) -> bool {
        self.get(rule_id).is_some_and(|rule| rule.enabled)
    }

    pub fn thresholds(&self) -> &DetectionThresholds {
        &self.thresholds
    }

    /// The §19.1 bounds this run executes under, §21's initial values unless
    /// configuration narrowed them. The orchestration enforces them and states
    /// each one that bites (§19.3 forbids a silent drop).
    #[must_use]
    pub fn resource(&self) -> DetectionResourcePolicy {
        self.resource
    }

    pub fn rule_set_version(&self) -> &str {
        &self.rule_set_version
    }

    /// The effective settings, as the report states them: rule id, enabled
    /// flag, effective severity and rule version, in table order.
    pub fn effective_settings(&self) -> Vec<EffectiveSetting> {
        self.rules
            .iter()
            .map(|rule| EffectiveSetting {
                rule_id: rule.rule_id.as_str().to_owned(),
                enabled: rule.enabled,
                severity: rule.severity_policy.base().as_str().to_owned(),
                version: rule.version.to_string(),
            })
            .collect()
    }
}

/// One row of the effective-settings report (PCAP-SD-005 §12.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSetting {
    pub rule_id: String,
    pub enabled: bool,
    pub severity: String,
    pub version: String,
}

impl Default for RuleRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RuleTuning;
    use pcap_domain::anomaly::rule::RuleGroup;

    fn tuning(enabled: bool, severity: Option<&str>) -> RuleTuning {
        RuleTuning {
            enabled,
            severity: severity.map(str::to_owned),
            ..RuleTuning::default()
        }
    }

    #[test]
    fn the_built_in_table_holds_the_frozen_thirty_one_rules() {
        let registry = RuleRegistry::builtin();
        assert_eq!(registry.definitions().len(), BUILTIN_RULE_COUNT);
        let groups: BTreeMap<RuleGroup, usize> =
            registry
                .definitions()
                .iter()
                .fold(BTreeMap::new(), |mut counts, rule| {
                    *counts
                        .entry(rule.rule_id.group().expect("built-in group"))
                        .or_insert(0) += 1;
                    counts
                });
        // PCAP-PLAN-001 §5.2: TCP 9, DNS 6, TLS 4, HTTP 6, PERF 5, CAP 1.
        assert_eq!(groups[&RuleGroup::Tcp], 9);
        assert_eq!(groups[&RuleGroup::Dns], 6);
        assert_eq!(groups[&RuleGroup::Tls], 4);
        assert_eq!(groups[&RuleGroup::Http], 6);
        assert_eq!(groups[&RuleGroup::Performance], 5);
        assert_eq!(groups[&RuleGroup::Capture], 1);
    }

    #[test]
    fn table_order_and_ids_are_deterministic() {
        let registry = RuleRegistry::builtin();
        let first = registry.definitions();
        let second = RuleRegistry::builtin();
        let second = second.definitions();
        assert_eq!(
            first.iter().map(|r| r.rule_id.clone()).collect::<Vec<_>>(),
            second.iter().map(|r| r.rule_id.clone()).collect::<Vec<_>>()
        );
        let mut seen = BTreeSet::new();
        for rule in first {
            assert!(
                seen.insert(rule.rule_id.clone()),
                "{} appears twice",
                rule.rule_id
            );
            assert!(!rule.name.is_empty(), "{} names itself", rule.rule_id);
            assert!(
                rule.description.contains("§"),
                "{} does not cite the specification section it implements",
                rule.rule_id
            );
        }
        assert_eq!(
            first.first().expect("non-empty").rule_id.as_str(),
            "PCAP-RULE-TCP-001"
        );
        assert_eq!(
            first.last().expect("non-empty").rule_id.as_str(),
            "PCAP-RULE-CAP-001"
        );
    }

    #[test]
    fn every_rule_declares_the_observations_it_needs() {
        for rule in RuleRegistry::builtin().definitions() {
            assert!(
                !rule.input_requirements.is_empty(),
                "{} declares no input dependency, so nothing can tell whether it could have run (§5.5)",
                rule.rule_id
            );
            assert!(
                rule.input_requirements
                    .iter()
                    .any(|requirement| requirement.required),
                "{} has only optional inputs",
                rule.rule_id
            );
            let mut kinds = rule
                .input_requirements
                .iter()
                .map(|requirement| requirement.observation_type)
                .collect::<Vec<_>>();
            let total = kinds.len();
            kinds.sort();
            kinds.dedup();
            assert_eq!(
                kinds.len(),
                total,
                "{} states one observation twice",
                rule.rule_id
            );
        }
    }

    #[test]
    fn a_lone_severe_looking_finding_cannot_escalate_itself() {
        let registry = RuleRegistry::builtin();
        // PCAP-SD-005 §13.4: one HTTP 500 and one TCP RST stay at their base.
        for (group, number) in [
            (RuleGroup::Http, 5),
            (RuleGroup::Http, 4),
            (RuleGroup::Tcp, 7),
            (RuleGroup::Dns, 2),
            (RuleGroup::Tls, 3),
        ] {
            let id = RuleId::new(group, number).expect("valid id");
            let rule = registry.find(&id).expect("built-in rule");
            assert!(
                !rule.severity_policy.allows_contextual_escalation(),
                "{} must not escalate on its own",
                id
            );
            assert_ne!(
                rule.severity_policy.base(),
                Severity::Critical,
                "no single rule ships a Critical baseline (§13.4)"
            );
        }
    }

    #[test]
    fn an_empty_configuration_enables_the_whole_table() {
        let registry = RuleRegistry::builtin();
        let set = registry
            .resolve(&DetectionConfig::default())
            .expect("the defaults resolve");
        assert_eq!(set.total_count(), BUILTIN_RULE_COUNT);
        assert_eq!(set.enabled_count(), BUILTIN_RULE_COUNT);
        assert_eq!(set.rule_set_version(), DEFAULT_RULE_SET_VERSION);
        assert!(set.rules().iter().all(|rule| rule.enabled));
    }

    #[test]
    fn an_enabled_list_narrows_and_never_widens() {
        let registry = RuleRegistry::builtin();
        let config = DetectionConfig {
            enabled_rules: vec!["PCAP-RULE-TCP-003".into(), "PCAP-RULE-DNS-001".into()],
            ..DetectionConfig::default()
        };
        let set = registry.resolve(&config).expect("two known ids");
        assert_eq!(set.enabled_count(), 2);
        assert!(set.is_enabled(&RuleId::parse("PCAP-RULE-TCP-003").expect("id")));
        assert!(!set.is_enabled(&RuleId::parse("PCAP-RULE-TCP-001").expect("id")));

        // Asking to switch something on that the list left out changes nothing.
        let mut widened = config.clone();
        widened
            .rules
            .insert("PCAP-RULE-TCP-001".into(), tuning(true, None));
        let set = registry
            .resolve(&widened)
            .expect("override is still validated");
        assert_eq!(set.enabled_count(), 2, "a list is a narrowing device");
    }

    #[test]
    fn a_per_rule_block_can_disable_one_selected_rule() {
        let registry = RuleRegistry::builtin();
        let mut config = DetectionConfig::default();
        config
            .rules
            .insert("PCAP-RULE-TCP-007".into(), tuning(false, None));
        let set = registry.resolve(&config).expect("a known id");
        assert_eq!(set.enabled_count(), BUILTIN_RULE_COUNT - 1);
        assert!(!set.is_enabled(&RuleId::parse("PCAP-RULE-TCP-007").expect("id")));
    }

    #[test]
    fn a_severity_override_replaces_the_base_without_touching_escalation() {
        let registry = RuleRegistry::builtin();
        let mut config = DetectionConfig::default();
        config
            .rules
            .insert("PCAP-RULE-HTTP-005".into(), tuning(true, Some("high")));
        let set = registry.resolve(&config).expect("a valid severity");
        let rule = set
            .get(&RuleId::parse("PCAP-RULE-HTTP-005").expect("id"))
            .expect("built-in");
        assert_eq!(rule.severity_policy.base(), Severity::High);
        assert!(
            !rule.severity_policy.allows_contextual_escalation(),
            "the row's §13.4 guard survives a retune"
        );
    }

    #[test]
    fn unknown_or_misspelled_ids_are_refused_rather_than_ignored() {
        let registry = RuleRegistry::builtin();
        let typo_in_list = DetectionConfig {
            enabled_rules: vec!["PCAP-RULE-TCP-013".into()],
            ..DetectionConfig::default()
        };
        assert!(
            matches!(
                registry.resolve(&typo_in_list),
                Err(RegistryError::UnknownRuleId(value)) if value == "PCAP-RULE-TCP-013"
            ),
            "a rule the table does not have must not read as 'nothing enabled'"
        );

        let misspelled = DetectionConfig {
            enabled_rules: vec!["PCAP-RULE-TCP-3".into()],
            ..DetectionConfig::default()
        };
        assert!(matches!(
            registry.resolve(&misspelled),
            Err(RegistryError::MalformedRuleId(_))
        ));

        let mut bad_block = DetectionConfig::default();
        bad_block
            .rules
            .insert("PCAP-RULE-CAP-002".into(), tuning(true, None));
        assert!(matches!(
            registry.resolve(&bad_block),
            Err(RegistryError::UnknownRuleId(_))
        ));

        let mut bad_severity = DetectionConfig::default();
        bad_severity
            .rules
            .insert("PCAP-RULE-TCP-001".into(), tuning(true, Some("fatal")));
        assert!(matches!(
            registry.resolve(&bad_severity),
            Err(RegistryError::InvalidSeverity { .. })
        ));
    }

    #[test]
    fn group_thresholds_and_rule_blocks_reach_the_snapshot() {
        let registry = RuleRegistry::builtin();
        let mut config = DetectionConfig::default();
        config.dns.udp_timeout_ms = Some(3_000);
        config.tcp.duplicate_ack_threshold = Some(3);
        config.performance.high_rtt_threshold_ms = Some(250);
        config.rules.insert(
            "PCAP-RULE-DNS-001".into(),
            RuleTuning {
                enabled: true,
                severity: None,
                timeout_ms: Some(750),
                threshold_ms: None,
                min_occurrences: Some(2),
            },
        );
        let set = registry.resolve(&config).expect("valid configuration");
        let thresholds = set.thresholds();
        assert_eq!(thresholds.tcp.duplicate_ack_threshold, Some(3));
        assert_eq!(thresholds.high_rtt_threshold_ms(), Some(250));
        let dns_one = RuleId::parse("PCAP-RULE-DNS-001").expect("id");
        assert_eq!(
            thresholds.timeout_ms_for(pcap_domain::TimeoutKind::Dns, &dns_one),
            Some(750),
            "the rule block beats the group knob"
        );
        assert_eq!(thresholds.min_occurrences_for(&dns_one), Some(2));
    }

    #[test]
    fn an_effective_settings_row_names_every_rule_once() {
        let registry = RuleRegistry::builtin();
        let config = DetectionConfig {
            rule_set_version: " 2026.02 ".into(),
            ..DetectionConfig::default()
        };
        let set = registry.resolve(&config).expect("a stated version");
        assert_eq!(
            set.rule_set_version(),
            "2026.02",
            "surrounding space is not content"
        );
        let settings = set.effective_settings();
        assert_eq!(settings.len(), BUILTIN_RULE_COUNT);
        assert!(settings.iter().all(|row| row.enabled));
        assert_eq!(settings[0].rule_id, "PCAP-RULE-TCP-001");
        assert_eq!(settings[0].version, RuleVersion::INITIAL.to_string());
    }

    #[test]
    /// §19.1 with §21: an unset `[detection.resource]` key keeps the published
    /// initial value, a written one replaces exactly the key it names.
    fn the_resource_bounds_come_from_configuration_or_from_the_published_values() {
        let registry = RuleRegistry::builtin();
        let initial = DetectionResourcePolicy::default();
        let shipped = registry
            .resolve(&DetectionConfig::default())
            .expect("the empty table resolves");
        assert_eq!(shipped.resource(), initial);
        let narrowed = registry
            .resolve(&DetectionConfig {
                resource: crate::DetectionResourceConfig {
                    max_concurrent_rules: Some(4),
                    max_correlation_candidates: Some(8),
                    maximum_execution_duration_ms: Some(250),
                    ..crate::DetectionResourceConfig::default()
                },
                ..DetectionConfig::default()
            })
            .expect("a narrowed table resolves");
        let bounds = narrowed.resource();
        assert_eq!(bounds.max_concurrent_rules, 4);
        assert_eq!(bounds.max_correlation_candidates, 8);
        assert_eq!(bounds.maximum_execution_duration_ms, Some(250));
        assert_eq!(
            bounds.max_pending_findings, initial.max_pending_findings,
            "an unset key keeps the value the specification publishes"
        );
        assert_eq!(
            bounds.max_findings_per_entity,
            initial.max_findings_per_entity
        );
    }

    #[test]
    /// A bound of zero would forbid every result instead of bounding it, so it
    /// is a configuration error and is named as one (§19.3).
    fn a_resource_bound_written_as_zero_is_refused_and_named() {
        let registry = RuleRegistry::builtin();
        for (field, concurrent, pending, entity, evidence, candidates) in [
            ("max_concurrent_rules", Some(0), None, None, None, None),
            ("max_pending_findings", None, Some(0), None, None, None),
            ("max_findings_per_entity", None, None, Some(0), None, None),
            ("max_evidence_per_finding", None, None, None, Some(0), None),
            (
                "max_correlation_candidates",
                None,
                None,
                None,
                None,
                Some(0),
            ),
        ] {
            let resolved = registry.resolve(&DetectionConfig {
                resource: crate::DetectionResourceConfig {
                    max_concurrent_rules: concurrent,
                    max_pending_findings: pending,
                    max_findings_per_entity: entity,
                    max_evidence_per_finding: evidence,
                    max_correlation_candidates: candidates,
                    ..crate::DetectionResourceConfig::default()
                },
                ..DetectionConfig::default()
            });
            let error = match resolved {
                Err(error) => error,
                Ok(_) => panic!("{field} = 0 must be refused, not obeyed"),
            };
            assert_eq!(error, RegistryError::ZeroResourceBound(field));
            assert!(error.to_string().contains(field));
        }
    }

    #[test]
    fn every_built_in_rule_maps_to_a_distinct_documented_target() {
        let registry = RuleRegistry::builtin();
        // §5.2: a rule id and a name are both unique, and only the documented
        // reuse of one anomaly type by several rules repeats below.
        let mut types: BTreeMap<AnomalyType, Vec<String>> = BTreeMap::new();
        for rule in registry.definitions() {
            types
                .entry(rule.anomaly_type)
                .or_default()
                .push(rule.rule_id.as_str().to_owned());
        }
        let shared: Vec<(AnomalyType, usize)> = types
            .iter()
            .map(|(kind, ids)| (*kind, ids.len()))
            .filter(|(_, count)| *count > 1)
            .collect();
        assert_eq!(
            shared,
            vec![(AnomalyType::TcpRetransmission, 2), (AnomalyType::TcpZeroWindow, 2)],
            "SYN and data retransmission share a type (§7.1, §7.3), a single and a persistent zero window do too (§7.8, §11.5)"
        );
    }

    #[test]
    fn scope_assignment_follows_the_documented_table() {
        let registry = RuleRegistry::builtin();
        let scope_of = |group: RuleGroup, number: u32| {
            registry
                .find(&RuleId::new(group, number).expect("id"))
                .expect("built-in")
                .execution_scope
        };
        // PCAP-SD-005 §5.4's examples, stated the same way here.
        assert_eq!(scope_of(RuleGroup::Tcp, 3), TransportSession);
        assert_eq!(scope_of(RuleGroup::Dns, 1), ProtocolExchange);
        assert_eq!(scope_of(RuleGroup::Tls, 1), ApplicationSession);
        assert_eq!(scope_of(RuleGroup::Http, 5), ProtocolExchange);
        assert_eq!(scope_of(RuleGroup::Performance, 1), Flow);
        assert_eq!(scope_of(RuleGroup::Capture, 1), Capture);
        // No rule is left without a scope, and none claims the cross-entity
        // scope that no built-in predicate judges yet (§5.4).
        for rule in registry.definitions() {
            assert_ne!(rule.execution_scope, RuleExecutionScope::CrossEntity);
            assert!(RuleExecutionScope::ALL.contains(&rule.execution_scope));
        }
    }
}
