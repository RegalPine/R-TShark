//! The anomaly detection use case (PCAP-SD-005 §6, §18; PCAP-REQ-003 §4.1).
//!
//! One call answers one question: what does this capture show that deviates
//! from the protocols it carries? The service reads the capture twice at most —
//! once through the record port for the coverage counters, once through the
//! observation port for the transport facts, and once more for the protocol
//! exchanges — then hands the finished facts to [`analyse_anomalies`], which is
//! a pure function of those facts and the rule set. Nothing here decides a
//! verdict; the rules in `pcap-domain::anomaly::rules` do.
//!
//! The separation matters for honesty: the run reports the coverage it achieved
//! (§18) beside the anomalies it found, so a capture that never carried DNS is
//! told apart from a run that could not look at DNS.
use crate::execution::detection::analyse_anomalies;
use crate::execution::exchange::{analyse_exchanges, ExchangeConfig};
use crate::execution::registry::{ProgressReporter, TaskCompletion, TaskResult};
use crate::execution::scan::scan;
use crate::execution::transport::{analyse_transport, TransportAnalysisConfig};
use crate::services::{observation_stream, record_stream, AggregateLimits, RequestScope};
use pcap_domain::{
    AnalysisResult, Anomaly, AnomalyCategory, AnomalyFinding, AnomalyRelation, AnomalyType,
    ObservationWindow, PacketTimestamp, RuleId, RuleVersion, Severity, TimeBucketWidth, Timestamp,
};
use pcap_infrastructure::RuleSet;
use pcap_ports::{AnalysisError, PacketAnalyzer, PacketObservationAnalyzer};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// What one client asked the detector to look at.
///
/// The fields mirror REQ-003 §4.1's request; the contract type converts into
/// this one at the protocol boundary so the use case stays free of wire names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionRequest {
    pub capture_id: String,
    /// A display filter of the client's own, on top of what the rules need.
    pub display_filter: Option<String>,
    /// One endpoint the client named, as every other analysis accepts it.
    pub endpoint: Option<pcap_contracts::EndpointSelector>,
    /// Only findings inside this window are reported; the range narrows the
    /// report, never the inputs the rules judged.
    pub time_range: pcap_contracts::TimeRange,
    /// Protocol families to judge, lowercase (`tcp`, `dns`, `tls`, `http`,
    /// `capture`). Empty means every family.
    pub protocols: Vec<String>,
    /// Anomaly types to judge. Empty means every type.
    pub anomaly_types: Vec<AnomalyType>,
    /// Records to read at most; `None` takes the deployment default.
    pub record_limit: Option<u64>,
    /// Anomalies to report at most, highest severity first.
    pub top_n: Option<usize>,
}

impl DetectionRequest {
    /// A request that asks for everything the rule set judges.
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            endpoint: None,
            time_range: pcap_contracts::TimeRange::default(),
            protocols: Vec::new(),
            anomaly_types: Vec::new(),
            record_limit: None,
            top_n: None,
        }
    }

    pub fn with_filter(mut self, display_filter: Option<String>) -> Self {
        self.display_filter = display_filter;
        self
    }

    pub fn with_endpoint(mut self, endpoint: Option<pcap_contracts::EndpointSelector>) -> Self {
        self.endpoint = endpoint;
        self
    }

    pub fn with_time_range(mut self, time_range: pcap_contracts::TimeRange) -> Self {
        self.time_range = time_range;
        self
    }

    pub fn with_protocols(mut self, protocols: Vec<String>) -> Self {
        self.protocols = protocols;
        self
    }

    pub fn with_anomaly_types(mut self, anomaly_types: Vec<AnomalyType>) -> Self {
        self.anomaly_types = anomaly_types;
        self
    }

    pub fn with_record_limit(mut self, record_limit: Option<u64>) -> Self {
        self.record_limit = record_limit;
        self
    }

    pub fn with_top_n(mut self, top_n: Option<usize>) -> Self {
        self.top_n = top_n;
        self
    }

    /// The protocol families a request may name, the same partition the rule
    /// groups fall into (`EvaluationContext::protocol_of`).
    pub const PROTOCOLS: &'static [&'static str] = &["tcp", "dns", "tls", "http", "capture"];

    /// Turns the wire request into this one, rejecting names the detector
    /// cannot act on rather than quietly judging nothing.
    ///
    /// An unknown anomaly type or protocol is the client's mistake, and a run
    /// that ignored it would report a clean capture for the wrong reason
    /// (§18.2's red line). The `profile` field is carried but not interpreted:
    /// thresholds come from configuration, which the deployment owns (§12.1).
    pub fn from_request(request: &pcap_contracts::AnomalyRequest) -> Result<Self, AnalysisError> {
        let mut protocols: Vec<String> = Vec::with_capacity(request.protocols.len());
        for protocol in &request.protocols {
            let name = protocol.trim().to_ascii_lowercase();
            if !Self::PROTOCOLS.contains(&name.as_str()) {
                return Err(AnalysisError::InvalidArgument(format!(
                    "protocol {protocol} is not one of {}",
                    Self::PROTOCOLS.join(", ")
                )));
            }
            if !protocols.contains(&name) {
                protocols.push(name);
            }
        }
        let mut anomaly_types: Vec<AnomalyType> = Vec::with_capacity(request.anomaly_types.len());
        for kind in &request.anomaly_types {
            let parsed = kind
                .as_str()
                .parse::<AnomalyType>()
                .map_err(|_| AnalysisError::InvalidArgument(kind.to_string()))?;
            if !anomaly_types.contains(&parsed) {
                anomaly_types.push(parsed);
            }
        }
        Ok(Self {
            capture_id: request.capture_id.clone(),
            display_filter: request.display_filter.clone(),
            endpoint: request.endpoint.clone(),
            time_range: request.time_range.clone(),
            protocols,
            anomaly_types,
            record_limit: request.record_limit,
            top_n: request
                .top_n
                .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX)),
        })
    }
}

/// The counts a report prints before it lists anything (§18.1's summary).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetectionSummary {
    /// Anomalies reported after aggregation.
    pub anomalies: usize,
    /// Findings the rules produced, before deduplication.
    pub findings: usize,
    /// Findings folded into an existing anomaly.
    pub duplicates: usize,
    /// Findings excluded because the request named a time range.
    pub outside_time_range: usize,
    pub by_severity: BTreeMap<Severity, usize>,
    pub by_category: BTreeMap<AnomalyCategory, usize>,
    pub by_type: BTreeMap<AnomalyType, usize>,
    /// Rules that reached a judgement.
    pub rules_executed: usize,
    /// Rules in the set, enabled or not.
    pub rules_total: usize,
    /// The highest severity reported, `None` when nothing was.
    pub peak_severity: Option<Severity>,
    /// The rule set version that judged, part of what makes a run replayable.
    pub rule_set_version: String,
}

impl DetectionSummary {
    /// Folds the reported anomalies into the counts, in their own order.
    pub fn new(
        anomalies: &[Anomaly],
        findings: usize,
        duplicates: usize,
        outside_time_range: usize,
        coverage: &super::coverage::CoverageReport,
        rule_set_version: impl Into<String>,
    ) -> Self {
        let mut summary = Self {
            anomalies: anomalies.len(),
            findings,
            duplicates,
            outside_time_range,
            rules_executed: coverage.executed(),
            rules_total: coverage.total_rules(),
            rule_set_version: rule_set_version.into(),
            ..Self::default()
        };
        for anomaly in anomalies {
            *summary.by_severity.entry(anomaly.severity).or_default() += 1;
            *summary.by_category.entry(anomaly.category).or_default() += 1;
            *summary.by_type.entry(anomaly.anomaly_type).or_default() += 1;
            summary.peak_severity = Some(match summary.peak_severity {
                Some(existing) if existing >= anomaly.severity => existing,
                _ => anomaly.severity,
            });
        }
        summary
    }

    /// How many anomalies carry at least this severity, for a report that says
    /// "no High or worse was observed" without walking the list again.
    pub fn count_at_least(&self, severity: Severity) -> usize {
        self.by_severity
            .iter()
            .filter(|(level, _)| **level >= severity)
            .map(|(_, count)| *count)
            .sum()
    }
}

/// Everything one detection run produced.
#[derive(Clone, Debug, PartialEq)]
pub struct DetectionOutcome {
    /// Coverage of the reading that fed the run.
    pub result: AnalysisResult,
    /// Anomalies, most severe first, bounded by the request's `top_n`.
    pub anomalies: Vec<Anomaly>,
    /// Every finding the rules produced, in the order the run made them.
    pub findings: Vec<AnomalyFinding>,
    /// The relations between the reported anomalies (§15.4).
    pub relations: Vec<AnomalyRelation>,
    /// Evidence citations behind the anomalies, first appearance first.
    pub citations: Vec<super::aggregation::EvidenceCitation>,
    /// What the rules judged and what they could not (§18).
    pub coverage: super::coverage::CoverageReport,
    pub summary: DetectionSummary,
    /// Statements about limits that applied, so a clean report never reads as
    /// more complete than it was.
    pub limitations: Vec<String>,
    /// Versions of the rules that judged, for the determinism claim (§19.2).
    pub rule_versions: Vec<(RuleId, RuleVersion)>,
    /// The configuration the run judged under. §23.4 asks that a finding be
    /// tied to the settings that made it, not only to the rule: the rows are
    /// the effective per-rule configuration as the registry resolved it, and
    /// the resource bounds are the ones the run executed within.
    pub settings: ConfigurationSnapshot,
}

/// The effective configuration one run judged under (PCAP-SD-005 §12, §19.1,
/// §23.4; PCAP-SD-005 §22.1's ADE-UT-008).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigurationSnapshot {
    /// The rule set version the rows belong to.
    pub rule_set_version: String,
    /// One row per rule in table order: enabled flag, base severity, version.
    pub settings: Vec<pcap_infrastructure::EffectiveSetting>,
    /// The §19.1 bounds the run executed under, as resolved from configuration.
    pub resource: pcap_domain::DetectionResourcePolicy,
}

impl ConfigurationSnapshot {
    /// The row of one rule, `None` when the rule is not in the set the run
    /// judged — a finding whose rule has no row is a bug, never a silent gap.
    #[must_use]
    pub fn setting_of(&self, rule_id: &RuleId) -> Option<&pcap_infrastructure::EffectiveSetting> {
        self.settings
            .iter()
            .find(|row| row.rule_id == rule_id.as_str())
    }

    /// How many rules the set holds, for a report that states the snapshot's
    /// size rather than dumping every row.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.settings.len()
    }

    /// The rules the configuration left enabled.
    #[must_use]
    pub fn enabled_count(&self) -> usize {
        self.settings.iter().filter(|row| row.enabled).count()
    }
}

impl DetectionOutcome {
    /// What the task registry keeps for a finished detection.
    pub fn completion(&self) -> TaskCompletion {
        TaskCompletion {
            termination: self.result.termination_reason,
            progress: pcap_domain::TaskProgress::new(
                self.result.records_processed,
                self.result.records_failed,
            ),
            result: Some(TaskResult::Anomalies(Arc::new(self.clone()))),
        }
    }

    /// The anomalies of one type, for a report that groups by type.
    pub fn of_type(&self, anomaly_type: AnomalyType) -> Vec<&Anomaly> {
        self.anomalies
            .iter()
            .filter(|anomaly| anomaly.anomaly_type == anomaly_type)
            .collect()
    }

    /// The citation a finding's evidence id resolves to, `None` when the id
    /// came from somewhere else. This is the traceability link §16.1 asks for:
    /// anomaly → finding id → evidence id → frame locator.
    pub fn citation_of(&self, evidence_id: &pcap_domain::EvidenceId) -> Option<&str> {
        self.citations
            .iter()
            .find(|citation| &citation.evidence_id == evidence_id)
            .map(|citation| citation.reference.capture_id())
    }

    /// The configuration row one finding was judged under, tying it to the
    /// enabled flag, base severity and version the run resolved (§23.4).
    #[must_use]
    pub fn setting_of(&self, rule_id: &RuleId) -> Option<&pcap_infrastructure::EffectiveSetting> {
        self.settings.setting_of(rule_id)
    }

    /// Whether the run reported no anomaly at all. This says nothing about how
    /// much of the table was judgeable, so it is never the claim a report ends
    /// on; [`Self::is_clean`] is (§18.2).
    pub fn reported_nothing(&self) -> bool {
        self.anomalies.is_empty() && self.coverage.detected() == 0
    }

    /// Whether nothing was reported *and* the run proved it: every rule judged
    /// the input it was given and stated nothing. A rule that never ran, or ran
    /// on input it could not judge, leaves the report unsettled, so the run may
    /// not call itself clean (§18.2's red line that an unknown is not a normal).
    pub fn is_clean(&self) -> bool {
        self.reported_nothing() && self.coverage.rules.iter().all(|row| row.proved_absent())
    }

    /// One page of the ranked anomalies, so a large report is never dumped
    /// whole. The list is already ranked, so paging reads the heaviest first
    /// exactly as `top_n` would have bounded it.
    #[must_use]
    pub fn page(&self, offset: usize, limit: usize) -> (Vec<Anomaly>, bool) {
        let end = offset.saturating_add(limit);
        let has_more = self.anomalies.len() > end;
        (
            self.anomalies
                .iter()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect(),
            has_more,
        )
    }
}

/// Detection over one scope, on top of the transport and exchange pipelines.
pub struct AnomalyService {
    analyzer: Arc<dyn PacketAnalyzer>,
    observation: Option<Arc<dyn PacketObservationAnalyzer>>,
    rules: Arc<RuleSet>,
    exchange_config: ExchangeConfig,
    limits: AggregateLimits,
    bucket_width: TimeBucketWidth,
    evidence: Option<Arc<crate::services::evidence::EvidenceService>>,
}

impl AnomalyService {
    pub fn new(analyzer: Arc<dyn PacketAnalyzer>, rules: Arc<RuleSet>) -> Self {
        Self {
            analyzer,
            observation: None,
            rules,
            exchange_config: ExchangeConfig::default(),
            limits: AggregateLimits::default(),
            bucket_width: TimeBucketWidth::default(),
            evidence: None,
        }
    }

    /// Wires the observation port. Without it no rule can judge anything, and
    /// the coverage report says so instead of reporting a clean capture.
    #[must_use]
    pub fn with_observation(mut self, observation: Arc<dyn PacketObservationAnalyzer>) -> Self {
        self.observation = Some(observation);
        self
    }

    #[must_use]
    pub fn with_exchange_config(mut self, config: ExchangeConfig) -> Self {
        self.exchange_config = config;
        self
    }

    #[must_use]
    pub fn with_limits(mut self, limits: AggregateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The deduplication bucket width the run keys findings on.
    #[must_use]
    pub fn with_bucket_width(mut self, width: TimeBucketWidth) -> Self {
        self.bucket_width = width;
        self
    }

    /// Wires the evidence store the run's citations are recorded into, so a
    /// later `evidence_get` can read a conclusion's frame back (§16.1's chain).
    /// Without it the citations live only in the returned outcome.
    #[must_use]
    pub fn with_evidence(
        mut self,
        evidence: Arc<crate::services::evidence::EvidenceService>,
    ) -> Self {
        self.evidence = Some(evidence);
        self
    }

    pub async fn execute(
        &self,
        request: &DetectionRequest,
        cancel: CancellationToken,
    ) -> Result<DetectionOutcome, AnalysisError> {
        self.run(request, cancel, None).await
    }

    /// Reads the facts, then judges them, publishing progress while reading.
    pub async fn run(
        &self,
        request: &DetectionRequest,
        cancel: CancellationToken,
        progress: Option<&ProgressReporter>,
    ) -> Result<DetectionOutcome, AnalysisError> {
        let scope = RequestScope::from_parts(
            request.capture_id.clone(),
            request.display_filter.clone(),
            request.time_range.clone(),
            request.endpoint.clone(),
        );
        // Detection judges every protocol the capture carries, so no engine
        // side filter is imposed beyond what the client asked for.
        let filter = scope.engine_filter(None)?;
        let budget = self.limits.record_budget(request.record_limit);
        let mut reading = Reading::default();
        let stream = record_stream(
            self.analyzer.as_ref(),
            &scope.source,
            filter.clone(),
            Some(budget.saturating_add(1)),
            cancel.clone(),
        );
        let report = scan(stream, Some(budget), progress, |record| {
            reading.observe(record.timestamp)
        })
        .await?;
        // §19.1's duration budget, started with the reading. A stage that does
        // not finish inside it is abandoned rather than truncated: the rules
        // that judge its facts are handed nothing and report
        // `insufficient_data`, which is the honest statement, instead of
        // judging a part of the capture and reading it as a clean one (§18.2).
        let deadline = Deadline::start(self.rules.resource());
        let mut abandoned: Vec<&str> = Vec::new();
        let transport = match self.observation.as_ref() {
            Some(port) => {
                let events = observation_stream(
                    port.as_ref(),
                    &scope.source,
                    filter.clone(),
                    Some(budget.saturating_add(1)),
                    cancel.clone(),
                );
                let stage = analyse_transport(events, TransportAnalysisConfig::default());
                match deadline.remaining() {
                    Some(limit) => match bounded(limit, stage).await {
                        Some(finished) => Some(finished),
                        None => {
                            abandoned.push("the transport behaviour");
                            None
                        }
                    },
                    None => Some(stage.await),
                }
            }
            None => None,
        };
        let exchanges = match self.observation.as_ref() {
            Some(port) => {
                let events = observation_stream(
                    port.as_ref(),
                    &scope.source,
                    filter.clone(),
                    Some(budget.saturating_add(1)),
                    cancel,
                );
                let stage = analyse_exchanges(events, &self.exchange_config);
                match deadline.remaining() {
                    Some(limit) => match bounded(limit, stage).await {
                        Some(finished) => Some(finished),
                        None => {
                            abandoned.push("the protocol exchanges");
                            None
                        }
                    },
                    None => Some(stage.await),
                }
            }
            None => None,
        };
        let result = report.result(scope.scope(filter.as_deref(), Some(budget)));
        let window = reading.window(result.termination_reason);
        let mut outcome = analyse_anomalies(
            self.rules.as_ref(),
            &request.capture_id,
            transport.as_ref(),
            exchanges.as_ref(),
            window,
            request,
            self.bucket_width,
            result,
        );
        if !abandoned.is_empty() {
            outcome.limitations.push(format!(
                "the run reached its configured detection duration budget of {} ms, so {} was not judged and the rules that depend on it report insufficient data",
                deadline.budget_ms(),
                abandoned.join(" and ")
            ));
        }
        // Recording happens after the judgement is finished, so an abandoned run
        // leaves no half-cited evidence behind for a later read to vouch for.
        if let Some(store) = self.evidence.as_ref() {
            store.record_run(&outcome, None);
        }
        Ok(outcome)
    }
}

/// §19.1's `maximum_execution_duration`, kept from the moment the detection
/// run began reading.
///
/// `None` is the shipped state: the run is then bounded only by the task's own
/// cancellation and deadline, and no clock is consulted for the rule stages,
/// which keeps [`analyse_anomalies`] a pure function of the facts it was given.
/// A deployment that configures a budget gets wall-clock boundedness at the
/// price of abandoning a stage, never a partial judgement dressed up as a
/// complete one (§18.2). The resource budget of PCAP-SD-012 lands in A5.7, and
/// what is wired here is only the one knob §19.1 names for ADE.
#[derive(Clone, Copy, Debug)]
struct Deadline {
    limit: Option<std::time::Duration>,
    began: Option<tokio::time::Instant>,
}

impl Deadline {
    fn start(policy: pcap_domain::DetectionResourcePolicy) -> Self {
        let limit = policy.maximum_execution_duration_ms;
        Self {
            limit: limit.map(std::time::Duration::from_millis),
            began: limit.map(|_| tokio::time::Instant::now()),
        }
    }

    /// What is left for the next stage, `None` when no budget applies. The
    /// remainder is never negative: a stage that starts past the budget is
    /// given zero, which abandons it at once instead of running it unbounded.
    fn remaining(&self) -> Option<std::time::Duration> {
        let (limit, began) = (self.limit?, self.began?);
        Some(limit.saturating_sub(began.elapsed()))
    }

    /// The configured budget in milliseconds, for the statement a run makes
    /// when it hit it.
    fn budget_ms(&self) -> u64 {
        self.limit.map_or(0, |limit| limit.as_millis() as u64)
    }
}

/// Awaits one stage under a bound. `None` means the bound expired and the
/// stage's facts do not exist for this run; the value is never partial, so the
/// caller can say plainly that the rules judging it lacked their inputs.
async fn bounded<T>(
    limit: std::time::Duration,
    stage: impl std::future::Future<Output = T>,
) -> Option<T> {
    // The `Err` side is the expired bound, and its value is dropped entire:
    // no half-assembled facts are handed to the rules to be judged as if they
    // were a reading.
    tokio::time::timeout(limit, stage).await.ok()
}

/// The instants the reading saw, reduced to the window the rules judge against.
///
/// Crate-visible because the A5 packet-analysis stage folds the same reading
/// once for every downstream consumer (PCAP-PLAN-001 A5.1): the stage files it
/// beside the records it absorbed, and the detection stage reads the window
/// and the observed range off it instead of re-deriving either.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Reading {
    first_seen: Option<PacketTimestamp>,
    last_seen: Option<PacketTimestamp>,
    stamped: bool,
}

impl Reading {
    pub(crate) fn observe(&mut self, at: Timestamp) {
        let Some(micros) = at.as_micros() else {
            return;
        };
        let at = PacketTimestamp::from_micros(micros);
        self.stamped = true;
        if self.first_seen.is_none_or(|current| at < current) {
            self.first_seen = Some(at);
        }
        if self.last_seen.is_none_or(|current| current <= at) {
            self.last_seen = Some(at);
        }
    }

    /// A window the run may state. A reading that stopped early is truncated,
    /// because an interaction that never finished may have finished after the
    /// last record the run read (§18.2).
    pub(crate) fn window(self, termination: pcap_domain::TerminationReason) -> ObservationWindow {
        ObservationWindow::new(
            self.last_seen,
            self.stamped && !matches!(termination, pcap_domain::TerminationReason::Exhausted),
        )
    }

    /// The time range the reading actually observed, both bounds measured
    /// (§9.2's capture assessment reads it, never the request's window).
    pub(crate) fn observed_range(self) -> Option<(PacketTimestamp, PacketTimestamp)> {
        Some((self.first_seen?, self.last_seen?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::FakeAnalyzer;
    use pcap_domain::{AnomalyEntityReference, AnomalyId, Confidence};
    use pcap_infrastructure::RuleRegistry;

    fn registry() -> Arc<RuleSet> {
        Arc::new(
            RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in table resolves"),
        )
    }

    fn anomaly(number: u64, severity: Severity, kind: AnomalyType) -> Anomaly {
        Anomaly::new(
            AnomalyId::from_count(number),
            kind,
            severity,
            Confidence::new(0.6, Vec::new()),
            Some(PacketTimestamp {
                seconds: 1,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        )
    }

    #[test]
    fn the_summary_counts_severity_category_and_type_apart() {
        let coverage = super::super::coverage::CoverageReport {
            rules: Vec::new(),
            candidates: 0,
            findings: 0,
            duplicates: 0,
        };
        let summary = DetectionSummary::new(
            &[
                anomaly(1, Severity::High, AnomalyType::TcpRetransmission),
                anomaly(2, Severity::Medium, AnomalyType::DnsTimeout),
                anomaly(3, Severity::High, AnomalyType::TcpReset),
            ],
            5,
            2,
            0,
            &coverage,
            "1.0.0",
        );
        assert_eq!(summary.anomalies, 3);
        assert_eq!(summary.findings, 5);
        assert_eq!(summary.duplicates, 2);
        assert_eq!(summary.by_severity[&Severity::High], 2);
        assert_eq!(summary.peak_severity, Some(Severity::High));
        assert_eq!(summary.count_at_least(Severity::High), 2);
        assert_eq!(summary.count_at_least(Severity::Critical), 0);
        assert_eq!(summary.by_type[&AnomalyType::DnsTimeout], 1);
        assert_eq!(
            summary.by_category[&AnomalyType::TcpReset.category()],
            1,
            "a connectivity anomaly is counted under its own category"
        );
        assert_eq!(summary.rule_set_version, "1.0.0");
    }

    #[test]
    fn a_request_without_filters_asks_for_everything() {
        let request = DetectionRequest::new("a.pcap");
        assert!(request.protocols.is_empty());
        assert!(request.anomaly_types.is_empty());
        assert_eq!(request.record_limit, None);
        let narrowed = request
            .clone()
            .with_protocols(vec!["dns".into()])
            .with_anomaly_types(vec![AnomalyType::DnsTimeout]);
        assert_ne!(narrowed, request);
    }

    #[test]
    fn the_service_holds_the_whole_builtin_rule_set() {
        // The service is built from the registry's table, so a rule disabled by
        // configuration still appears in coverage instead of vanishing (§18.1).
        let rules = registry();
        assert_eq!(rules.total_count(), pcap_infrastructure::BUILTIN_RULE_COUNT);
        let _ = AnomalyService::new(Arc::new(FakeAnalyzer::records(Vec::new())), rules);
    }

    #[test]
    /// §19.1's duration knob is inert until a deployment writes it: with no
    /// budget the run consults no clock for its stages, which is what keeps the
    /// judgement a pure function of the facts it was handed.
    fn no_duration_budget_means_no_clock_is_read() {
        let deadline = Deadline::start(pcap_domain::DetectionResourcePolicy::default());
        assert_eq!(deadline.remaining(), None);
        assert_eq!(deadline.budget_ms(), 0);
    }

    #[test]
    fn a_duration_budget_counts_down_from_the_moment_the_run_began() {
        let deadline = Deadline::start(pcap_domain::DetectionResourcePolicy {
            maximum_execution_duration_ms: Some(10_000),
            ..pcap_domain::DetectionResourcePolicy::default()
        });
        assert_eq!(deadline.budget_ms(), 10_000);
        let left = deadline.remaining().expect("a budget bounds the stages");
        assert!(left <= std::time::Duration::from_millis(10_000));
        assert!(left > std::time::Duration::ZERO);
    }

    #[tokio::test]
    async fn a_stage_that_outlives_the_budget_is_abandoned_whole() {
        let finished = bounded(std::time::Duration::from_secs(60), std::future::ready(7u8)).await;
        assert_eq!(finished, Some(7));
        // A stage that never yields inside an already expired bound is dropped
        // entire: no half-finished facts reach the rules, which is the whole
        // point of abandoning a stage instead of truncating it (§18.2).
        let abandoned = bounded(std::time::Duration::ZERO, std::future::pending::<u8>()).await;
        assert_eq!(abandoned, None, "a stage is abandoned whole, never halved");
    }
}
