//! The detection pipeline (PCAP-SD-005 §6, §15, §18; PCAP-PLAN-001 §4-A3.9).
//!
//! [`analyse_anomalies`] is the whole of the orchestration and a pure function:
//! given the facts A1 and A2 already measured, the rule set, and the window the
//! reading reached, it plans, executes, deduplicates, aggregates, relates and
//! counts coverage. No stream, no clock, no engine — so the same facts always
//! produce the same report (§19.2), which is what makes the regression baselines
//! under `tests/` meaningful.
//!
//! The order the work goes in is fixed: registry rule order, then input order
//! within a rule. Findings are numbered in exactly that order, so a finding id
//! identifies one judgement of one object by one rule version and can be
//! replayed from the id alone.
use crate::detection::aggregation::{aggregate, AggregatedFindings, EvidenceCitation};
use crate::detection::confidence::ConfidenceAssessor;
use crate::detection::context::{
    execute_rule, EvaluationContext, FlowObservation, RequestFilter, RuleOutcome,
};
use crate::detection::correlation::relate;
use crate::detection::coverage::{CoverageReport, RuleCoverage};
use crate::detection::deduplication::Deduplicator;
use crate::detection::service::{
    ConfigurationSnapshot, DetectionOutcome, DetectionRequest, DetectionSummary,
};
use crate::detection::severity::SeverityAssessor;
use crate::execution::exchange::ExchangeAnalysisOutcome;
use crate::execution::transport::TransportAnalysisOutcome;
use pcap_domain::{
    AnalysisResult, Anomaly, AnomalyFinding, AnomalyRelation, DetectionResourcePolicy, FindingId,
    ObservationWindow, PacketTimestamp, RuleId, RuleVersion, Severity, TimeBucketWidth, Timestamp,
};
use pcap_infrastructure::RuleSet;

/// Runs the rule set over the facts one reading produced.
///
/// `transport` and `exchanges` are `Option` because a deployment may not have
/// wired the observation port at all. Passing `None` is not the same statement
/// as passing an empty result: the first means the rules never ran, the second
/// means they ran on a capture that carried nothing of the kind (§18.2), and the
/// coverage report keeps the two apart.
///
/// The eight parameters are the eight inputs the run genuinely needs: the rule
/// set, the capture it is judging, what A1 and A2 measured, how far the reading
/// reached, what the client asked for, the deduplication bucket and the
/// packet-level result the report has to carry on. Folding them into a struct
/// would rename every call site without removing one dependency, so the count
/// stays stated instead of hidden.
#[allow(clippy::too_many_arguments)]
pub fn analyse_anomalies<'a>(
    rules: &'a RuleSet,
    capture_id: &'a str,
    transport: Option<&'a TransportAnalysisOutcome>,
    exchanges: Option<&'a ExchangeAnalysisOutcome>,
    window: ObservationWindow,
    request: &'a DetectionRequest,
    bucket_width: TimeBucketWidth,
    result: AnalysisResult,
) -> DetectionOutcome {
    let context = build_context(capture_id, window, transport, exchanges, request);
    let thresholds = rules.thresholds();
    let resource = rules.resource();
    let range = context.time_range();
    let table = rules.rules();

    let mut findings: Vec<AnomalyFinding> = Vec::new();
    let mut rows: Vec<RuleCoverage> = Vec::with_capacity(table.len());
    let mut rule_versions: Vec<(RuleId, RuleVersion)> = Vec::with_capacity(table.len());
    let mut unresolved: Vec<String> = Vec::new();
    let mut candidates = 0usize;
    let mut outside_time_range = 0usize;
    let mut past_pending_bound = 0usize;
    let mut past_evidence_bound = 0usize;

    for (rule, outcome) in table
        .iter()
        .zip(execute_table(table, &context, thresholds, resource))
    {
        rule_versions.push((rule.rule_id.clone(), rule.version));
        candidates += context.inputs_for(rule).len();
        for hit in outcome.findings() {
            if let Some((start, end)) = range {
                if hit.observed_at.is_some_and(|at| at < start || at > end) {
                    // Outside the window the client asked to see. The rule still
                    // detected it, so its coverage row keeps saying `detected`;
                    // the run only declines to list it (§6's request scoping).
                    outside_time_range += 1;
                    continue;
                }
            }
            // §19.1's two collection bounds. Neither is allowed to lose a
            // result quietly: the pending bound stops adding findings and
            // counts every one it declined, the evidence bound keeps the
            // prefix a rule declared decisive first and counts the tail it
            // left off (§19.3 forbids both an unbounded cache and a silent
            // drop of corroborating evidence).
            if resource.fit_pending_findings(findings.len(), 1).0 == 0 {
                past_pending_bound += 1;
                continue;
            }
            let mut hit = hit.clone();
            // A counter-evidence record cites at most one frame, and that frame
            // is evidence the run will cite like any other, so it is counted
            // against the same per-finding bound. The supporting references a
            // rule named first are kept ahead of the weakening ones.
            let cited = hit.evidence.len() + hit.counter_evidence.len();
            let (kept, left_out) = resource.fit_evidence_per_finding(cited);
            if left_out > 0 {
                let keep_evidence = kept.min(hit.evidence.len());
                hit.evidence.truncate(keep_evidence);
                let keep_counter = kept - keep_evidence;
                hit.counter_evidence.truncate(keep_counter);
                past_evidence_bound += left_out;
            }
            let number = u64::try_from(findings.len() + 1).expect("a bounded run");
            findings.push(AnomalyFinding::from_hit(FindingId::from_count(number), hit));
        }
        unresolved.extend(outcome.limitations().iter().cloned());
        rows.push(RuleCoverage::new(rule, &outcome));
    }

    let reported = findings.len();
    let mut deduped = Deduplicator::new(bucket_width).deduplicate(findings);
    let severity = SeverityAssessor::new(table);
    let AggregatedFindings {
        anomalies,
        citations,
        unreportable,
        overflow_findings,
    } = aggregate(
        &deduped,
        window,
        &severity,
        &ConfidenceAssessor::new(),
        resource,
    );
    // §16.5: a counter-evidence record carries an EvidenceId. The ids are
    // issued while citing, so the record on the finding takes the id its own
    // locator received — the one id the anomaly's folded copy carries too,
    // never a second number for one frame (§19.2).
    attach_counter_ids(&mut deduped.all, &citations);
    let coverage = CoverageReport {
        rules: rows,
        candidates,
        findings: reported,
        duplicates: deduped.duplicates,
    };
    let ranked = rank(anomalies, request.top_n);
    let summary = DetectionSummary::new(
        &ranked,
        reported,
        deduped.duplicates,
        outside_time_range,
        &coverage,
        rules.rule_set_version(),
    );
    let related = relate(&ranked, resource);
    let bound_statements = related.limitations();
    let mut relations = related.relations;
    relations.retain(|relation| refers_only_to(relation, &ranked));

    let mut limitations = coverage.limitations();
    limitations.extend(unresolved);
    limitations.extend(bound_statements);
    if let Some(transport) = transport {
        limitations.extend(transport.observation_limits());
    }
    if let Some(exchanges) = exchanges {
        limitations.extend(exchange_limits(exchanges));
    }
    if unreportable > 0 {
        limitations.push(format!(
            "{unreportable} phenomenon(s) rested only on evidence that cannot support a conclusion, so they are not reported as anomalies"
        ));
    }
    if outside_time_range > 0 {
        limitations.push(format!(
            "{outside_time_range} finding(s) fell outside the requested time range and are not listed"
        ));
    }
    if past_pending_bound > 0 {
        limitations.push(format!(
            "{past_pending_bound} finding(s) came past the bound of {} collected findings and are not listed; the coverage rows still report the rules that detected them",
            resource.max_pending_findings
        ));
    }
    if past_evidence_bound > 0 {
        limitations.push(format!(
            "{past_evidence_bound} evidence reference(s) came past the bound of {} per finding and are not cited; the frames the rule named first are kept",
            resource.max_evidence_per_finding
        ));
    }
    if overflow_findings > 0 {
        limitations.push(format!(
            "{overflow_findings} finding(s) were folded into an anomaly past the bound of {} listed per object and are not named individually",
            resource.max_findings_per_entity
        ));
    }

    DetectionOutcome {
        result,
        findings: deduped.all,
        anomalies: ranked,
        relations,
        citations,
        coverage,
        summary,
        limitations,
        rule_versions,
        settings: snapshot(rules, resource),
    }
}

/// Gives each §16.5 record the id the run issued for the frame it cites.
///
/// A record that cites no frame stays without an id: a capture-wide statement
/// (the read stopped, the copy is mirrored) has no record to fetch, and
/// inventing an identifier for it would send `evidence_get` looking for
/// something that does not exist.
fn attach_counter_ids(findings: &mut [AnomalyFinding], citations: &[EvidenceCitation]) {
    for finding in findings {
        for record in &mut finding.counter_evidence {
            let Some(reference) = &record.reference else {
                continue;
            };
            if let Some(citation) = citations
                .iter()
                .find(|citation| citation.reference == *reference)
            {
                record.evidence_id = Some(citation.evidence_id.clone());
            }
        }
    }
}

/// How many workers walk the table and how many rules each takes.
///
/// The count never exceeds the bound §19.1 configures, never exceeds the rules
/// the table holds and never falls below one — a bound of zero would mean a
/// run that judges nothing, which the registry refuses at load time instead.
/// One worker is the sequential case, and the caller then spawns nothing.
fn workers(rules: usize, concurrency: usize) -> (usize, usize) {
    let count = concurrency.max(1).min(rules.max(1));
    (count, rules.div_ceil(count).max(1))
}

/// Runs the whole table and returns one outcome per rule, in table order.
///
/// `max_concurrent_rules` (§19.1) bounds how many rules are in flight: the
/// table is cut into that many contiguous groups, each walked by one worker.
/// A worker only ever writes the slots of its own group, and the slots stay at
/// the index of the rule that filled them, so the findings, coverage rows and
/// limitations a run assembles afterwards are in registry order whichever
/// bound was configured (§19.2's determinism, §22.1's ADE-UT-006 and
/// ADE-UT-007 read together). A table too small to split, or a bound of one,
/// is walked in place without spawning anything — the concurrency is there for
/// a deployment that wants it, not paid for when it does not.
pub(crate) fn execute_table(
    table: &[pcap_domain::DetectionRule],
    context: &EvaluationContext<'_>,
    thresholds: &pcap_domain::DetectionThresholds,
    resource: DetectionResourcePolicy,
) -> Vec<RuleOutcome> {
    let (count, chunk) = workers(table.len(), resource.max_concurrent_rules);
    if count < 2 {
        return table
            .iter()
            .map(|rule| execute_rule(rule, context, thresholds))
            .collect();
    }
    let mut outcomes: Vec<Option<RuleOutcome>> = table.iter().map(|_| None).collect();
    std::thread::scope(|scope| {
        for (rules, slots) in table.chunks(chunk).zip(outcomes.chunks_mut(chunk)) {
            scope.spawn(move || {
                for (slot, rule) in slots.iter_mut().zip(rules) {
                    *slot = Some(execute_rule(rule, context, thresholds));
                }
            });
        }
    });
    outcomes
        .into_iter()
        .map(|slot| slot.expect("every worker fills the slots of its own group"))
        .collect()
}

/// The configuration the run judged under, so every finding is tied to the
/// settings that produced it and not only to the rule that made it (§23.4).
fn snapshot(rules: &RuleSet, resource: DetectionResourcePolicy) -> ConfigurationSnapshot {
    ConfigurationSnapshot {
        rule_set_version: rules.rule_set_version().to_owned(),
        settings: rules.effective_settings(),
        resource,
    }
}

/// The facts the rules may read, assembled from what the pipelines finished.
fn build_context<'a>(
    capture_id: &'a str,
    window: ObservationWindow,
    transport: Option<&'a TransportAnalysisOutcome>,
    exchanges: Option<&'a ExchangeAnalysisOutcome>,
    request: &'a DetectionRequest,
) -> EvaluationContext<'a> {
    let mut context = EvaluationContext::new(capture_id, window);
    if let Some(transport) = transport {
        // A held flow and a released one are both finished objects the rules
        // judge; the registry lists each in key order, so the run's order is
        // the registry's (§19.2).
        let flows = transport
            .flows
            .flows
            .iter()
            .chain(transport.flows.evicted.iter())
            .filter_map(|report| {
                let summary = report.transport.as_ref()?;
                Some(FlowObservation {
                    flow: &report.key,
                    summary,
                    facts: transport.facts.get(&report.key),
                })
            })
            .collect();
        context = context.with_flows(flows).with_quality(&transport.quality);
    }
    if let Some(exchanges) = exchanges {
        context = context.with_exchanges(&exchanges.dns, &exchanges.tls, &exchanges.http);
    }
    context.with_filter(RequestFilter {
        protocols: (!request.protocols.is_empty()).then_some(request.protocols.as_slice()),
        anomaly_types: (!request.anomaly_types.is_empty())
            .then_some(request.anomaly_types.as_slice()),
        time_range: requested_range(request),
    })
}

/// The requested window as stamps, `None` when the client named no usable one.
///
/// A bound that does not parse leaves the range open rather than being read as
/// a zero or a guess; the request layer reports the parse failure itself.
fn requested_range(request: &DetectionRequest) -> Option<(PacketTimestamp, PacketTimestamp)> {
    let start = Timestamp::from_epoch_seconds(request.time_range.start.as_ref()?).ok()?;
    let end = Timestamp::from_epoch_seconds(request.time_range.end.as_ref()?).ok()?;
    Some((
        PacketTimestamp::from_micros(start.as_micros()?),
        PacketTimestamp::from_micros(end.as_micros()?),
    ))
}

/// Severity first, then confidence, then how many findings back the anomaly,
/// then the id, so a bounded report always drops the least consequential
/// anomaly and never drops differently between two runs (§13.5's ranking).
fn rank(mut anomalies: Vec<Anomaly>, top_n: Option<usize>) -> Vec<Anomaly> {
    anomalies.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| right.confidence.score().total_cmp(&left.confidence.score()))
            .then_with(|| right.findings.len().cmp(&left.findings.len()))
            .then_with(|| left.anomaly_id.cmp(&right.anomaly_id))
    });
    if let Some(limit) = top_n {
        anomalies.truncate(limit.max(1));
    }
    anomalies
}

/// Whether both endpoints of a relation are in the bounded report, so a report
/// never cites an anomaly id the client cannot look up.
fn refers_only_to(relation: &AnomalyRelation, reported: &[Anomaly]) -> bool {
    reported
        .iter()
        .any(|anomaly| anomaly.anomaly_id == relation.source_anomaly_id)
        && reported
            .iter()
            .any(|anomaly| anomaly.anomaly_id == relation.target_anomaly_id)
}

/// Statements the exchange pipeline made about what it could not pair.
fn exchange_limits(exchanges: &ExchangeAnalysisOutcome) -> Vec<String> {
    let mut limits: Vec<String> = exchanges
        .issues
        .iter()
        .map(|issue| format!("interaction reconstruction: {issue:?}"))
        .collect();
    if !exchanges.http2.is_empty() {
        limits.push(format!(
            "{} HTTP/2 connections were observed and are not dissected, so no HTTP rule judged them",
            exchanges.http2.len()
        ));
    }
    limits
}

/// Counts the anomalies of one severity, for a report or an assertion that
/// wants the tally without walking the list itself.
pub fn count_severity(anomalies: &[Anomaly], severity: Severity) -> usize {
    anomalies.iter().filter(|a| a.severity == severity).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyCategory, AnomalyEntityReference, AnomalyId, AnomalyType, Confidence,
        TerminationReason,
    };

    fn anomaly(number: u64, severity: Severity, confidence: f64) -> Anomaly {
        Anomaly::new(
            AnomalyId::from_count(number),
            AnomalyType::TcpRetransmission,
            severity,
            Confidence::new(confidence, Vec::new()),
            Some(PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        )
    }

    fn request() -> DetectionRequest {
        DetectionRequest::new("a.pcap")
    }

    fn outcome(
        rules: &'static RuleSet,
        transport: Option<&'static TransportAnalysisOutcome>,
        exchanges: Option<&'static ExchangeAnalysisOutcome>,
        window: ObservationWindow,
        request: &'static DetectionRequest,
    ) -> DetectionOutcome {
        analyse_anomalies(
            rules,
            "a.pcap",
            transport,
            exchanges,
            window,
            request,
            TimeBucketWidth::default(),
            AnalysisResult::unknown(
                pcap_domain::AnalysisScope::new("a.pcap"),
                TerminationReason::Unknown,
            ),
        )
    }

    #[test]
    fn an_empty_request_leaves_the_time_range_open() {
        assert_eq!(requested_range(&request()), None);
    }

    #[test]
    fn a_named_range_becomes_stamps() {
        let request = DetectionRequest::new("a.pcap").with_time_range(pcap_contracts::TimeRange {
            start: Some("100.5".into()),
            end: Some("200.25".into()),
        });
        let (start, end) = requested_range(&request).expect("both bounds parsed");
        assert_eq!((start.seconds, start.nanoseconds), (100, 500_000_000));
        assert_eq!((end.seconds, end.nanoseconds), (200, 250_000_000));
    }

    #[test]
    fn an_unparsable_bound_leaves_the_range_open_instead_of_guessing() {
        let request = DetectionRequest::new("a.pcap").with_time_range(pcap_contracts::TimeRange {
            start: Some("not a time".into()),
            end: Some("200".into()),
        });
        assert_eq!(requested_range(&request), None);
    }

    #[test]
    fn the_ranking_puts_the_most_severe_first_and_the_ids_break_ties() {
        let ranked = rank(
            vec![
                anomaly(1, Severity::Medium, 0.9),
                anomaly(2, Severity::High, 0.1),
                anomaly(3, Severity::High, 0.9),
            ],
            None,
        );
        assert_eq!(
            ranked
                .iter()
                .map(|a| a.anomaly_id.get())
                .collect::<Vec<_>>(),
            vec![3, 2, 1],
            "severity first, then confidence; a Low never outranks a High"
        );
        let equal = rank(
            vec![
                anomaly(2, Severity::High, 0.5),
                anomaly(1, Severity::High, 0.5),
            ],
            None,
        );
        assert_eq!(equal[0].anomaly_id.get(), 1, "the id is the last tie-break");
    }

    #[test]
    fn a_bounded_report_keeps_the_heaviest_anomalies() {
        let ranked = rank(
            vec![
                anomaly(1, Severity::Low, 0.9),
                anomaly(2, Severity::Critical, 0.9),
                anomaly(3, Severity::Info, 0.9),
            ],
            Some(2),
        );
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].severity, Severity::Critical);
        assert_eq!(count_severity(&ranked, Severity::Info), 0);
    }

    #[test]
    fn relations_only_survive_while_both_endpoints_are_reported() {
        let left = anomaly(1, Severity::High, 0.5);
        let right = anomaly(2, Severity::Medium, 0.5);
        let pair = AnomalyRelation::new(
            left.anomaly_id,
            right.anomaly_id,
            pcap_domain::AnomalyRelationType::CoOccursWith,
        );
        let alone = AnomalyRelation::new(
            left.anomaly_id,
            left.anomaly_id,
            pcap_domain::AnomalyRelationType::SharesEvidence,
        );
        assert!(refers_only_to(&pair, &[left.clone(), right.clone()]));
        assert!(!refers_only_to(&pair, std::slice::from_ref(&left)));
        assert!(refers_only_to(&alone, &[left]));
    }

    #[test]
    fn an_unwired_observation_port_is_reported_as_nothing_judged() {
        // The whole point of §18.2: a run that could not look must not read as
        // a capture that showed nothing.
        static RULES: std::sync::OnceLock<RuleSet> = std::sync::OnceLock::new();
        let rules = RULES.get_or_init(|| {
            pcap_infrastructure::RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in table resolves")
        });
        static REQUEST: std::sync::OnceLock<DetectionRequest> = std::sync::OnceLock::new();
        let request = REQUEST.get_or_init(|| DetectionRequest::new("a.pcap"));
        let outcome = outcome(rules, None, None, ObservationWindow::unknown(), request);
        assert!(outcome.anomalies.is_empty());
        assert_eq!(outcome.coverage.executed(), 0);
        assert_eq!(outcome.coverage.insufficient_data(), rules.total_count());
        assert_eq!(outcome.summary.rules_total, rules.total_count());
        assert_eq!(outcome.summary.anomalies, 0);
        assert!(outcome
            .limitations
            .iter()
            .any(|line| line.contains("lacked the inputs") || line.contains("did not run")));
        assert!(!outcome
            .coverage
            .may_claim_absence(AnomalyType::TcpRetransmission));
        assert_eq!(
            outcome.findings.len(),
            0,
            "nothing was judged, nothing was found"
        );
        assert_eq!(outcome.citations.len(), 0);
        assert!(outcome
            .anomalies
            .iter()
            .all(|a| a.category != AnomalyCategory::Resource));
    }

    #[test]
    fn the_rule_versions_recorded_are_the_registry_s_own_rows() {
        static RULES: std::sync::OnceLock<RuleSet> = std::sync::OnceLock::new();
        let rules = RULES.get_or_init(|| {
            pcap_infrastructure::RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in table resolves")
        });
        static REQUEST: std::sync::OnceLock<DetectionRequest> = std::sync::OnceLock::new();
        let request = REQUEST.get_or_init(|| DetectionRequest::new("a.pcap"));
        let outcome = outcome(rules, None, None, ObservationWindow::unknown(), request);
        assert_eq!(outcome.rule_versions.len(), rules.total_count());
        assert!(outcome
            .rule_versions
            .iter()
            .all(|(_, version)| *version == RuleVersion::INITIAL));
    }

    #[test]
    /// §19.1's bound is what sizes the walk: never more workers than the table
    /// has rules, never fewer than one, and a chunking that covers every rule.
    fn the_worker_count_follows_the_configured_bound_and_the_table() {
        assert_eq!(workers(31, 16), (16, 2));
        assert_eq!(workers(31, 1), (1, 31));
        assert_eq!(workers(31, 0), (1, 31), "a zero bound is refused upstream");
        assert_eq!(workers(2, 16), (2, 1), "no worker idles while rules remain");
        assert_eq!(workers(0, 16), (1, 1), "an empty table is walked in place");
        for table in [1usize, 7, 31, 64] {
            let (count, chunk) = workers(table, 16);
            assert!(count <= 16 && count <= table.max(1));
            // Every rule lands in a group, and no more groups are cut than the
            // bound allows workers for.
            assert!(table.div_ceil(chunk) <= count);
            assert!(chunk.saturating_mul(count) >= table);
        }
    }

    #[test]
    /// §22.1's ADE-UT-006 read with ADE-UT-007: the table may be walked by
    /// several workers, and the outcomes must be indistinguishable from a walk
    /// by one, in rule order.
    fn the_table_judges_the_same_way_on_one_worker_and_on_sixteen() {
        static RULES: std::sync::OnceLock<RuleSet> = std::sync::OnceLock::new();
        let rules = RULES.get_or_init(|| {
            pcap_infrastructure::RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in table resolves")
        });
        let context = EvaluationContext::new("a.pcap", ObservationWindow::unknown());
        let one = execute_table(
            rules.rules(),
            &context,
            rules.thresholds(),
            DetectionResourcePolicy {
                max_concurrent_rules: 1,
                ..DetectionResourcePolicy::default()
            },
        );
        let sixteen = execute_table(
            rules.rules(),
            &context,
            rules.thresholds(),
            DetectionResourcePolicy {
                max_concurrent_rules: 16,
                ..DetectionResourcePolicy::default()
            },
        );
        assert_eq!(one.len(), rules.total_count());
        assert_eq!(
            one, sixteen,
            "concurrency changes who judged, never what was judged"
        );
        for (rule, judged) in rules.rules().iter().zip(&sixteen) {
            assert_eq!(
                *judged,
                execute_rule(rule, &context, rules.thresholds()),
                "each slot holds its own rule's outcome, not its neighbour's"
            );
        }
    }

    #[test]
    /// §23.4: the run records the configuration it judged under, one row per
    /// rule in table order plus the bounds it executed within.
    fn the_snapshot_records_every_rule_and_the_bounds_of_the_run() {
        static RULES: std::sync::OnceLock<RuleSet> = std::sync::OnceLock::new();
        let rules = RULES.get_or_init(|| {
            pcap_infrastructure::RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in table resolves")
        });
        static REQUEST: std::sync::OnceLock<DetectionRequest> = std::sync::OnceLock::new();
        let request = REQUEST.get_or_init(|| DetectionRequest::new("a.pcap"));
        let outcome = outcome(rules, None, None, ObservationWindow::unknown(), request);
        assert_eq!(outcome.settings.rule_count(), rules.total_count());
        assert_eq!(outcome.settings.enabled_count(), rules.enabled_count());
        assert_eq!(outcome.settings.rule_set_version, rules.rule_set_version());
        assert_eq!(outcome.settings.resource, rules.resource());
        for rule in rules.rules() {
            let row = outcome
                .setting_of(&rule.rule_id)
                .expect("a rule of the set has a snapshot row");
            assert_eq!(row.version, rule.version.to_string());
            assert_eq!(row.enabled, rule.enabled);
        }
    }
}
