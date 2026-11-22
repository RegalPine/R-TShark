//! What a detection run actually judged (PCAP-SD-005 §18).
//!
//! The report answers two different questions that a single "no anomalies
//! found" would conflate: which rules ran, and which rules ran and found
//! nothing. §18.2's red line is that an unexecuted rule or an unjudgeable input
//! may never be presented as evidence of normality, so every rule of the set is
//! accounted for under exactly one [`RuleStatus`] and the absence of an anomaly
//! type may only be claimed for the types whose rules all judged their input
//! cleanly.
use pcap_domain::{AnomalyType, DetectionRule, ObservationType, RuleId, RuleVersion};

use super::context::{RuleOutcome, SkipReason};

/// How far one rule got in one run (§18.1's per-rule state).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleStatus {
    /// The rule judged every candidate it was given and stated nothing: the
    /// only state a report may present as clean.
    JudgedClean,
    /// The rule judged and reported findings.
    Detected { findings: usize },
    /// The rule judged some candidates and could not judge others, so neither
    /// a presence nor an absence is settled for the whole scope.
    PartiallyJudged { findings: usize, unresolved: usize },
    /// The rule never ran (§18.1's `not_executed`).
    NotExecuted(SkipReason),
    /// The rule ran but its declared required inputs were not there, so it
    /// stated nothing about the anomaly it watches (§18.1's
    /// `insufficient_data`).
    InsufficientData {
        missing: Vec<ObservationType>,
        candidates: usize,
    },
}

impl RuleStatus {
    /// The specification's state name, for a report that lists coverage.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::JudgedClean => "judged_clean",
            Self::Detected { .. } => "detected",
            Self::PartiallyJudged { .. } => "partially_judged",
            Self::NotExecuted(_) => "not_executed",
            Self::InsufficientData { .. } => "insufficient_data",
        }
    }

    /// Whether the rule reached any judgement at all.
    pub const fn judged(&self) -> bool {
        !matches!(self, Self::NotExecuted(_) | Self::InsufficientData { .. })
    }

    /// Whether the run may state that this rule's anomaly was not observed.
    /// Anything partial leaves the scope unsettled (§18.2).
    pub const fn proved_absent(&self) -> bool {
        matches!(self, Self::JudgedClean)
    }

    /// The state a coverage summary prints beside a rule.
    pub fn detail(&self) -> String {
        match self {
            Self::JudgedClean => "judged, nothing found".into(),
            Self::Detected { findings } => format!("judged, {findings} finding(s)"),
            Self::PartiallyJudged {
                findings,
                unresolved,
            } => format!("{findings} finding(s), {unresolved} candidate(s) not judgeable"),
            Self::NotExecuted(reason) => format!("not executed: {reason}"),
            Self::InsufficientData { missing, .. } => format!(
                "not judgeable: missing {}",
                missing
                    .iter()
                    .copied()
                    .map(ObservationType::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// One rule's place in the run's coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCoverage {
    pub rule_id: RuleId,
    pub name: String,
    /// The version that judged, so a coverage line can be replayed exactly
    /// (§19.2's rule_version part of the reproducibility claim).
    pub version: RuleVersion,
    pub anomaly_type: AnomalyType,
    pub status: RuleStatus,
}

impl RuleCoverage {
    /// Turns one rule's outcome into its coverage row.
    pub fn new(rule: &DetectionRule, outcome: &RuleOutcome) -> Self {
        Self {
            rule_id: rule.rule_id.clone(),
            name: rule.name.clone(),
            version: rule.version,
            anomaly_type: rule.anomaly_type,
            status: status_of(outcome),
        }
    }

    pub const fn judged(&self) -> bool {
        self.status.judged()
    }

    pub const fn proved_absent(&self) -> bool {
        self.status.proved_absent()
    }
}

/// The coverage of a whole rule set over one run (§18.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverageReport {
    /// Every rule of the set, in the registry's own order, so a disabled rule
    /// still appears and its absence is explained rather than implied.
    pub rules: Vec<RuleCoverage>,
    /// How many candidates the run handed to the rules in total.
    pub candidates: usize,
    /// Findings the rules produced before deduplication.
    pub findings: usize,
    /// Findings folded into an existing group by §15.2's key.
    pub duplicates: usize,
}

impl CoverageReport {
    /// Counts the rows into the summary a report prints first.
    pub fn total_rules(&self) -> usize {
        self.rules.len()
    }

    /// Rules that reached any judgement.
    pub fn executed(&self) -> usize {
        self.rules.iter().filter(|row| row.judged()).count()
    }

    /// Rules that ran and found nothing anywhere in their scope.
    pub fn judged_clean(&self) -> usize {
        self.rules
            .iter()
            .filter(|row| row.status == RuleStatus::JudgedClean)
            .count()
    }

    /// Rules that reported at least one finding.
    pub fn detected(&self) -> usize {
        self.rules
            .iter()
            .filter(|row| matches!(row.status, RuleStatus::Detected { .. }))
            .count()
    }

    /// Rules that judged part of their scope and not the rest.
    pub fn partially_judged(&self) -> usize {
        self.rules
            .iter()
            .filter(|row| matches!(row.status, RuleStatus::PartiallyJudged { .. }))
            .count()
    }

    /// Rules that never ran.
    pub fn not_executed(&self) -> usize {
        self.rules
            .iter()
            .filter(|row| matches!(row.status, RuleStatus::NotExecuted(_)))
            .count()
    }

    /// Rules that ran without the inputs a judgement needs.
    pub fn insufficient_data(&self) -> usize {
        self.rules
            .iter()
            .filter(|row| matches!(row.status, RuleStatus::InsufficientData { .. }))
            .count()
    }

    /// The share of the rule set that reached a judgement, as a value the
    /// report can print without recomputing it (§18.1's coverage).
    pub fn ratio(&self) -> f64 {
        if self.rules.is_empty() {
            return 0.0;
        }
        self.executed() as f64 / self.rules.len() as f64
    }

    /// Rules that stated nothing about their anomaly: skipped, unjudgeable or
    /// only partly settled (§18.2's list a report must show, not hide).
    pub fn rules_not_judged(&self) -> Vec<&RuleCoverage> {
        self.rules
            .iter()
            .filter(|row| {
                !row.proved_absent() && !matches!(row.status, RuleStatus::Detected { .. })
            })
            .collect()
    }

    /// Whether the run may state that no anomaly of this type was observed.
    ///
    /// Only when at least one rule watches the type and every rule that watches
    /// it judged its whole scope cleanly. A type no rule watched is not absent,
    /// it is untested (§18.2).
    pub fn may_claim_absence(&self, anomaly_type: AnomalyType) -> bool {
        let mut watched = false;
        for row in &self.rules {
            if row.anomaly_type != anomaly_type {
                continue;
            }
            watched = true;
            if !row.proved_absent() {
                return false;
            }
        }
        watched
    }

    /// The anomaly types whose rules all judged cleanly, for a report that
    /// lists what it can rule out.
    pub fn proven_absent_types(&self) -> Vec<AnomalyType> {
        let mut types: Vec<AnomalyType> = AnomalyType::ALL
            .iter()
            .copied()
            .filter(|kind| self.may_claim_absence(*kind))
            .collect();
        types.sort_by_key(|kind| kind.as_str());
        types
    }

    /// Statements about what the run could not settle, in rule order. A caller
    /// appends them to the response's limitations so a clean-looking report
    /// never reads as more complete than it was (§18.2, C-0x).
    pub fn limitations(&self) -> Vec<String> {
        let mut statements: Vec<String> = self
            .rules_not_judged()
            .into_iter()
            .map(|row| format!("{} ({name}): {}", row.rule_id, row.name, name = row.name))
            .collect();
        if self.partially_judged() > 0 {
            statements.push(format!(
                "{} rule(s) judged only part of their candidates, so their scope is not settled",
                self.partially_judged()
            ));
        }
        if self.insufficient_data() > 0 {
            statements.push(format!(
                "{} rule(s) lacked the inputs a judgement needs and stated nothing",
                self.insufficient_data()
            ));
        }
        if self.not_executed() > 0 {
            statements.push(format!(
                "{} rule(s) did not run in this request",
                self.not_executed()
            ));
        }
        statements
    }

    /// One line describing the run's coverage, for a summary field.
    pub fn summary(&self) -> String {
        format!(
            "{} of {} rules judged {} candidate(s); {} detected, {} clean, {} partial, {} not executed, {} without input",
            self.executed(),
            self.total_rules(),
            self.candidates,
            self.detected(),
            self.judged_clean(),
            self.partially_judged(),
            self.not_executed(),
            self.insufficient_data(),
        )
    }
}

/// Maps one outcome onto the coverage state it proves.
fn status_of(outcome: &RuleOutcome) -> RuleStatus {
    match outcome {
        RuleOutcome::Skipped { reason } => RuleStatus::NotExecuted(*reason),
        RuleOutcome::InsufficientData { missing, .. } => RuleStatus::InsufficientData {
            // A rule that never got its inputs judged no candidate, so the
            // count is zero rather than a number that would read as coverage.
            missing: missing.clone(),
            candidates: 0,
        },
        RuleOutcome::Detected {
            findings,
            unresolved,
        } => match (findings.is_empty(), unresolved.is_empty()) {
            (true, true) => RuleStatus::JudgedClean,
            (false, true) => RuleStatus::Detected {
                findings: findings.len(),
            },
            _ => RuleStatus::PartiallyJudged {
                findings: findings.len(),
                unresolved: unresolved.len(),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, AnomalyType, Confidence, FindingQuality, RuleGroup, RuleHit,
        RuleId, RuleVersion, Severity,
    };

    fn rule(number: u32, kind: AnomalyType) -> DetectionRule {
        DetectionRule::new(
            RuleId::new(RuleGroup::Tcp, number).expect("a valid id"),
            format!("rule {number}"),
            "for the coverage tests",
            kind,
            RuleVersion::INITIAL,
            pcap_domain::SeverityPolicy::new(Severity::Medium),
            pcap_domain::RuleExecutionScope::TransportSession,
            Vec::new(),
        )
    }

    fn hit(kind: AnomalyType) -> RuleHit {
        RuleHit::new(
            RuleId::new(RuleGroup::Tcp, 1).expect("a valid id"),
            RuleVersion::INITIAL,
            kind,
            Severity::Medium,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            "a segment observed twice",
        )
        .quality(FindingQuality::Complete)
        .confidence(Confidence::new(0.6, Vec::new()))
    }

    fn coverage(number: u32, kind: AnomalyType, outcome: RuleOutcome) -> RuleCoverage {
        let rule = rule(number, kind);
        RuleCoverage::new(&rule, &outcome)
    }

    #[test]
    fn a_clean_judgement_is_the_only_state_that_proves_absence() {
        let clean = coverage(
            1,
            AnomalyType::TcpRetransmission,
            RuleOutcome::Detected {
                findings: Vec::new(),
                unresolved: Vec::new(),
            },
        );
        assert_eq!(clean.status, RuleStatus::JudgedClean);
        assert!(clean.proved_absent());
        assert_eq!(clean.status.as_str(), "judged_clean");
        let partial = coverage(
            1,
            AnomalyType::TcpRetransmission,
            RuleOutcome::Detected {
                findings: Vec::new(),
                unresolved: vec!["one flow carried no sequence space".into()],
            },
        );
        assert!(
            !partial.proved_absent(),
            "§18.2: a settled part is not a whole"
        );
        assert_eq!(partial.status.as_str(), "partially_judged");
    }

    #[test]
    fn an_unexecuted_rule_and_an_unjudgeable_rule_are_counted_apart() {
        let skipped = coverage(
            2,
            AnomalyType::TcpReset,
            RuleOutcome::Skipped {
                reason: SkipReason::Disabled,
            },
        );
        let starved = coverage(
            3,
            AnomalyType::TcpReset,
            RuleOutcome::InsufficientData {
                missing: vec![ObservationType::TcpBehaviour],
                reasons: vec!["the run was given no transport facts".into()],
            },
        );
        let report = CoverageReport {
            rules: vec![skipped, starved],
            candidates: 0,
            findings: 0,
            duplicates: 0,
        };
        assert_eq!(report.not_executed(), 1);
        assert_eq!(report.insufficient_data(), 1);
        assert_eq!(report.executed(), 0);
        assert_eq!(report.rules_not_judged().len(), 2);
        assert_eq!(
            report.limitations().len(),
            4,
            "one line per rule plus the tallies"
        );
    }

    #[test]
    fn absence_is_claimed_for_a_type_only_when_every_rule_that_watches_it_is_clean() {
        let kind = AnomalyType::TcpRetransmission;
        let clean = coverage(
            1,
            kind,
            RuleOutcome::Detected {
                findings: Vec::new(),
                unresolved: Vec::new(),
            },
        );
        let alone = CoverageReport {
            rules: vec![clean.clone()],
            candidates: 4,
            findings: 0,
            duplicates: 0,
        };
        assert!(alone.may_claim_absence(kind));
        assert!(alone.proven_absent_types().contains(&kind));
        let sibling = coverage(
            3,
            kind,
            RuleOutcome::Skipped {
                reason: SkipReason::NoCandidates,
            },
        );
        let together = CoverageReport {
            rules: vec![clean, sibling],
            candidates: 4,
            findings: 0,
            duplicates: 0,
        };
        assert!(
            !together.may_claim_absence(kind),
            "one unrun rule that watches the type is enough to withhold the claim"
        );
    }

    #[test]
    fn a_type_no_rule_watches_is_untested_not_absent() {
        let report = CoverageReport {
            rules: vec![coverage(
                1,
                AnomalyType::TcpRetransmission,
                RuleOutcome::Detected {
                    findings: Vec::new(),
                    unresolved: Vec::new(),
                },
            )],
            candidates: 1,
            findings: 0,
            duplicates: 0,
        };
        assert!(
            !report.may_claim_absence(AnomalyType::DnsServFail),
            "a rule set that never watches SERVFAIL cannot say it did not happen"
        );
    }

    #[test]
    fn a_rule_that_reported_is_never_read_as_clean() {
        let row = coverage(
            1,
            AnomalyType::TcpRetransmission,
            RuleOutcome::Detected {
                findings: vec![hit(AnomalyType::TcpRetransmission)],
                unresolved: Vec::new(),
            },
        );
        assert_eq!(row.status, RuleStatus::Detected { findings: 1 });
        assert!(!row.proved_absent());
        assert!(row.judged());
        let report = CoverageReport {
            rules: vec![row],
            candidates: 2,
            findings: 1,
            duplicates: 0,
        };
        assert_eq!(report.detected(), 1);
        assert_eq!(report.judged_clean(), 0);
        assert!(!report.may_claim_absence(AnomalyType::TcpRetransmission));
    }

    #[test]
    fn the_summary_names_every_state_it_counted() {
        let report = CoverageReport {
            rules: vec![
                coverage(
                    1,
                    AnomalyType::TcpRetransmission,
                    RuleOutcome::Detected {
                        findings: vec![hit(AnomalyType::TcpRetransmission)],
                        unresolved: Vec::new(),
                    },
                ),
                coverage(
                    2,
                    AnomalyType::TcpReset,
                    RuleOutcome::Detected {
                        findings: Vec::new(),
                        unresolved: vec!["an entry could not be decoded".into()],
                    },
                ),
            ],
            candidates: 5,
            findings: 1,
            duplicates: 0,
        };
        let line = report.summary();
        assert!(
            line.contains("2 of 2 rules judged 5 candidate(s)"),
            "{line}"
        );
        assert!(line.contains("1 detected"), "{line}");
        assert_eq!(report.ratio(), 1.0);
        assert_eq!(report.rules_not_judged().len(), 1);
    }

    #[test]
    fn an_empty_rule_set_covers_nothing_and_claims_nothing() {
        let report = CoverageReport::default();
        assert_eq!(report.total_rules(), 0);
        assert_eq!(report.ratio(), 0.0);
        assert!(report.proven_absent_types().is_empty());
        assert!(report.limitations().is_empty());
    }

    #[test]
    fn the_missing_inputs_are_named_in_the_state_a_reader_sees() {
        let row = coverage(
            4,
            AnomalyType::DnsTimeout,
            RuleOutcome::InsufficientData {
                missing: vec![
                    ObservationType::DnsExchange,
                    ObservationType::CaptureQuality,
                ],
                reasons: Vec::new(),
            },
        );
        assert!(row.status.detail().contains("dns_exchange"));
        assert!(row.status.detail().contains("capture_quality"));
        assert!(!row.judged());
    }
}
