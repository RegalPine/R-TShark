//! The execution bounds one detection run obeys (PCAP-SD-005 §19.1, §19.3, §21).
//!
//! §19.3 names the two failures a busy detection path can produce and forbids
//! both of them: caching findings without a bound, and dropping evidence in
//! silence. Neither is allowed to happen quietly here. Every bound below is
//! enforced by the orchestration, and a bound that bites is reported as a
//! limitation stating how much was left out, so a truncated run never reads as
//! a complete one (§18.2's red line applies to the engine's own limits as much
//! as to its inputs).
//!
//! The default values are the ones §21 publishes as the specification's own
//! engineering starting point, not numbers this project invented: they state
//! what a first deployment is expected to run with, and configuration overrides
//! any of them (`[detection.resource]`, resolved by A3.2 in the registry).

/// The bounds §19.1's `DetectionResourcePolicy` lists, in its own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectionResourcePolicy {
    /// How many rules may be in flight at once. The engine evaluates one rule
    /// at a time in registry order, so its peak is always one and any value of
    /// at least 1 is respected; the bound is carried in the run's configuration
    /// snapshot because §23.4 requires the effective settings to be recorded.
    pub max_concurrent_rules: usize,
    /// How many findings a run holds before it stops collecting them.
    pub max_pending_findings: usize,
    /// How many findings one anomaly aggregates before the rest are counted as
    /// folded rather than listed.
    pub max_findings_per_entity: usize,
    /// How many evidence references one finding keeps.
    pub max_evidence_per_finding: usize,
    /// How many candidate pairs the correlator examines.
    pub max_correlation_candidates: usize,
    /// §19.1's `maximum_execution_duration: Duration` in milliseconds, TOML
    /// having no duration type. `None` leaves the run bounded by the task's own
    /// lifecycle instead, which is the shipped state until the resource budget
    /// of PCAP-SD-012 lands in A5.7.
    pub maximum_execution_duration_ms: Option<u64>,
}

impl Default for DetectionResourcePolicy {
    /// The initial values PCAP-SD-005 §21 publishes.
    fn default() -> Self {
        Self {
            max_concurrent_rules: 16,
            max_pending_findings: 100_000,
            max_findings_per_entity: 1_000,
            max_evidence_per_finding: 128,
            max_correlation_candidates: 32,
            maximum_execution_duration_ms: None,
        }
    }
}

impl DetectionResourcePolicy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many of `incoming` findings fit beside the `already` held, and how
    /// many the bound leaves out. The kept count is what the run lists; the
    /// dropped count is what it must state (§19.3).
    #[must_use]
    pub fn fit_pending_findings(self, already: usize, incoming: usize) -> (usize, usize) {
        let room = self.max_pending_findings.saturating_sub(already);
        (incoming.min(room), incoming.saturating_sub(room))
    }

    /// How many findings one entity's anomaly lists, and how many beyond the
    /// bound it still folds into the count without naming. Findings are listed
    /// in the order the run made them, so the kept prefix is the first one the
    /// reading saw and is identical between two runs of the same input (§19.2).
    #[must_use]
    pub fn fit_findings_per_entity(self, group: usize) -> (usize, usize) {
        (
            group.min(self.max_findings_per_entity),
            group.saturating_sub(self.max_findings_per_entity),
        )
    }

    /// How many evidence references a finding keeps. A rule declares its
    /// decisive frame first, so the kept prefix is the evidence a conclusion
    /// rests on and the remainder is corroboration (§16.1, §19.3).
    #[must_use]
    pub fn fit_evidence_per_finding(self, references: usize) -> (usize, usize) {
        (
            references.min(self.max_evidence_per_finding),
            references.saturating_sub(self.max_evidence_per_finding),
        )
    }

    /// How many anomalies the correlator examines pairs of, so the quadratic
    /// walk stays bounded on a capture that reported thousands of them. The
    /// ranking decides which anomalies are examined first, most severe first
    /// (§13.5), so a bound that bites sheds the least consequential pairs.
    #[must_use]
    pub fn fits_correlation_candidate(self, examined: usize) -> bool {
        examined < self.max_correlation_candidates
    }

    /// Rejects a policy that cannot describe a run at all: a zero bound would
    /// silently forbid every finding, every citation and every rule. A
    /// configuration that writes one is a mistake to report, not a state to
    /// run in.
    pub fn validate(&self) -> Result<(), ResourcePolicyError> {
        for (field, value) in [
            ("max_concurrent_rules", self.max_concurrent_rules),
            ("max_pending_findings", self.max_pending_findings),
            ("max_findings_per_entity", self.max_findings_per_entity),
            ("max_evidence_per_finding", self.max_evidence_per_finding),
            (
                "max_correlation_candidates",
                self.max_correlation_candidates,
            ),
        ] {
            if value == 0 {
                return Err(ResourcePolicyError { field });
            }
        }
        Ok(())
    }
}

/// A bound written as zero, which no run can obey without reporting nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePolicyError {
    /// The §19.1 field name that was set to zero.
    pub field: &'static str,
}

impl std::fmt::Display for ResourcePolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} must be at least 1: a zero bound would forbid every result instead of bounding it",
            self.field
        )
    }
}

impl std::error::Error for ResourcePolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// §21 states these numbers for the first deployment; the run must not
    /// invent different ones.
    fn the_defaults_are_the_policies_the_specification_publishes() {
        let policy = DetectionResourcePolicy::default();
        assert_eq!(policy.max_concurrent_rules, 16);
        assert_eq!(policy.max_pending_findings, 100_000);
        assert_eq!(policy.max_findings_per_entity, 1_000);
        assert_eq!(policy.max_evidence_per_finding, 128);
        assert_eq!(policy.max_correlation_candidates, 32);
        assert_eq!(policy.maximum_execution_duration_ms, None);
        assert_eq!(policy, DetectionResourcePolicy::new());
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    /// The whole point of §19.3: a bound that bites is a split, never a loss.
    fn a_bound_reports_what_it_keeps_and_what_it_leaves_out() {
        let policy = DetectionResourcePolicy {
            max_pending_findings: 10,
            ..DetectionResourcePolicy::default()
        };
        assert_eq!(policy.fit_pending_findings(4, 3), (3, 0));
        assert_eq!(policy.fit_pending_findings(9, 5), (1, 4));
        assert_eq!(policy.fit_pending_findings(10, 5), (0, 5));
        // The two halves always add back up, so no finding vanishes, and what
        // is kept never exceeds what the bound still allows. A row already
        // past the bound (`100`) keeps nothing: the run is limited, not lost.
        for (already, incoming) in [(0, 0), (1, 9), (7, 11), (100, 3)] {
            let (kept, dropped) = policy.fit_pending_findings(already, incoming);
            assert_eq!(kept + dropped, incoming);
            assert!(kept <= policy.max_pending_findings.saturating_sub(already));
            assert!(kept <= incoming);
        }
    }

    #[test]
    /// A prefix is what makes the bound replayable: two runs of the same input
    /// drop the same tail (§19.2).
    fn the_entity_and_evidence_bounds_keep_a_deterministic_prefix() {
        let policy = DetectionResourcePolicy {
            max_findings_per_entity: 3,
            max_evidence_per_finding: 2,
            ..DetectionResourcePolicy::default()
        };
        assert_eq!(policy.fit_findings_per_entity(7), (3, 4));
        assert_eq!(policy.fit_findings_per_entity(3), (3, 0));
        assert_eq!(policy.fit_evidence_per_finding(5), (2, 3));
        assert_eq!(policy.fit_evidence_per_finding(1), (1, 0));
    }

    #[test]
    fn the_correlation_bound_stops_examining_at_the_configured_number() {
        let policy = DetectionResourcePolicy {
            max_correlation_candidates: 2,
            ..DetectionResourcePolicy::default()
        };
        assert!(policy.fits_correlation_candidate(0));
        assert!(policy.fits_correlation_candidate(1));
        assert!(!policy.fits_correlation_candidate(2));
    }

    #[test]
    /// A zero bound is refused rather than obeyed: running with it would
    /// produce the empty report a misconfiguration is supposed to surface.
    fn a_zero_bound_is_refused_and_says_which_one() {
        let policy = DetectionResourcePolicy {
            max_evidence_per_finding: 0,
            ..DetectionResourcePolicy::default()
        };
        let error = policy.validate().expect_err("a zero bound is an error");
        assert_eq!(error.field, "max_evidence_per_finding");
        assert!(error.to_string().contains("at least 1"));
    }
}
