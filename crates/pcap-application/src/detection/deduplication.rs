//! Finding deduplication (PCAP-SD-005 §15.2).
//!
//! Two findings that state the same anomaly type about the same object in the
//! same time bucket describe one phenomenon, and a report that listed them
//! twice would read as two problems. The key is typed — anomaly type, the
//! entity reference itself rather than a rendering of it, and the bucket — so
//! the grouping cannot be tricked by a string that happens to look alike.
//!
//! A duplicate is not thrown away: it raises the group's occurrence count and
//! keeps its finding id, because §15.2's repetition is what §13.3's contextual
//! escalation and the coverage report's counts rest on.
use pcap_domain::{AnomalyDeduplicationKey, AnomalyFinding, FindingId, TimeBucketWidth};

/// One deduplicated phenomenon and everything said about it.
#[derive(Clone, Debug, PartialEq)]
pub struct FindingGroup {
    /// The identity the group is keyed under.
    pub key: AnomalyDeduplicationKey,
    /// The first finding that opened the group, which anchors the anomaly's
    /// type, entity and earliest observation.
    pub primary: AnomalyFinding,
    /// Every finding id in the group, first appearance first.
    pub finding_ids: Vec<FindingId>,
    /// How many findings state this phenomenon, the §15.2 occurrence count.
    pub occurrences: usize,
}

impl FindingGroup {
    /// The findings of a group, in the order they were produced.
    pub fn contains(&self, finding_id: &FindingId) -> bool {
        self.finding_ids.contains(finding_id)
    }
}

/// What a deduplication pass produced.
#[derive(Clone, Debug, PartialEq)]
pub struct DeduplicationOutcome {
    /// The groups, in the order their first finding appeared.
    pub groups: Vec<FindingGroup>,
    /// Findings folded into an existing group rather than reported again.
    pub duplicates: usize,
    /// Every finding, numbered and untouched, so a caller can still cite the
    /// evidence a duplicate carried.
    pub all: Vec<AnomalyFinding>,
}

impl DeduplicationOutcome {
    /// How many phenomena the run found, before severity is weighed.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
}

/// Groups findings by §15.2's identity.
#[derive(Clone, Copy, Debug)]
pub struct Deduplicator {
    width: TimeBucketWidth,
}

impl Deduplicator {
    pub const fn new(width: TimeBucketWidth) -> Self {
        Self { width }
    }

    /// The bucket width the run keys on, reported so a reader can tell why two
    /// findings did or did not merge.
    pub const fn width(&self) -> TimeBucketWidth {
        self.width
    }

    /// Groups the findings, keeping input order. The order itself is the
    /// run's, which the planner fixes deterministically (§15.5, §19).
    pub fn deduplicate(&self, findings: Vec<AnomalyFinding>) -> DeduplicationOutcome {
        let mut groups: Vec<FindingGroup> = Vec::new();
        let mut duplicates = 0usize;
        for finding in &findings {
            let key = finding.dedup_key(self.width);
            match groups.iter_mut().find(|group| group.key == key) {
                Some(group) => {
                    group.occurrences += 1;
                    group.finding_ids.push(finding.finding_id);
                    duplicates += 1;
                }
                None => groups.push(FindingGroup {
                    key,
                    primary: finding.clone(),
                    finding_ids: vec![finding.finding_id],
                    occurrences: 1,
                }),
            }
        }
        DeduplicationOutcome {
            groups,
            duplicates,
            all: findings,
        }
    }
}

impl Default for Deduplicator {
    /// The default bucket width of the specification's one-minute grouping.
    fn default() -> Self {
        Self::new(TimeBucketWidth::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, AnomalyType, Confidence, FindingQuality, RuleGroup, RuleHit,
        RuleId, RuleVersion, Severity,
    };

    fn finding(rule: u32, entity: AnomalyEntityReference, at: u64) -> AnomalyFinding {
        let hit = RuleHit::new(
            RuleId::new(RuleGroup::Tcp, rule).expect("valid id"),
            RuleVersion::INITIAL,
            AnomalyType::TcpRetransmission,
            Severity::Medium,
            entity,
            "retransmitted segment",
        )
        .confidence(Confidence::new(0.75, Vec::new()))
        .observed_at(Some(pcap_domain::PacketTimestamp {
            seconds: i64::try_from(at).expect("a small epoch"),
            nanoseconds: 0,
        }));
        AnomalyFinding::from_hit(FindingId::from_count(u64::from(rule) * 100 + at), hit)
    }

    fn flow(source: u16) -> AnomalyEntityReference {
        AnomalyEntityReference::Packet {
            capture_id: "a.pcap".into(),
            packet_number: u64::from(source),
        }
    }

    #[test]
    fn two_rules_stating_one_object_and_bucket_form_one_group() {
        // §15.1: a retransmission and the rate that describes it are one
        // phenomenon, so the second finding folds into the first group.
        let outcome = Deduplicator::default()
            .deduplicate(vec![finding(1, flow(7), 100), finding(2, flow(7), 100)]);
        assert_eq!(outcome.group_count(), 1);
        assert_eq!(outcome.groups[0].occurrences, 2);
        assert_eq!(outcome.duplicates, 1);
    }

    #[test]
    fn a_different_object_is_a_different_phenomenon() {
        let outcome = Deduplicator::default()
            .deduplicate(vec![finding(1, flow(7), 100), finding(1, flow(8), 100)]);
        assert_eq!(outcome.group_count(), 2, "two packets are two objects");
    }

    #[test]
    fn a_different_bucket_opens_a_new_group() {
        // Ten minutes apart, so the one-minute buckets cannot be the same.
        let outcome = Deduplicator::default()
            .deduplicate(vec![finding(1, flow(7), 100), finding(1, flow(7), 700)]);
        assert_eq!(outcome.group_count(), 2);
    }

    #[test]
    fn an_unstamped_finding_is_never_merged_into_an_unknown_window() {
        let unstamped = {
            let mut hit = RuleHit::new(
                RuleId::new(RuleGroup::Tcp, 1).expect("valid id"),
                RuleVersion::INITIAL,
                AnomalyType::TcpRetransmission,
                Severity::Medium,
                flow(7),
                "no stamp",
            );
            hit.quality = FindingQuality::Complete;
            AnomalyFinding::from_hit(FindingId::from_count(1), hit)
        };
        let outcome =
            Deduplicator::default().deduplicate(vec![unstamped, finding(1, flow(7), 100)]);
        assert_eq!(
            outcome.group_count(),
            2,
            "§15.3: whether it is the same event cannot be confirmed"
        );
    }

    #[test]
    fn the_group_keeps_every_finding_id_so_evidence_stays_citable() {
        let outcome = Deduplicator::default().deduplicate(vec![
            finding(1, flow(7), 100),
            finding(2, flow(7), 100),
            finding(3, flow(7), 100),
        ]);
        let group = &outcome.groups[0];
        assert_eq!(group.finding_ids.len(), 3);
        assert!(group.contains(&FindingId::from_count(400)));
        assert_eq!(outcome.all.len(), 3, "nothing is discarded");
    }

    #[test]
    fn an_empty_run_groups_nothing() {
        let outcome = Deduplicator::default().deduplicate(Vec::new());
        assert!(outcome.groups.is_empty());
        assert_eq!(outcome.duplicates, 0);
    }
}
