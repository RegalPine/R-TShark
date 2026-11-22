//! The deduplication index of PCAP-SD-005 §15.2~§15.3. Several rules can
//! describe one phenomenon — a retransmitted segment is reported by the
//! retransmission rule, by the retransmission-rate rule and by the degraded
//! flow observation alike (§15.1) — so findings are grouped under the typed
//! [`pcap_domain::AnomalyDeduplicationKey`] rather than under a rendered
//! string, exactly as §15.2 asks.
//!
//! The index groups; it does not decide. Whether a group becomes one anomaly
//! or stays several findings is the aggregation step of §15.3, which lives in
//! the application layer, because it needs severity, confidence and evidence
//! to judge (§6.4). Groups are reported in the order they first appeared so a
//! run over the same findings always yields the same grouping.
use pcap_domain::{
    AnomalyDeduplicationKey, AnomalyFinding, AnomalyType, FindingId, TimeBucketWidth,
};
use std::collections::HashMap;

/// Where a finding landed when it was indexed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The finding started a group nobody else was in.
    NewGroup(usize),
    /// The finding joined an existing group; `findings` is how many it joined.
    Merged { group: usize, findings: usize },
}

impl InsertOutcome {
    /// The index of the group the finding ended up in.
    pub const fn group(self) -> usize {
        match self {
            Self::NewGroup(group) | Self::Merged { group, .. } => group,
        }
    }

    pub const fn is_new(self) -> bool {
        matches!(self, Self::NewGroup(_))
    }
}

/// One deduplication group: a key and the findings that share it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeduplicationGroup {
    pub key: AnomalyDeduplicationKey,
    pub finding_ids: Vec<FindingId>,
}

impl DeduplicationGroup {
    /// How many times this phenomenon was reported.
    pub const fn occurrences(&self) -> usize {
        self.finding_ids.len()
    }

    /// A group repeated enough to be treated as a pattern rather than an
    /// isolated observation (§13.4: a sustained condition outranks a single
    /// event, so the escalation decision needs this count).
    pub fn is_repeated(&self, minimum: u64) -> bool {
        self.occurrences() as u64 >= minimum.max(1)
    }
}

/// Findings indexed by their deduplication key.
#[derive(Debug)]
pub struct FindingIndex {
    width: TimeBucketWidth,
    groups: Vec<DeduplicationGroup>,
    positions: HashMap<AnomalyDeduplicationKey, usize>,
    indexed: usize,
}

impl FindingIndex {
    /// Indexes findings bucketed by `width`.
    pub fn new(width: TimeBucketWidth) -> Self {
        Self {
            width,
            groups: Vec::new(),
            positions: HashMap::new(),
            indexed: 0,
        }
    }

    /// The MVP default window of §15.2: one bucket per second.
    pub fn with_default_window() -> Self {
        Self::new(TimeBucketWidth::default())
    }

    pub const fn width(&self) -> TimeBucketWidth {
        self.width
    }

    /// The key a finding would be indexed under, exposed so a caller can ask
    /// whether a group is known without inserting first.
    pub fn key_of(&self, finding: &AnomalyFinding) -> AnomalyDeduplicationKey {
        finding.dedup_key(self.width)
    }

    /// Adds one finding to its group, creating the group when needed.
    pub fn insert(&mut self, finding: &AnomalyFinding) -> InsertOutcome {
        let key = self.key_of(finding);
        self.indexed += 1;
        if let Some(&position) = self.positions.get(&key) {
            let group = &mut self.groups[position];
            let findings = group.finding_ids.len();
            group.finding_ids.push(finding.finding_id);
            return InsertOutcome::Merged {
                group: position,
                findings,
            };
        }
        self.positions.insert(key.clone(), self.groups.len());
        self.groups.push(DeduplicationGroup {
            key,
            finding_ids: vec![finding.finding_id],
        });
        InsertOutcome::NewGroup(self.groups.len() - 1)
    }

    /// The groups, in the order they first appeared.
    pub fn groups(&self) -> &[DeduplicationGroup] {
        &self.groups
    }

    pub fn group_at(&self, index: usize) -> Option<&DeduplicationGroup> {
        self.groups.get(index)
    }

    pub fn group_of(&self, key: &AnomalyDeduplicationKey) -> Option<&DeduplicationGroup> {
        self.positions
            .get(key)
            .and_then(|&position| self.groups.get(position))
    }

    pub const fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// How many findings were indexed, which is at least `group_count` and
    /// larger whenever a phenomenon was reported more than once.
    pub const fn len(&self) -> usize {
        self.indexed
    }

    pub const fn is_empty(&self) -> bool {
        self.indexed == 0
    }

    /// The findings of one anomaly type, grouped in index order. §18 reads this
    /// to state what was found without re-walking the finding list.
    pub fn groups_of(&self, anomaly_type: AnomalyType) -> Vec<&DeduplicationGroup> {
        self.groups
            .iter()
            .filter(|group| group.key.anomaly_type == anomaly_type)
            .collect()
    }

    /// The largest number of findings sharing one key, the measure a report
    /// quotes when it says how much repetition backs an anomaly.
    pub fn max_occurrences(&self) -> usize {
        self.groups
            .iter()
            .map(DeduplicationGroup::occurrences)
            .max()
            .unwrap_or(0)
    }

    /// Drops every group. A re-run indexes from scratch, so a stale key never
    /// folds a previous run's finding into the current one.
    pub fn clear(&mut self) {
        self.groups.clear();
        self.positions.clear();
        self.indexed = 0;
    }
}

impl Default for FindingIndex {
    fn default() -> Self {
        Self::with_default_window()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, AnomalyType, Confidence, PacketTimestamp, RuleGroup, RuleHit,
        RuleId, RuleVersion, Severity,
    };

    fn hit(anomaly_type: AnomalyType, number: u64) -> RuleHit {
        RuleHit::new(
            RuleId::new(RuleGroup::Tcp, 3).expect("valid rule id"),
            RuleVersion::INITIAL,
            anomaly_type,
            Severity::Medium,
            AnomalyEntityReference::Packet {
                capture_id: "a.pcap".into(),
                packet_number: number,
            },
            "one segment was retransmitted",
        )
    }

    fn finding(id: u64, anomaly_type: AnomalyType, number: u64) -> AnomalyFinding {
        AnomalyFinding::from_hit(
            FindingId::new(id).expect("valid finding id"),
            hit(anomaly_type, number).confidence(Confidence::new(0.8, Vec::new())),
        )
    }

    #[test]
    fn the_same_phenomenon_on_the_same_object_shares_one_group() {
        let mut index = FindingIndex::with_default_window();
        let first = finding(1, AnomalyType::TcpRetransmission, 7);
        let second = finding(2, AnomalyType::TcpRetransmission, 7);
        assert!(index.insert(&first).is_new());
        let merged = index.insert(&second);
        assert_eq!(
            merged,
            InsertOutcome::Merged {
                group: 0,
                findings: 1
            }
        );
        assert_eq!(index.group_count(), 1);
        assert_eq!(index.len(), 2);
        assert_eq!(index.group_at(0).expect("group").occurrences(), 2);
        assert_eq!(index.max_occurrences(), 2);
    }

    #[test]
    fn a_different_entity_is_never_folded_into_a_neighbour() {
        let mut index = FindingIndex::with_default_window();
        index.insert(&finding(1, AnomalyType::TcpRetransmission, 7));
        index.insert(&finding(2, AnomalyType::TcpRetransmission, 8));
        assert_eq!(
            index.group_count(),
            2,
            "retransmission on two sessions is two phenomena (§15.2)"
        );
    }

    #[test]
    fn a_different_anomaly_type_on_one_object_stays_separate() {
        let mut index = FindingIndex::with_default_window();
        index.insert(&finding(1, AnomalyType::TcpRetransmission, 7));
        index.insert(&finding(2, AnomalyType::TcpDuplicateAck, 7));
        assert_eq!(index.group_count(), 2);
        assert_eq!(
            index
                .groups_of(AnomalyType::TcpRetransmission)
                .iter()
                .map(|group| group.occurrences())
                .sum::<usize>(),
            1
        );
    }

    #[test]
    fn an_unstamped_finding_is_not_merged_into_a_timed_one() {
        // §15.3: without a comparable observation time the index cannot
        // confirm the two findings describe the same event.
        let mut index = FindingIndex::with_default_window();
        let unstamped = finding(1, AnomalyType::TcpRetransmission, 7);
        let mut stamped = finding(2, AnomalyType::TcpRetransmission, 7);
        stamped.detected_at = Some(PacketTimestamp {
            seconds: 3,
            nanoseconds: 0,
        });
        index.insert(&unstamped);
        index.insert(&stamped);
        assert_eq!(index.group_count(), 2);
        assert_eq!(
            index
                .group_of(&index.key_of(&unstamped))
                .expect("group")
                .occurrences(),
            1
        );
    }

    #[test]
    fn groups_are_reported_in_the_order_they_appeared() {
        let mut index = FindingIndex::with_default_window();
        index.insert(&finding(1, AnomalyType::TcpRetransmission, 1));
        index.insert(&finding(2, AnomalyType::TcpReset, 2));
        index.insert(&finding(3, AnomalyType::TcpRetransmission, 1));
        let order: Vec<AnomalyType> = index
            .groups()
            .iter()
            .map(|group| group.key.anomaly_type)
            .collect();
        assert_eq!(
            order,
            vec![AnomalyType::TcpRetransmission, AnomalyType::TcpReset]
        );
        assert_eq!(
            index.groups()[0].finding_ids,
            vec![
                FindingId::new(1).expect("id"),
                FindingId::new(3).expect("id")
            ],
            "insertion order inside a group is kept, so a re-run groups identically"
        );
    }

    #[test]
    fn a_repetition_threshold_distinguishes_a_pattern_from_an_isolated_event() {
        let mut index = FindingIndex::with_default_window();
        index.insert(&finding(1, AnomalyType::TcpDuplicateAck, 4));
        let group = index.group_at(0).expect("group").clone();
        assert!(group.is_repeated(1), "one occurrence meets one occurrence");
        assert!(!group.is_repeated(3), "one occurrence is not three");

        index.insert(&finding(2, AnomalyType::TcpDuplicateAck, 4));
        index.insert(&finding(3, AnomalyType::TcpDuplicateAck, 4));
        let group = index.group_at(0).expect("group").clone();
        assert!(group.is_repeated(3));
    }

    #[test]
    fn clearing_forces_a_rerun_to_group_from_scratch() {
        let mut index = FindingIndex::with_default_window();
        index.insert(&finding(1, AnomalyType::TcpRetransmission, 7));
        index.clear();
        assert!(index.is_empty());
        assert!(index
            .insert(&finding(2, AnomalyType::TcpRetransmission, 7))
            .is_new());
        assert_eq!(index.max_occurrences(), 1);
    }

    #[test]
    fn a_wider_window_merges_observations_a_second_apart() {
        let mut narrow = FindingIndex::new(TimeBucketWidth::seconds(1));
        let mut wide = FindingIndex::new(TimeBucketWidth::seconds(10));
        for index in [&mut narrow, &mut wide].iter_mut() {
            for id in [1_u64, 2] {
                let mut finding = finding(id, AnomalyType::TcpRetransmission, 7);
                finding.detected_at = Some(PacketTimestamp {
                    seconds: id as i64,
                    nanoseconds: 0,
                });
                index.insert(&finding);
            }
        }
        assert_eq!(narrow.group_count(), 2, "one bucket per second");
        assert_eq!(
            wide.group_count(),
            1,
            "both stamps fall in one ten-second window"
        );
    }
}
