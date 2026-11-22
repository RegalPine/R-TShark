//! Relating the anomalies one run reported (PCAP-SD-005 §15.4).
//!
//! A relation is a statement about what the evidence shows: two anomalies that
//! cite the same frame, that affect the same object in one window, or that were
//! observed in a definite order. It is never a proved cause. `PotentiallyCauses`
//! names a hypothesis the diagnosis layer weighs (SD-060), and the temporal
//! kinds only say which observation came first — §15.4's own wording.
//!
//! `CorrelatesWith` is deliberately not issued here. It claims that two
//! phenomena *move together*, which needs a series of runs or a statistical
//! baseline; a single finished capture can show co-occurrence in one window, and
//! that is what `CoOccursWith` says. Claiming more would let ADE's output read as
//! an inference it never made.
//!
//! Relations are pairwise over the reported anomalies, so the count grows with
//! the square of the report. [`MAX_RELATIONS`] bounds the relations stated and
//! §19.1's `max_correlation_candidates` bounds how many anomalies enter the
//! pairing at all; both bounds are reported rather than silently applied
//! (§15.6's "bounded, and stating that it is bounded").
use pcap_domain::{
    Anomaly, AnomalyRelation, AnomalyRelationType, AnomalyType, DetectionResourcePolicy,
    PacketTimestamp,
};

/// How many relations one report states at most, in the run's own order.
pub const MAX_RELATIONS: usize = 256;

/// The gap within which an earlier anomaly may be named a possible cause of a
/// later one. Beyond it the ordering is true but the pairing is noise, so the
/// run states the order alone instead of implying a link (§15.4).
const CAUSAL_GAP_MICROS: i64 = 5_000_000;

/// A hypothesis table, not a proof table. Each pair is a documented mechanism
/// by which the first phenomenon can bring about the second; whether it did in
/// this capture is left to the diagnosis layer.
const POTENTIAL_CAUSES: &[(AnomalyType, AnomalyType)] = &[
    (AnomalyType::TcpZeroWindow, AnomalyType::LowThroughput),
    (AnomalyType::TcpWindowFull, AnomalyType::LowThroughput),
    (AnomalyType::HighRtt, AnomalyType::LowThroughput),
    (
        AnomalyType::TcpRetransmission,
        AnomalyType::HighRetransmissionRate,
    ),
    (AnomalyType::TcpOutOfOrder, AnomalyType::TcpDuplicateAck),
    (
        AnomalyType::TcpDuplicateAck,
        AnomalyType::TcpFastRetransmission,
    ),
    (
        AnomalyType::TcpHandshakeIncomplete,
        AnomalyType::HttpRequestTimeout,
    ),
    (
        AnomalyType::TlsHandshakeIncomplete,
        AnomalyType::HttpRequestTimeout,
    ),
];

/// Every relation the run stated, plus how many it left out at the bound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelatedAnomalies {
    pub relations: Vec<AnomalyRelation>,
    /// Pairs that would have produced a relation beyond [`MAX_RELATIONS`].
    pub omitted: usize,
    /// Anomalies the candidate bound kept out of the pairing entirely (§19.1).
    pub unexamined: usize,
}

impl RelatedAnomalies {
    pub fn len(&self) -> usize {
        self.relations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.relations.is_empty()
    }

    /// The relations one anomaly takes part in, for a report that expands it.
    pub fn involving(&self, anomaly: &pcap_domain::AnomalyId) -> Vec<&AnomalyRelation> {
        self.relations
            .iter()
            .filter(|relation| relation.refers_to(anomaly))
            .collect()
    }

    /// Statements about the bound, so a reader knows whether the relation list
    /// is the whole picture.
    pub fn limitations(&self) -> Vec<String> {
        let mut statements: Vec<String> = Vec::new();
        if self.omitted > 0 {
            statements.push(format!(
                "{} further relations existed beyond the bound of {MAX_RELATIONS} and are not reported",
                self.omitted
            ));
        }
        if self.unexamined > 0 {
            statements.push(format!(
                "{} anomaly(s) sat beyond the correlation candidate bound and were not paired with anything",
                self.unexamined
            ));
        }
        statements
    }
}

/// States the relations between the anomalies of one report.
///
/// The anomalies arrive in aggregation order, which the run fixes
/// deterministically, so the relation list is the same for the same findings
/// (§19.2). At most one relation is issued per pair, the strongest the evidence
/// supports: sharing a frame outranks sharing a window, and a named mechanism
/// outranks a bare ordering.
///
/// `bounds.max_correlation_candidates` caps how many anomalies enter the
/// pairing. The report is ranked most severe first, so the cap sheds the least
/// consequential anomalies' relations and the count is stated, never implied
/// (§19.1, §19.3).
pub fn relate(anomalies: &[Anomaly], bounds: DetectionResourcePolicy) -> RelatedAnomalies {
    let candidates = bounds.max_correlation_candidates.min(anomalies.len());
    let mut relations: Vec<AnomalyRelation> = Vec::new();
    let mut omitted = 0usize;
    for (index, left) in anomalies.iter().take(candidates).enumerate() {
        for right in anomalies
            .iter()
            .skip(index + 1)
            .take(candidates - index - 1)
        {
            let Some(relation) = pair(left, right) else {
                continue;
            };
            if relations.len() < MAX_RELATIONS {
                relations.push(relation);
            } else {
                omitted = omitted.saturating_add(1);
            }
        }
    }
    RelatedAnomalies {
        relations,
        omitted,
        unexamined: anomalies.len().saturating_sub(candidates),
    }
}

/// The strongest relation the evidence of one pair supports, `None` when the
/// two anomalies have nothing in common to say.
fn pair(left: &Anomaly, right: &Anomaly) -> Option<AnomalyRelation> {
    if shares_evidence(left, right) {
        return Some(AnomalyRelation::new(
            left.anomaly_id,
            right.anomaly_id,
            AnomalyRelationType::SharesEvidence,
        ));
    }
    let co_observed = left
        .affected_entities
        .iter()
        .any(|entity| right.affected_entities.contains(entity));
    if co_observed && overlap(left, right).is_some() {
        return Some(AnomalyRelation::new(
            left.anomaly_id,
            right.anomaly_id,
            AnomalyRelationType::CoOccursWith,
        ));
    }
    // Everything below needs an order, so an unstamped anomaly is left out: the
    // run cannot say which observation came first (§17's unknown window).
    let (earlier, later) = ordered(left, right)?;
    if causal(earlier.anomaly_type, later.anomaly_type)
        && gap(earlier.first_observed_at, later.first_observed_at)
            .is_some_and(|gap| gap <= CAUSAL_GAP_MICROS)
    {
        return Some(AnomalyRelation::new(
            earlier.anomaly_id,
            later.anomaly_id,
            AnomalyRelationType::PotentiallyCauses,
        ));
    }
    if co_observed {
        return Some(AnomalyRelation::new(
            earlier.anomaly_id,
            later.anomaly_id,
            AnomalyRelationType::Precedes,
        ));
    }
    None
}

/// Whether the two cite at least one identical piece of evidence.
fn shares_evidence(left: &Anomaly, right: &Anomaly) -> bool {
    left.evidence.iter().any(|id| right.evidence.contains(id))
}

/// The window both anomalies were observed in, `None` when they do not overlap
/// or when either of them never stated a time at all.
fn overlap(left: &Anomaly, right: &Anomaly) -> Option<(PacketTimestamp, PacketTimestamp)> {
    let start = std::cmp::max(left.first_observed_at?, right.first_observed_at?);
    let end = std::cmp::min(left.last_observed_at?, right.last_observed_at?);
    (start <= end).then_some((start, end))
}

/// The pair ordered by first observation, `None` when either side is unstamped
/// or the two stamps are identical — an unobservable order is not a `Precedes`.
fn ordered<'a>(left: &'a Anomaly, right: &'a Anomaly) -> Option<(&'a Anomaly, &'a Anomaly)> {
    match (left.first_observed_at, right.first_observed_at) {
        (Some(a), Some(b)) if a < b => Some((left, right)),
        (Some(a), Some(b)) if a > b => Some((right, left)),
        _ => None,
    }
}

/// Microseconds between two observations, saturating instead of wrapping.
fn gap(from: Option<PacketTimestamp>, to: Option<PacketTimestamp>) -> Option<i64> {
    let (from, to) = match (from, to) {
        (Some(from), Some(to)) => (from, to),
        _ => return None,
    };
    let earlier = from.to_timestamp().as_micros()?;
    let later = to.to_timestamp().as_micros()?;
    Some(later.saturating_sub(earlier).abs())
}

/// Whether the specification's mechanism table names the first type as a
/// possible cause of the second.
fn causal(from: AnomalyType, to: AnomalyType) -> bool {
    POTENTIAL_CAUSES
        .iter()
        .any(|(source, target)| *source == from && *target == to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{AnomalyEntityReference, AnomalyId, Confidence, EvidenceId, Severity};

    fn stamp(seconds: i64) -> Option<PacketTimestamp> {
        Some(PacketTimestamp {
            seconds,
            nanoseconds: 0,
        })
    }

    fn anomaly(
        number: u64,
        anomaly_type: AnomalyType,
        entity: &str,
        at: i64,
        evidence: &[&str],
    ) -> Anomaly {
        let mut anomaly = Anomaly::new(
            AnomalyId::new(number).expect("a non-zero id"),
            anomaly_type,
            Severity::Medium,
            Confidence::new(0.6, Vec::new()),
            stamp(at),
            AnomalyEntityReference::Capture {
                capture_id: entity.into(),
            },
        );
        anomaly.last_observed_at = stamp(at.saturating_add(1));
        anomaly.evidence = evidence
            .iter()
            .map(|id| EvidenceId::new(*id).expect("a citable id"))
            .collect();
        anomaly
    }

    fn flow_entity(number: u64, entity: &str, at: i64) -> Anomaly {
        let mut anomaly = anomaly(
            number,
            AnomalyType::TcpRetransmission,
            entity,
            at,
            &["evd-00001"],
        );
        anomaly.affected_entities = vec![AnomalyEntityReference::Packet {
            capture_id: "a.pcap".into(),
            packet_number: 7,
        }];
        anomaly.evidence = Vec::new();
        anomaly
    }

    #[test]
    fn two_anomalies_citing_one_frame_share_evidence() {
        let left = anomaly(
            1,
            AnomalyType::TcpRetransmission,
            "a.pcap",
            100,
            &["evd-00001"],
        );
        let right = anomaly(2, AnomalyType::TcpReset, "b.pcap", 500, &["evd-00002"]);
        let related = relate(&[left.clone(), right.clone()], policy());
        assert!(related.is_empty(), "different frames are no relation");
        let shared = relate(
            &[
                left.clone(),
                anomaly(2, AnomalyType::TcpReset, "a.pcap", 101, &["evd-00001"]),
            ],
            policy(),
        );
        assert_eq!(shared.len(), 1);
        assert_eq!(
            shared.relations[0].relation_type,
            AnomalyRelationType::SharesEvidence
        );
    }

    #[test]
    fn the_same_object_in_one_window_co_occurs() {
        let left = flow_entity(1, "a.pcap", 100);
        let mut right = flow_entity(2, "a.pcap", 100);
        right.anomaly_type = AnomalyType::TcpOutOfOrder;
        right.category = AnomalyType::TcpOutOfOrder.category();
        let related = relate(&[left, right], policy());
        assert_eq!(related.len(), 1);
        assert_eq!(
            related.relations[0].relation_type,
            AnomalyRelationType::CoOccursWith,
            "overlapping windows on one object co-occur, and co-occurrence outranks a bare order"
        );
    }

    #[test]
    fn a_documented_mechanism_within_the_gap_is_a_hypothesis_not_a_conclusion() {
        let zero_window = anomaly(1, AnomalyType::TcpZeroWindow, "a.pcap", 100, &[]);
        let slow = anomaly(2, AnomalyType::LowThroughput, "b.pcap", 101, &[]);
        let related = relate(&[zero_window, slow], policy());
        assert_eq!(related.len(), 1);
        assert_eq!(
            related.relations[0].relation_type,
            AnomalyRelationType::PotentiallyCauses,
            "a documented mechanism stays a hypothesis about the later observation"
        );
        assert_eq!(related.relations[0].source_anomaly_id.get(), 1);
    }

    #[test]
    fn a_mechanism_too_far_apart_states_only_nothing_at_all() {
        let zero_window = anomaly(1, AnomalyType::TcpZeroWindow, "a.pcap", 100, &[]);
        let slow = anomaly(2, AnomalyType::LowThroughput, "b.pcap", 1_000, &[]);
        // Different objects, so there is no co-occurrence to state either; the
        // gap alone forbids the causal claim (§15.4's boundedness).
        assert!(relate(&[zero_window, slow], policy()).is_empty());
    }

    #[test]
    fn the_causal_relation_points_from_the_earlier_observation() {
        let later_first = anomaly(1, AnomalyType::LowThroughput, "a.pcap", 200, &[]);
        let earlier = anomaly(2, AnomalyType::TcpZeroWindow, "b.pcap", 199, &[]);
        let related = relate(&[later_first.clone(), earlier.clone()], policy());
        assert_eq!(related.len(), 1);
        assert_eq!(related.relations[0].source_anomaly_id, earlier.anomaly_id);
        assert_eq!(
            related.relations[0].target_anomaly_id,
            later_first.anomaly_id
        );
    }

    #[test]
    fn an_unstamped_anomaly_is_given_no_temporal_relation() {
        let mut blind = anomaly(1, AnomalyType::TcpRetransmission, "a.pcap", 100, &[]);
        blind.first_observed_at = None;
        blind.last_observed_at = None;
        blind.evidence = Vec::new();
        blind.affected_entities = vec![AnomalyEntityReference::Capture {
            capture_id: "other".into(),
        }];
        let other = anomaly(2, AnomalyType::LowThroughput, "b.pcap", 100, &[]);
        assert!(relate(&[blind, other], policy()).is_empty());
    }

    #[test]
    fn the_relation_bound_is_stated_rather_than_silent() {
        // Every pair shares the same frame, so all of them are relations and
        // the bound has to be reached and reported.
        let many: Vec<Anomaly> = (0..(MAX_RELATIONS / 2 + 10) as u64)
            .map(|index| {
                anomaly(
                    index + 1,
                    AnomalyType::TcpRetransmission,
                    "a.pcap",
                    100,
                    &["evd-00001"],
                )
            })
            .collect();
        let related = relate(&many, policy());
        assert_eq!(related.len(), MAX_RELATIONS);
        assert!(related.omitted > 0);
        assert!(!related.limitations().is_empty());
    }

    #[test]
    /// §19.1's `max_correlation_candidates` bounds the quadratic walk, and a
    /// run that hits it says how many anomalies it never paired.
    fn the_candidate_bound_leaves_anomalies_unexamined_and_says_so() {
        let many: Vec<Anomaly> = (0..5_u64)
            .map(|index| {
                anomaly(
                    index + 1,
                    AnomalyType::TcpRetransmission,
                    "a.pcap",
                    100,
                    &["evd-00001"],
                )
            })
            .collect();
        let bounds = DetectionResourcePolicy {
            max_correlation_candidates: 2,
            ..DetectionResourcePolicy::default()
        };
        let related = relate(&many, bounds);
        // Two candidates give exactly one pair, whatever the report holds.
        assert_eq!(related.len(), 1);
        assert_eq!(related.omitted, 0);
        assert_eq!(related.unexamined, 3);
        assert!(
            related
                .limitations()
                .iter()
                .any(|statement| statement.contains("candidate bound")),
            "the report states the bound it applied instead of hiding it"
        );
        // With room for all five, the same report pairs every one of them.
        let open = relate(&many, policy());
        assert_eq!(open.len(), 10);
        assert_eq!(open.unexamined, 0);
        assert!(open.limitations().is_empty());
    }

    #[test]
    fn a_run_of_one_anomaly_states_no_relation() {
        let alone = anomaly(1, AnomalyType::TcpReset, "a.pcap", 100, &[]);
        assert!(relate(&[alone], policy()).is_empty());
    }

    /// The bounds a run ships with, so the cases above read as they did before
    /// §19.1 was wired in: wide enough that only the assertions about the
    /// bounds themselves ever touch them.
    fn policy() -> DetectionResourcePolicy {
        DetectionResourcePolicy::default()
    }
}
