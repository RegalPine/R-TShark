//! How two anomalies relate (PCAP-SD-005 §15.4). A relation is a statement
//! about observed co-occurrence or ordering, never a proved cause: the
//! detection layer may say one anomaly `PotentiallyCauses` another, but that
//! stays a hypothesis the diagnosis layer is responsible for weighing, and
//! `ADE` itself draws no root-cause conclusion (SD-060, §15.4).
use super::entity::AnomalyId;
use std::fmt;

/// The relation kinds of PCAP-SD-005 §15.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnomalyRelationType {
    /// Both appear in the same window without an implied order.
    CoOccursWith,
    /// The source was observed before the target.
    Precedes,
    /// The source was observed after the target.
    Follows,
    /// The two move together, for reasons not established here.
    CorrelatesWith,
    /// The source may be a cause of the target: an assumption, not a proof.
    PotentiallyCauses,
    /// The two cite at least one common piece of evidence.
    SharesEvidence,
}

impl AnomalyRelationType {
    pub const ALL: &'static [Self] = &[
        Self::CoOccursWith,
        Self::Precedes,
        Self::Follows,
        Self::CorrelatesWith,
        Self::PotentiallyCauses,
        Self::SharesEvidence,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoOccursWith => "co_occurs_with",
            Self::Precedes => "precedes",
            Self::Follows => "follows",
            Self::CorrelatesWith => "correlates_with",
            Self::PotentiallyCauses => "potentially_causes",
            Self::SharesEvidence => "shares_evidence",
        }
    }

    /// Only `PotentiallyCauses` and the temporal kinds assert an ordering; the
    /// rest are symmetric statements about the pair (§15.4).
    pub const fn is_directional(self) -> bool {
        matches!(
            self,
            Self::Precedes | Self::Follows | Self::PotentiallyCauses
        )
    }

    /// The opposite of a directional relation, `None` for the symmetric kinds.
    pub const fn inverse(self) -> Option<Self> {
        match self {
            Self::Precedes => Some(Self::Follows),
            Self::Follows => Some(Self::Precedes),
            // A cause read the other way is only a correlation, never a claim
            // that the effect causes the cause.
            Self::PotentiallyCauses => Some(Self::CorrelatesWith),
            _ => None,
        }
    }
}

impl fmt::Display for AnomalyRelationType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An ordered pair of anomalies joined by a relation (§15.4). For a symmetric
/// kind the direction carries no meaning; for a directional one `source` is the
/// earlier or causal side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalyRelation {
    pub source_anomaly_id: AnomalyId,
    pub target_anomaly_id: AnomalyId,
    pub relation_type: AnomalyRelationType,
}

impl AnomalyRelation {
    pub const fn new(
        source_anomaly_id: AnomalyId,
        target_anomaly_id: AnomalyId,
        relation_type: AnomalyRelationType,
    ) -> Self {
        Self {
            source_anomaly_id,
            target_anomaly_id,
            relation_type,
        }
    }

    pub fn refers_to(&self, anomaly_id: &AnomalyId) -> bool {
        self.source_anomaly_id == *anomaly_id || self.target_anomaly_id == *anomaly_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u64) -> AnomalyId {
        AnomalyId::new(value).expect("non-zero anomaly id")
    }

    #[test]
    fn directional_kinds_have_inverses_and_symmetric_ones_do_not() {
        assert_eq!(
            AnomalyRelationType::Precedes.inverse(),
            Some(AnomalyRelationType::Follows)
        );
        assert_eq!(
            AnomalyRelationType::Follows.inverse(),
            Some(AnomalyRelationType::Precedes)
        );
        assert_eq!(
            AnomalyRelationType::PotentiallyCauses.inverse(),
            Some(AnomalyRelationType::CorrelatesWith),
            "a cause reversed is only a correlation"
        );
        for kind in [
            AnomalyRelationType::CoOccursWith,
            AnomalyRelationType::CorrelatesWith,
            AnomalyRelationType::SharesEvidence,
        ] {
            assert_eq!(kind.inverse(), None, "{kind} is symmetric");
            assert!(!kind.is_directional());
        }
    }

    #[test]
    fn a_relation_mentions_both_endpoints() {
        let relation = AnomalyRelation::new(id(1), id(2), AnomalyRelationType::Precedes);
        assert!(relation.refers_to(&id(1)));
        assert!(relation.refers_to(&id(2)));
        assert!(!relation.refers_to(&id(3)));
        assert_eq!(relation.relation_type.as_str(), "precedes");
    }
}
