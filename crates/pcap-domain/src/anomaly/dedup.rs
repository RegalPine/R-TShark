//! The deduplication identity of a detection result (PCAP-SD-005 §15.2). One
//! anomaly can be found by several rules — a data retransmission, a high
//! retransmission rate and a degraded-flow observation may all describe the
//! same underlying behaviour (§15.1) — so findings are grouped by *what* was
//! seen, *on which object* and *in which time window* rather than by which
//! rule said so.
//!
//! §15.2 asks for a type-safe entity identifier instead of an arbitrary
//! string, so the key holds the [`AnomalyEntityReference`] itself: it already
//! carries the typed ids of flow, session, exchange, packet and capture, and
//! its `Eq`/`Hash` come from those, not from a rendering.

/// The width of one aggregation window, in whole seconds. Findings whose
/// observation stamps fall in the same bucket are candidates for the same
/// anomaly; the bucket is a coarse device, and the aggregation strategy of
/// §15.3 still decides whether they merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimeBucketWidth(u64);

impl TimeBucketWidth {
    /// The MVP default: one bucket per second, fine enough that a retransmission
    /// burst stays together and coarse enough not to split one event across
    /// neighbouring timestamps.
    pub const DEFAULT_SECONDS: u64 = 1;

    pub const fn seconds(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    /// The bucket a timestamp falls in, `None` when the width is zero (an
    /// unusable window never silently buckets everything together).
    pub const fn bucket_of(self, seconds: i64) -> Option<TimeBucket> {
        if self.0 == 0 {
            return None;
        }
        // Floor division towards negative infinity keeps pre-epoch captures on
        // the same ladder as post-epoch ones.
        let width = self.0 as i64;
        let bucket = if seconds >= 0 {
            seconds / width
        } else {
            (seconds + 1) / width - 1
        };
        Some(TimeBucket(bucket))
    }
}

impl Default for TimeBucketWidth {
    fn default() -> Self {
        Self(Self::DEFAULT_SECONDS)
    }
}

/// One aggregation window, identified by its ordinal from the epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimeBucket(pub i64);

impl TimeBucket {
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl std::fmt::Display for TimeBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bucket {}", self.0)
    }
}

/// The identity a finding is deduplicated and aggregated under
/// (PCAP-SD-005 §15.2), stated with the typed entity reference §15.2 asks for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AnomalyDeduplicationKey {
    pub anomaly_type: super::category::AnomalyType,
    pub entity: super::entity::AnomalyEntityReference,
    /// `None` when the finding carries no usable observation stamp. §15.3's
    /// "cannot confirm whether it is the same event" case then keeps the
    /// finding separate rather than merging it into an unknown window.
    pub time_bucket: Option<TimeBucket>,
}

impl AnomalyDeduplicationKey {
    pub fn new(
        anomaly_type: super::category::AnomalyType,
        entity: super::entity::AnomalyEntityReference,
        time_bucket: Option<TimeBucket>,
    ) -> Self {
        Self {
            anomaly_type,
            entity,
            time_bucket,
        }
    }

    /// The key for a result observed at `at`, bucketed by `width`.
    pub fn bucketed(
        anomaly_type: super::category::AnomalyType,
        entity: super::entity::AnomalyEntityReference,
        at: Option<crate::packet::observation::PacketTimestamp>,
        width: TimeBucketWidth,
    ) -> Self {
        let time_bucket = at.and_then(|at| width.bucket_of(at.seconds));
        Self::new(anomaly_type, entity, time_bucket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::category::AnomalyType;
    use crate::anomaly::entity::AnomalyEntityReference;
    use crate::packet::observation::PacketTimestamp;

    fn entity() -> AnomalyEntityReference {
        AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        }
    }

    fn stamp(seconds: i64) -> PacketTimestamp {
        PacketTimestamp {
            seconds,
            nanoseconds: 500_000_000,
        }
    }

    #[test]
    fn a_bucket_follows_the_whole_second_of_the_stamp() {
        let width = TimeBucketWidth::seconds(1);
        assert_eq!(width.bucket_of(7), Some(TimeBucket(7)));
        assert_eq!(width.bucket_of(8), Some(TimeBucket(8)));
        // Nanoseconds do not move a one-second bucket.
        let key = AnomalyDeduplicationKey::bucketed(
            AnomalyType::TcpRetransmission,
            entity(),
            Some(stamp(7)),
            width,
        );
        assert_eq!(key.time_bucket, Some(TimeBucket(7)));
    }

    #[test]
    fn a_wider_window_folds_neighbouring_seconds_together() {
        let width = TimeBucketWidth::seconds(10);
        assert_eq!(width.bucket_of(7), Some(TimeBucket(0)));
        assert_eq!(width.bucket_of(19), Some(TimeBucket(1)));
        assert_eq!(width.bucket_of(21), Some(TimeBucket(2)));
    }

    #[test]
    fn pre_epoch_stamps_bucket_on_the_same_ladder() {
        let width = TimeBucketWidth::seconds(10);
        assert_eq!(width.bucket_of(-1), Some(TimeBucket(-1)));
        assert_eq!(width.bucket_of(-10), Some(TimeBucket(-1)));
        assert_eq!(width.bucket_of(-11), Some(TimeBucket(-2)));
    }

    #[test]
    fn an_unusable_window_yields_no_bucket_rather_than_one_big_bundle() {
        assert_eq!(TimeBucketWidth::seconds(0).bucket_of(5), None);
        let key = AnomalyDeduplicationKey::bucketed(
            AnomalyType::DnsTimeout,
            entity(),
            Some(stamp(3)),
            TimeBucketWidth::seconds(0),
        );
        assert_eq!(key.time_bucket, None);
    }

    #[test]
    fn an_unstamped_result_stays_separate_from_timed_ones() {
        let width = TimeBucketWidth::default();
        let untimeed =
            AnomalyDeduplicationKey::bucketed(AnomalyType::TcpReset, entity(), None, width);
        let timed = AnomalyDeduplicationKey::bucketed(
            AnomalyType::TcpReset,
            entity(),
            Some(stamp(4)),
            width,
        );
        assert_ne!(untimeed, timed, "no stamp is not the same as a bucket");
        assert_eq!(untimeed.time_bucket, None);
    }

    #[test]
    fn keys_are_equal_only_for_the_same_type_object_and_window() {
        let width = TimeBucketWidth::seconds(1);
        let base = AnomalyDeduplicationKey::bucketed(
            AnomalyType::TcpRetransmission,
            entity(),
            Some(stamp(2)),
            width,
        );
        let same = base.clone();
        assert_eq!(base, same);

        let other_type = AnomalyDeduplicationKey::bucketed(
            AnomalyType::TcpFastRetransmission,
            entity(),
            Some(stamp(2)),
            width,
        );
        assert_ne!(base, other_type);

        let other_entity = AnomalyDeduplicationKey::bucketed(
            AnomalyType::TcpRetransmission,
            AnomalyEntityReference::Capture {
                capture_id: "b.pcap".into(),
            },
            Some(stamp(2)),
            width,
        );
        assert_ne!(base, other_entity);

        let other_bucket = AnomalyDeduplicationKey::bucketed(
            AnomalyType::TcpRetransmission,
            entity(),
            Some(stamp(3)),
            width,
        );
        assert_ne!(base, other_bucket);

        // Usable as a map key, which is exactly what the finding index needs.
        let mut seen = std::collections::HashSet::new();
        for key in [base.clone(), same, other_type, other_entity, other_bucket] {
            seen.insert(key);
        }
        assert_eq!(seen.len(), 4, "the duplicate collapses, the rest stay");
    }
}
