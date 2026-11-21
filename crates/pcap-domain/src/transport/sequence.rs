//! TCP sequence space (PCAP-SD-003 §8, PCAP-PLAN-001 R-01).
//!
//! Sequence numbers live in a ring of 2^32: every comparison has to be made in
//! that ring, never on the integers the engine printed. The helpers here unfold
//! the ring into a monotonic 64 bit position so that retransmission, gap and
//! acknowledgement reasoning can be stated as plain arithmetic, and they keep
//! the two honest limits the specification demands: a capture that starts after
//! the handshake has no known initial sequence number, so only deltas are
//! meaningful, and an interval set that has to stay bounded, so coverage above
//! its limit is reported as an observation limit instead of a conclusion.

/// Half of the sequence ring. Two numbers further apart than this are compared
/// as if the ring had wrapped between them (RFC 1982 serial arithmetic).
pub const HALF_RING: u32 = 1 << 31;

/// True when `a` precedes `b` in the wrapping sequence ring.
pub const fn seq_lt(a: u32, b: u32) -> bool {
    a != b && (a.wrapping_sub(b) as i32) < 0
}

/// True when `a` precedes or equals `b`.
pub const fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// True when `a` follows `b`.
pub const fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}

/// True when `a` follows or equals `b`.
pub const fn seq_ge(a: u32, b: u32) -> bool {
    seq_le(b, a)
}

/// Signed distance from `from` to `to` in the ring, widened so the caller
/// cannot overflow it into the opposite sign.
pub const fn seq_delta(from: u32, to: u32) -> i64 {
    to.wrapping_sub(from) as i32 as i64
}

/// Unfolds one direction's raw sequence numbers into a monotonic position.
///
/// The first number observed becomes position zero. When the ring wraps, the
/// step between two consecutive observations is taken as the shortest signed
/// distance, which keeps a long stream counting up instead of jumping back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequenceAnchor {
    /// Raw number the positions are relative to, absent before the first sight.
    base: Option<u32>,
    /// Raw number last unfolded, the reference of the next step.
    last: Option<u32>,
    /// Unfolded position of `last`.
    position: u64,
    /// True while the first number seen is not the initial sequence number, so
    /// positions are relative to the capture, not to the connection (§8.2).
    initial_unknown: bool,
    /// Segments unfolded below position zero: their numbers precede the anchor.
    below_anchor: u64,
}

impl SequenceAnchor {
    pub const fn new() -> Self {
        Self {
            base: None,
            last: None,
            position: 0,
            initial_unknown: true,
            below_anchor: 0,
        }
    }

    /// Unfolds `raw` and remembers it as the newest position seen.
    pub fn observe(&mut self, raw: u32) -> u64 {
        let position = match self.last {
            None => {
                self.base = Some(raw);
                self.initial_unknown = true;
                0
            }
            Some(last) => {
                let step = seq_delta(last, raw);
                self.position as i64 + step
            }
        };
        self.last = Some(raw);
        if position < 0 {
            // A number below the anchor is a real observation, not a negative
            // offset: it is clamped and counted so no arithmetic hides it.
            self.below_anchor = self.below_anchor.saturating_add(1);
            self.position = 0;
        } else {
            self.position = position as u64;
        }
        self.position
    }

    /// Unfolds `raw` without adopting it, for the acknowledgement side of a
    /// segment that belongs to the peer.
    pub const fn relative(&self, raw: u32) -> Option<u64> {
        match self.last {
            None => None,
            Some(last) => {
                let position = self.position as i64 + seq_delta(last, raw);
                if position < 0 {
                    Some(0)
                } else {
                    Some(position as u64)
                }
            }
        }
    }

    /// A SYN carries the real initial sequence number, so positions measured
    /// from it are relative to the connection rather than to the capture. The
    /// first SYN of a side re-anchors; a repeated SYN only moves the ring
    /// forward, because re-anchoring would rewrite every position after it.
    pub fn anchor_syn(&mut self, raw: u32) {
        if self.base.is_some() && self.initial_unknown {
            // The capture had anchored on data; the SYN is the better anchor.
            self.base = Some(raw);
            self.last = Some(raw);
            self.position = 0;
        } else {
            self.observe(raw);
            if self.base.is_none() {
                self.base = Some(raw);
                self.last = Some(raw);
                self.position = 0;
            }
        }
        self.initial_unknown = false;
    }

    /// True once at least one sequence number has been unfolded.
    pub const fn anchored(&self) -> bool {
        self.base.is_some()
    }

    /// True when the connection's own ISN was never observed.
    pub const fn initial_sequence_unknown(&self) -> bool {
        self.base.is_none() || self.initial_unknown
    }

    pub const fn base(&self) -> Option<u32> {
        self.base
    }

    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Number of segments whose sequence precedes the capture anchor.
    pub const fn below_anchor(&self) -> u64 {
        self.below_anchor
    }
}

impl Default for SequenceAnchor {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a payload segment sat against what this direction has already seen.
///
/// `new_bytes` is the portion never seen before; `seen_bytes` is the portion
/// that repeats earlier sequence space, which is what a retransmission is made
/// of (PCAP-SD-003 §9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    pub new_bytes: u64,
    pub seen_bytes: u64,
    /// True when the segment reaches sequence space beyond the highest byte
    /// observed so far.
    pub beyond_edge: bool,
}

impl Placement {
    /// A segment whose every byte was already observed repeats earlier data.
    pub const fn is_retransmission(&self) -> bool {
        let total = self.new_bytes + self.seen_bytes;
        total > 0 && self.new_bytes == 0
    }

    pub const fn total(&self) -> u64 {
        self.new_bytes + self.seen_bytes
    }
}

/// Half-open interval of sequence positions, `[start, end)`.
pub type Interval = (u64, u64);

/// Bounded set of observed payload intervals.
///
/// The set is kept sorted and merged, so the number of stored intervals grows
/// with the number of holes in the stream rather than with the number of
/// packets. Above the limit the oldest holes are dropped and counted, because a
/// stream with more holes than the limit is reported as partially observed
/// instead of being remembered forever (§8.4, M1 bounded memory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadRanges {
    intervals: Vec<Interval>,
    right_edge: u64,
    /// Cumulative payload positions ever observed, never reduced by an
    /// acknowledgement.
    observed_bytes: u64,
    limit: usize,
    /// Holes discarded because the set was full: an observation limit, measured.
    dropped_intervals: u64,
    /// Payload bytes acknowledged and therefore removed from the set.
    acknowledged_bytes: u64,
}

/// The interval capacity a tracker is created with.
pub const DEFAULT_RANGE_LIMIT: usize = 256;

impl PayloadRanges {
    pub const fn new() -> Self {
        Self {
            intervals: Vec::new(),
            right_edge: 0,
            observed_bytes: 0,
            limit: DEFAULT_RANGE_LIMIT,
            dropped_intervals: 0,
            acknowledged_bytes: 0,
        }
    }

    pub fn with_limit(limit: usize) -> Self {
        Self {
            intervals: Vec::new(),
            right_edge: 0,
            observed_bytes: 0,
            limit: limit.max(1),
            dropped_intervals: 0,
            acknowledged_bytes: 0,
        }
    }

    /// Highest sequence position reached by any observed payload.
    pub const fn right_edge(&self) -> u64 {
        self.right_edge
    }

    pub const fn acknowledged_bytes(&self) -> u64 {
        self.acknowledged_bytes
    }

    pub const fn dropped_intervals(&self) -> u64 {
        self.dropped_intervals
    }

    /// Bytes below the right edge that were never observed: the hole a late
    /// segment still has to fill.
    ///
    /// This reads the cumulative observed total, not the stored intervals, so
    /// acknowledging data cannot make a filled hole look open again.
    pub fn uncovered_bytes(&self) -> u64 {
        self.right_edge.saturating_sub(self.observed_bytes)
    }

    /// Discontinuities below the right edge, counted from the stored intervals.
    pub fn gap_count(&self) -> usize {
        self.intervals.len().saturating_sub(1)
    }

    /// Records `[start, end)` and reports how much of it is new data.
    pub fn observe(&mut self, start: u64, end: u64) -> Placement {
        if end <= start {
            return Placement::default();
        }
        let seen = self.covered_within(start, end);
        let span = end - start;
        let beyond_edge = end > self.right_edge;
        self.right_edge = self.right_edge.max(end);
        let new_bytes = span.saturating_sub(seen);
        self.observed_bytes = self.observed_bytes.saturating_add(new_bytes);
        self.insert(start, end);
        Placement {
            new_bytes,
            // A repeat can never cover more than the segment itself carries.
            seen_bytes: seen.min(span),
            beyond_edge,
        }
    }

    /// Drops everything the peer has acknowledged.
    ///
    /// Only the stored intervals shrink: a byte that was observed stays
    /// observed, so `uncovered_bytes` keeps its meaning after an
    /// acknowledgement. Data below the acknowledgement is forgotten from the
    /// set, which is what keeps the set bounded: a repeat of already
    /// acknowledged data reads as new data instead.
    pub fn acknowledge(&mut self, ack: u64) {
        if ack == 0 {
            return;
        }
        let mut removed = 0u64;
        for (start, end) in &mut self.intervals {
            if *end <= ack {
                removed = removed.saturating_add(*end - *start);
                *start = *end;
            } else if *start < ack {
                removed = removed.saturating_add(ack - *start);
                *start = ack;
            }
        }
        self.intervals.retain(|(start, end)| end > start);
        self.acknowledged_bytes = self.acknowledged_bytes.saturating_add(removed);
    }

    /// Bytes of `[start, end)` already inside a stored interval.
    fn covered_within(&self, start: u64, end: u64) -> u64 {
        self.intervals
            .iter()
            .filter_map(|(from, to)| {
                let lo = start.max(*from);
                let hi = end.min(*to);
                (hi > lo).then_some(hi.saturating_sub(lo))
            })
            .sum()
    }

    fn insert(&mut self, start: u64, end: u64) {
        let position = self
            .intervals
            .binary_search_by(|(from, _)| from.cmp(&start))
            .unwrap_or_else(|found| found);
        self.intervals.insert(position, (start, end));
        self.merge_at(position);
        self.merge_at(position.saturating_sub(1));
        while self.intervals.len() > self.limit {
            // The holes furthest from the right edge are the least likely to be
            // filled next, so they are the ones an observation gives up on.
            let index = self.furthest_from_edge();
            self.intervals.remove(index);
            self.dropped_intervals = self.dropped_intervals.saturating_add(1);
        }
    }

    fn merge_at(&mut self, index: usize) {
        if index + 1 >= self.intervals.len() {
            return;
        }
        let (start, end) = self.intervals[index];
        let (next_start, next_end) = self.intervals[index + 1];
        if next_start <= end {
            self.intervals[index] = (start, end.max(next_end));
            self.intervals.remove(index + 1);
        }
    }

    fn furthest_from_edge(&self) -> usize {
        let edge = self.right_edge;
        self.intervals
            .iter()
            .enumerate()
            .min_by_key(|(_, (start, _))| edge.saturating_sub(*start))
            .map(|(index, _)| index)
            .unwrap_or(0)
    }
}

impl Default for PayloadRanges {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparisons_wrap_at_the_ring_boundary() {
        // R-01: the numbers just below and just above the 32 bit boundary.
        let before = 0xFFFF_FFF8u32;
        let after = 0x0000_0004u32;
        assert!(
            seq_lt(before, after),
            "the ring continues, it does not reset"
        );
        assert!(seq_gt(after, before));
        assert!(!seq_lt(after, before));
        assert!(seq_le(before, before));
        assert!(seq_ge(before, before));
        assert!(!seq_gt(before, before));
        assert_eq!(seq_delta(before, after), 12);
        assert_eq!(seq_delta(after, before), -12);
    }

    #[test]
    fn the_half_range_rule_decides_distant_numbers() {
        let a = 0u32;
        let b = HALF_RING - 1;
        assert!(seq_lt(a, b), "a distance below half the ring is forward");
        let c = HALF_RING + 1;
        assert!(
            seq_gt(a, c),
            "a distance above half the ring reads backwards"
        );
    }

    #[test]
    fn unfolding_keeps_counting_up_across_the_wrap() {
        let mut anchor = SequenceAnchor::new();
        assert_eq!(anchor.observe(0xFFFF_FFF0), 0);
        assert_eq!(anchor.observe(0xFFFF_FFFA), 10);
        assert_eq!(
            anchor.observe(0x0000_0006),
            22,
            "the wrap adds, it does not reset"
        );
        assert_eq!(
            anchor.observe(0x0000_0002),
            18,
            "an out of order segment sits lower"
        );
        assert_eq!(anchor.observe(0x0000_0040), 80);
        assert_eq!(anchor.position(), 80);
        assert!(anchor.anchored());
    }

    #[test]
    fn a_capture_that_starts_mid_stream_knows_only_deltas() {
        let mut anchor = SequenceAnchor::new();
        anchor.observe(1_000);
        assert!(
            anchor.initial_sequence_unknown(),
            "without the SYN the anchor is relative to the capture"
        );
        assert_eq!(anchor.relative(1_040), Some(40));
        assert_eq!(
            anchor.relative(960),
            Some(0),
            "below the anchor clamps to zero"
        );
        assert_eq!(anchor.observe(900), 0);
        assert_eq!(
            anchor.below_anchor(),
            1,
            "the clamp is reported, not hidden"
        );
        anchor.anchor_syn(500);
        assert!(
            !anchor.initial_sequence_unknown(),
            "a SYN hands over the connection's own initial number"
        );
        assert_eq!(anchor.base(), Some(500));
    }

    #[test]
    fn an_unanchored_direction_relative_to_nothing() {
        let anchor = SequenceAnchor::new();
        assert!(!anchor.anchored());
        assert!(anchor.initial_sequence_unknown());
        assert_eq!(anchor.relative(10), None);
    }

    #[test]
    fn fresh_payload_extends_the_edge() {
        let mut ranges = PayloadRanges::new();
        assert_eq!(
            ranges.observe(0, 10),
            Placement {
                new_bytes: 10,
                seen_bytes: 0,
                beyond_edge: true
            }
        );
        assert_eq!(ranges.observe(10, 20).new_bytes, 10);
        assert_eq!(ranges.right_edge(), 20);
        assert_eq!(ranges.uncovered_bytes(), 0);
        assert_eq!(ranges.gap_count(), 0, "one contiguous run is not a gap");
    }

    #[test]
    fn a_repeat_of_seen_bytes_is_a_retransmission() {
        let mut ranges = PayloadRanges::new();
        ranges.observe(0, 100);
        let repeat = ranges.observe(20, 60);
        assert_eq!(repeat.seen_bytes, 40);
        assert_eq!(repeat.new_bytes, 0);
        assert!(repeat.is_retransmission());
        assert!(!repeat.beyond_edge);

        let partially_new = ranges.observe(90, 120);
        assert_eq!(
            partially_new,
            Placement {
                new_bytes: 20,
                seen_bytes: 10,
                beyond_edge: true
            }
        );
        assert!(!partially_new.is_retransmission());
    }

    #[test]
    fn out_of_order_segments_leave_a_measured_hole() {
        let mut ranges = PayloadRanges::new();
        ranges.observe(0, 100);
        let ahead = ranges.observe(150, 200);
        assert!(ahead.beyond_edge);
        assert_eq!(
            ranges.uncovered_bytes(),
            50,
            "the skipped middle is missing"
        );
        assert_eq!(ranges.gap_count(), 1);
        // The late segment that fills it removes the hole again.
        let late = ranges.observe(100, 150);
        assert_eq!(late.new_bytes, 50);
        assert_eq!(ranges.uncovered_bytes(), 0);
        assert_eq!(ranges.gap_count(), 0, "the run merged back together");
    }

    #[test]
    fn acknowledging_drops_covered_data_and_counts_it() {
        let mut ranges = PayloadRanges::new();
        ranges.observe(0, 100);
        ranges.observe(100, 200);
        ranges.acknowledge(150);
        assert_eq!(ranges.acknowledged_bytes(), 150);
        assert_eq!(ranges.right_edge(), 200, "the edge is a measured fact");
        ranges.acknowledge(200);
        assert_eq!(ranges.acknowledged_bytes(), 200);
        assert!(
            ranges.intervals.is_empty(),
            "everything observed is now acknowledged"
        );
    }

    #[test]
    fn a_full_interval_set_gives_up_older_holes_instead_of_growing() {
        let mut ranges = PayloadRanges::with_limit(4);
        ranges.observe(0, 10);
        for index in 1..20 {
            // Disjoint segments far apart force the set above its limit.
            ranges.observe(index * 100, index * 100 + 10);
        }
        assert!(
            ranges.intervals.len() <= 4,
            "the stored state never exceeds the limit: {}",
            ranges.intervals.len()
        );
        assert!(
            ranges.dropped_intervals() > 0,
            "the discarded holes are reported as an observation limit"
        );
    }

    #[test]
    fn an_empty_segment_places_nothing() {
        let mut ranges = PayloadRanges::new();
        assert_eq!(ranges.observe(50, 50), Placement::default());
        assert_eq!(ranges.observe(50, 40), Placement::default());
        assert_eq!(ranges.right_edge(), 0);
    }

    #[test]
    fn touching_intervals_merge_without_leaving_a_fake_gap() {
        let mut ranges = PayloadRanges::new();
        ranges.observe(50, 100);
        ranges.observe(0, 50);
        assert_eq!(ranges.gap_count(), 0);
        assert_eq!(ranges.uncovered_bytes(), 0);
        assert_eq!(ranges.observe(0, 100).new_bytes, 0);
    }
}
