//! Acknowledgement behaviour, including the duplicate acknowledgement run that
//! later phases read as the fast retransmit trigger (PCAP-SD-003 §10.1).
//!
//! A duplicate acknowledgement is a counted fact: the same acknowledgement
//! number, an empty segment, and no new data from the peer. Nothing here states
//! that a retransmission *should* have followed; that inference belongs to the
//! rules phase (§2 of the same document).

/// Repeats of one acknowledgement that mark a conventional fast retransmit
/// point. Reported as a measured threshold, never as a verdict.
pub const DUPLICATE_ACK_THRESHOLD: u64 = 3;

/// One acknowledgement as observed from the acknowledging direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcknowledgementObservation {
    pub packet_number: u64,
    /// Raw acknowledgement number, absent when the frame was truncated.
    pub acknowledgement: Option<u32>,
    /// Payload this segment itself carries; a duplicate acknowledgement is
    /// never a data segment.
    pub payload_bytes: u64,
    /// Payload the peer has sent and not yet had acknowledged.
    pub outstanding_bytes: u64,
    /// Highest sequence position the peer has reached: an acknowledgement that
    /// repeats while this number also repeats is the one worth counting.
    pub peer_right_edge: u64,
}

/// What one observation added to the acknowledgement picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckFact {
    /// The acknowledgement repeated. `consecutive` counts the repeats, so the
    /// first duplicate is one and the conventional trigger is three.
    Duplicate {
        packet_number: u64,
        acknowledgement: u32,
        consecutive: u64,
    },
    /// A run of duplicates ended, either because the peer advanced or because
    /// the acknowledging side moved on. `packet_number` is absent when the run
    /// closed with the end of the observation instead of with a segment.
    RunEnded {
        packet_number: Option<u64>,
        acknowledgement: u32,
        duplicates: u64,
        reached_threshold: bool,
    },
}

/// Counts duplicate acknowledgements for one direction pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcknowledgementTracker {
    last_acknowledgement: Option<u32>,
    last_peer_edge: Option<u64>,
    duplicates: u64,
    duplicates_total: u64,
    runs: u64,
    threshold_runs: u64,
    acknowledged_bytes: u64,
    /// Acknowledgements that could not be classified because the header was
    /// truncated: counted, never assumed to be duplicates.
    unobservable: u64,
}

impl AcknowledgementTracker {
    pub const fn new() -> Self {
        Self {
            last_acknowledgement: None,
            last_peer_edge: None,
            duplicates: 0,
            duplicates_total: 0,
            runs: 0,
            threshold_runs: 0,
            acknowledged_bytes: 0,
            unobservable: 0,
        }
    }

    /// Folds one observation in and reports the facts it produced.
    pub fn observe(&mut self, observation: AcknowledgementObservation) -> Vec<AckFact> {
        let Some(acknowledgement) = observation.acknowledgement else {
            if observation.payload_bytes == 0 {
                self.unobservable = self.unobservable.saturating_add(1);
            }
            return Vec::new();
        };
        let mut facts = Vec::new();
        let previous = self.last_acknowledgement.replace(acknowledgement);
        let edge_repeated = self.last_peer_edge == Some(observation.peer_right_edge);
        self.last_peer_edge = Some(observation.peer_right_edge);

        let is_duplicate = previous == Some(acknowledgement)
            && observation.payload_bytes == 0
            && observation.outstanding_bytes > 0
            && edge_repeated;

        if is_duplicate {
            self.duplicates = self.duplicates.saturating_add(1);
            self.duplicates_total = self.duplicates_total.saturating_add(1);
            facts.push(AckFact::Duplicate {
                packet_number: observation.packet_number,
                acknowledgement,
                consecutive: self.duplicates,
            });
            return facts;
        }

        if self.duplicates > 0 {
            // Either the acknowledgement moved or data appeared: in both cases
            // the run that was open is over and its size is now known.
            let reached = self.duplicates >= DUPLICATE_ACK_THRESHOLD;
            self.runs = self.runs.saturating_add(1);
            if reached {
                self.threshold_runs = self.threshold_runs.saturating_add(1);
            }
            facts.push(AckFact::RunEnded {
                packet_number: Some(observation.packet_number),
                acknowledgement: previous.unwrap_or(acknowledgement),
                duplicates: self.duplicates,
                reached_threshold: reached,
            });
            self.duplicates = 0;
        }
        facts
    }

    /// Closes a run that the observation never saw end. The count stays; only
    /// the closing segment is unknown, and that absence is reported as such.
    pub fn finish(&mut self) -> Vec<AckFact> {
        if self.duplicates == 0 {
            return Vec::new();
        }
        let duplicates = self.duplicates;
        let reached = duplicates >= DUPLICATE_ACK_THRESHOLD;
        self.runs = self.runs.saturating_add(1);
        if reached {
            self.threshold_runs = self.threshold_runs.saturating_add(1);
        }
        let acknowledgement = self.last_acknowledgement.unwrap_or(0);
        self.duplicates = 0;
        vec![AckFact::RunEnded {
            packet_number: None,
            acknowledgement,
            duplicates,
            reached_threshold: reached,
        }]
    }

    /// Repeats inside the run that is open right now; zero once the run ended.
    pub const fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Repeats counted over the whole observation.
    pub const fn duplicates_total(&self) -> u64 {
        self.duplicates_total
    }

    /// Runs observed so far, open ones excluded until they are closed.
    pub const fn runs(&self) -> u64 {
        self.runs
    }

    /// Runs that reached the conventional fast retransmit threshold.
    pub const fn threshold_runs(&self) -> u64 {
        self.threshold_runs
    }

    /// Acknowledgements whose header carried no number to classify.
    pub const fn unobservable(&self) -> u64 {
        self.unobservable
    }

    /// Bytes the peer reported as acknowledged, in unfolded sequence space.
    pub fn note_acknowledged_bytes(&mut self, bytes: u64) {
        self.acknowledged_bytes = self.acknowledged_bytes.saturating_add(bytes);
    }

    pub const fn acknowledged_bytes(&self) -> u64 {
        self.acknowledged_bytes
    }
}

impl Default for AcknowledgementTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(
        packet_number: u64,
        acknowledgement: Option<u32>,
        payload_bytes: u64,
        outstanding_bytes: u64,
        peer_right_edge: u64,
    ) -> AcknowledgementObservation {
        AcknowledgementObservation {
            packet_number,
            acknowledgement,
            payload_bytes,
            outstanding_bytes,
            peer_right_edge,
        }
    }

    #[test]
    fn three_repeats_are_a_run_at_the_threshold() {
        let mut tracker = AcknowledgementTracker::new();
        // The first acknowledgement of data the peer has sent is not a repeat.
        assert!(tracker
            .observe(observation(1, Some(1_000), 0, 500, 1_500))
            .is_empty());
        let first = tracker.observe(observation(2, Some(1_000), 0, 500, 1_500));
        assert_eq!(
            first,
            vec![AckFact::Duplicate {
                packet_number: 2,
                acknowledgement: 1_000,
                consecutive: 1
            }]
        );
        assert_eq!(
            tracker
                .observe(observation(3, Some(1_000), 0, 500, 1_500))
                .len(),
            1
        );
        let ending = tracker.observe(observation(4, Some(1_000), 0, 500, 1_500));
        let AckFact::Duplicate {
            consecutive: third, ..
        } = ending[0]
        else {
            panic!("the third repeat is still a duplicate: {ending:?}");
        };
        assert_eq!(third, 3);
        assert_eq!(tracker.duplicates(), 3, "the run is still open");
        assert_eq!(tracker.duplicates_total(), 3);

        let facts = tracker.observe(observation(5, Some(1_500), 0, 0, 1_500));
        assert_eq!(
            facts,
            vec![AckFact::RunEnded {
                packet_number: Some(5),
                acknowledgement: 1_000,
                duplicates: 3,
                reached_threshold: true
            }]
        );
        assert_eq!(tracker.runs(), 1);
        assert_eq!(tracker.threshold_runs(), 1);
        assert_eq!(tracker.duplicates(), 0);
    }

    #[test]
    fn a_data_segment_is_never_a_duplicate_acknowledgement() {
        let mut tracker = AcknowledgementTracker::new();
        tracker.observe(observation(1, Some(1_000), 0, 500, 1_500));
        let facts = tracker.observe(observation(2, Some(1_000), 10, 510, 1_510));
        assert!(facts.is_empty(), "the segment carries payload");
        assert_eq!(tracker.duplicates(), 0);
    }

    #[test]
    fn an_acknowledgement_without_outstanding_data_asks_for_nothing() {
        let mut tracker = AcknowledgementTracker::new();
        tracker.observe(observation(1, Some(1_000), 0, 0, 1_000));
        assert!(tracker
            .observe(observation(2, Some(1_000), 0, 0, 1_000))
            .is_empty());
        assert_eq!(tracker.duplicates(), 0);
    }

    #[test]
    fn a_moved_right_edge_breaks_the_run() {
        let mut tracker = AcknowledgementTracker::new();
        tracker.observe(observation(1, Some(1_000), 0, 500, 1_500));
        tracker.observe(observation(2, Some(1_000), 0, 500, 1_500));
        assert_eq!(tracker.duplicates(), 1);
        // Same acknowledgement number but the peer reached further: not a
        // repeat of the same request, so the open run is over.
        assert_eq!(
            tracker.observe(observation(3, Some(1_000), 0, 500, 1_600)),
            vec![AckFact::RunEnded {
                packet_number: Some(3),
                acknowledgement: 1_000,
                duplicates: 1,
                reached_threshold: false
            }]
        );
        assert_eq!(tracker.duplicates(), 0, "the run closed with one repeat");
        let facts = tracker.observe(observation(4, Some(1_000), 0, 500, 1_600));
        assert!(matches!(
            facts[0],
            AckFact::Duplicate { consecutive: 1, .. }
        ));
        assert_eq!(tracker.runs(), 1);
        assert_eq!(
            tracker.duplicates_total(),
            2,
            "both runs are still in the total"
        );
    }

    #[test]
    fn a_truncated_header_is_counted_as_unobservable() {
        let mut tracker = AcknowledgementTracker::new();
        assert!(tracker
            .observe(observation(1, None, 0, 500, 1_500))
            .is_empty());
        assert_eq!(tracker.unobservable(), 1);
        assert!(tracker
            .observe(observation(2, None, 20, 500, 1_520))
            .is_empty());
        assert_eq!(
            tracker.unobservable(),
            1,
            "a data segment without an acknowledgement number is not a pure acknowledgement"
        );
    }

    #[test]
    fn an_open_run_closes_with_the_observation() {
        let mut tracker = AcknowledgementTracker::new();
        tracker.observe(observation(1, Some(700), 0, 300, 1_000));
        tracker.observe(observation(2, Some(700), 0, 300, 1_000));
        let facts = tracker.finish();
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0],
            AckFact::RunEnded {
                packet_number: None,
                acknowledgement: 700,
                duplicates: 1,
                reached_threshold: false
            }
        );
        assert_eq!(tracker.runs(), 1);
        assert_eq!(
            tracker.threshold_runs(),
            0,
            "two repeats do not reach three"
        );
        assert!(tracker.finish().is_empty(), "nothing is open any more");
    }

    #[test]
    fn acknowledged_bytes_are_totalled_without_overflow() {
        let mut tracker = AcknowledgementTracker::new();
        tracker.note_acknowledged_bytes(u64::MAX - 1);
        tracker.note_acknowledged_bytes(10);
        assert_eq!(tracker.acknowledged_bytes(), u64::MAX);
    }
}
