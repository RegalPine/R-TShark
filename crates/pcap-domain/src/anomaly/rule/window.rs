//! How far the observation reached, which is what separates a timeout from a
//! capture that simply stopped (PCAP-SD-005 §8.1, §9.2, §10.1: an interaction
//! whose window never had room to elapse is *incomplete*, not timed out).
//!
//! A rule that judges a pending interaction needs two things the interaction
//! itself cannot state: the last instant the analysis saw anything at all, and
//! whether the capture ended early. Without the first there is no elapsed time
//! to compare against a budget; without the second a truncated capture would be
//! reported as a peer that never answered.
use crate::anomaly::timeout::TimeoutDetector;
use crate::packet::observation::PacketTimestamp;

/// The reach of one observation, stated once for the whole run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObservationWindow {
    /// The latest timestamp anything was seen at, `None` when the analysis read
    /// no stamped record at all.
    pub last_seen: Option<PacketTimestamp>,
    /// True when the capture or the read stopped before its stated end, so an
    /// unfinished interaction may be unfinished for that reason alone.
    pub truncated: bool,
}

impl ObservationWindow {
    /// A window that knows nothing. Rules judging elapsed time against it
    /// report insufficient data rather than a timeout (§18.2).
    pub const fn unknown() -> Self {
        Self {
            last_seen: None,
            truncated: false,
        }
    }

    pub const fn new(last_seen: Option<PacketTimestamp>, truncated: bool) -> Self {
        Self {
            last_seen,
            truncated,
        }
    }

    /// How long the observation watched from `started_at`, `None` when either
    /// stamp is missing or the clock ran backwards.
    pub fn elapsed_since(&self, started_at: Option<PacketTimestamp>) -> Option<i64> {
        TimeoutDetector::elapsed(started_at, self.last_seen)
    }

    /// Widens the window to `at`, keeping the later stamp and remembering an
    /// early end from any contribution.
    pub fn extend(mut self, at: Option<PacketTimestamp>) -> Self {
        let Some(candidate) = at else {
            return self;
        };
        let keep_current = self
            .last_seen
            .and_then(|current| TimeoutDetector::elapsed(Some(current), Some(candidate)))
            .is_some_and(|delta| delta < 0);
        if !keep_current {
            self.last_seen = Some(candidate);
        }
        self
    }

    /// Folds two windows into the one that covers both.
    pub fn merged(self, other: Self) -> Self {
        Self {
            last_seen: match (self.last_seen, other.last_seen) {
                (Some(a), Some(b)) => Some(if a.seconds >= b.seconds { a } else { b }),
                (only, None) | (None, only) => only,
            },
            truncated: self.truncated || other.truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> PacketTimestamp {
        PacketTimestamp {
            seconds,
            nanoseconds: 0,
        }
    }

    #[test]
    fn an_unknown_window_measures_no_elapsed_time() {
        let window = ObservationWindow::unknown();
        assert_eq!(window.elapsed_since(Some(at(10))), None);
        assert!(!window.truncated);
    }

    #[test]
    fn a_reached_end_yields_the_time_the_observation_waited() {
        let window = ObservationWindow::new(Some(at(13)), false);
        assert_eq!(window.elapsed_since(Some(at(3))), Some(10_000_000));
        assert_eq!(window.elapsed_since(None), None);
    }

    #[test]
    fn extending_keeps_the_latest_stamp() {
        let window = ObservationWindow::unknown()
            .extend(Some(at(5)))
            .extend(Some(at(9)));
        assert_eq!(window.last_seen, Some(at(9)));
        // An earlier contribution never replaces a later one.
        let widened = window.extend(Some(at(7)));
        assert_eq!(widened.last_seen, Some(at(9)));
    }

    #[test]
    fn merging_remembers_a_truncation_from_either_side() {
        let complete = ObservationWindow::new(Some(at(4)), false);
        let early = ObservationWindow::new(Some(at(2)), true);
        let merged = complete.merged(early);
        assert_eq!(merged.last_seen, Some(at(4)));
        assert!(
            merged.truncated,
            "one truncated part makes the reach truncated"
        );
    }
}
