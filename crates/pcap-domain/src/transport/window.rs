//! Receive window observation (PCAP-SD-003 §11, PCAP-PLAN-001 A1.8).
//!
//! The window is measured, not judged: a zero window is reported as a run of
//! segments that advertised no space, together with how long that run lasted,
//! and never as a fault. The values come from `tcp.window_size_value`, the
//! number written in the header, so a flow that negotiated the window scaling
//! option advertises more space than this field shows; that definition is
//! stated rather than guessed at, because the option itself is not part of the
//! observed fields.

/// How the window quantities observed here are defined.
pub const WINDOW_DEFINITION: &str =
    "tcp.window_size_value: the unmodified header field, before window scaling";

/// One advertised window, as observed from one direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowAdvertisement {
    /// Frame that carried it, so a report can point at the evidence.
    pub packet_number: u64,
    /// Header window value in segments of the sender's unit.
    pub granted: u32,
    /// Payload bytes sent by the peer and not yet acknowledged.
    pub outstanding_bytes: u64,
}

/// What one advertisement means for the run of advertisements around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowFact {
    /// First segment of a run of zero windows.
    ZeroWindowStarted {
        packet_number: u64,
        at_micros: Option<i64>,
    },
    /// A further segment while the same run is still open; `consecutive` counts
    /// the whole run including this segment.
    ZeroWindowExtended {
        packet_number: u64,
        consecutive: u64,
    },
    /// The run ended: space came back, or the observation stopped at a nonzero
    /// window. `duration_micros` is absent when either end lacked a timestamp,
    /// and `packet_number` is absent when the run closed with the observation
    /// rather than with a segment.
    ZeroWindowEnded {
        packet_number: Option<u64>,
        consecutive: u64,
        duration_micros: Option<u64>,
    },
    /// The advertised space changed.
    Updated {
        packet_number: u64,
        from: u32,
        to: u32,
    },
    /// The peer has as much data outstanding as the receiver advertises room
    /// for: the sender cannot continue without an update.
    Full {
        packet_number: u64,
        granted: u32,
        outstanding_bytes: u64,
    },
}

/// Tracks the window a receiver advertises, over a whole flow direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowObserver {
    last_granted: Option<u32>,
    zero_run: u64,
    zero_run_started_at: Option<i64>,
    zero_runs: u64,
    zero_window_packets: u64,
    zero_window_micros: u64,
    zero_window_runs_without_duration: u64,
    window_full_packets: u64,
    smallest_granted: Option<u32>,
    largest_granted: Option<u32>,
    updates: u64,
}

impl WindowObserver {
    pub const fn new() -> Self {
        Self {
            last_granted: None,
            zero_run: 0,
            zero_run_started_at: None,
            zero_runs: 0,
            zero_window_packets: 0,
            zero_window_micros: 0,
            zero_window_runs_without_duration: 0,
            window_full_packets: 0,
            smallest_granted: None,
            largest_granted: None,
            updates: 0,
        }
    }

    /// Folds one advertisement in and reports what changed because of it.
    pub fn observe(
        &mut self,
        at_micros: Option<i64>,
        claim: WindowAdvertisement,
    ) -> Vec<WindowFact> {
        let mut facts = Vec::new();
        let previous = self.last_granted.replace(claim.granted);
        self.smallest_granted = Some(
            self.smallest_granted
                .map_or(claim.granted, |smallest| smallest.min(claim.granted)),
        );
        self.largest_granted = Some(
            self.largest_granted
                .map_or(claim.granted, |largest| largest.max(claim.granted)),
        );

        if claim.granted == 0 {
            if self.zero_run == 0 {
                self.zero_runs = self.zero_runs.saturating_add(1);
                self.zero_run_started_at = at_micros;
                facts.push(WindowFact::ZeroWindowStarted {
                    packet_number: claim.packet_number,
                    at_micros,
                });
            }
            self.zero_run = self.zero_run.saturating_add(1);
            self.zero_window_packets = self.zero_window_packets.saturating_add(1);
            if self.zero_run > 1 {
                facts.push(WindowFact::ZeroWindowExtended {
                    packet_number: claim.packet_number,
                    consecutive: self.zero_run,
                });
            }
        } else {
            if self.zero_run > 0 {
                let duration = match (self.zero_run_started_at, at_micros) {
                    (Some(start), Some(end)) => elapsed_micros(start, end),
                    _ => None,
                };
                self.add_duration(duration);
                facts.push(WindowFact::ZeroWindowEnded {
                    packet_number: Some(claim.packet_number),
                    consecutive: self.zero_run,
                    duration_micros: duration,
                });
                self.zero_run = 0;
                self.zero_run_started_at = None;
            }
            if claim.outstanding_bytes >= u64::from(claim.granted) {
                self.window_full_packets = self.window_full_packets.saturating_add(1);
                facts.push(WindowFact::Full {
                    packet_number: claim.packet_number,
                    granted: claim.granted,
                    outstanding_bytes: claim.outstanding_bytes,
                });
            }
        }

        // A zero window opening or closing is its own report, so an update is
        // only stated when the number changed for another reason (§11.2).
        if let Some(previous) = previous {
            if previous != claim.granted && !(previous == 0 || claim.granted == 0) {
                self.updates = self.updates.saturating_add(1);
                facts.push(WindowFact::Updated {
                    packet_number: claim.packet_number,
                    from: previous,
                    to: claim.granted,
                });
            }
        }
        facts
    }

    fn add_duration(&mut self, duration: Option<u64>) {
        match duration {
            Some(micros) => {
                self.zero_window_micros = self.zero_window_micros.saturating_add(micros)
            }
            None => {
                self.zero_window_runs_without_duration =
                    self.zero_window_runs_without_duration.saturating_add(1)
            }
        }
    }

    /// Closes a run that the observation never saw end, so its packets are
    /// still counted but its length is only known up to the last timestamp.
    pub fn finish(&mut self, last_micros: Option<i64>) -> Vec<WindowFact> {
        if self.zero_run == 0 {
            return Vec::new();
        }
        let duration = match (self.zero_run_started_at, last_micros) {
            (Some(start), Some(end)) => elapsed_micros(start, end),
            _ => None,
        };
        self.add_duration(duration);
        let facts = vec![WindowFact::ZeroWindowEnded {
            packet_number: None,
            consecutive: self.zero_run,
            duration_micros: duration,
        }];
        self.zero_run = 0;
        self.zero_run_started_at = None;
        facts
    }

    /// True while a zero window run is open: samples taken now belong to the
    /// persist phase and are not ordinary round trips (§10.2).
    pub const fn in_zero_window(&self) -> bool {
        self.zero_run > 0
    }

    pub const fn zero_runs(&self) -> u64 {
        self.zero_runs
    }

    pub const fn zero_window_packets(&self) -> u64 {
        self.zero_window_packets
    }

    /// Total measured zero window time in microseconds.
    pub const fn zero_window_micros(&self) -> u64 {
        self.zero_window_micros
    }

    /// Runs whose duration could not be measured because a timestamp was
    /// missing; they are excluded from `zero_window_micros`, never guessed.
    pub const fn zero_window_runs_without_duration(&self) -> u64 {
        self.zero_window_runs_without_duration
    }

    pub const fn window_full_packets(&self) -> u64 {
        self.window_full_packets
    }

    pub const fn smallest_granted(&self) -> Option<u32> {
        self.smallest_granted
    }

    pub const fn largest_granted(&self) -> Option<u32> {
        self.largest_granted
    }

    pub const fn updates(&self) -> u64 {
        self.updates
    }
}

impl Default for WindowObserver {
    fn default() -> Self {
        Self::new()
    }
}

/// Elapsed microseconds between two observations, `None` when the capture
/// shows them out of order or when either one has no timestamp.
pub fn elapsed_micros(from: i64, to: i64) -> Option<u64> {
    to.checked_sub(from)
        .and_then(|delta| u64::try_from(delta).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(packet_number: u64, granted: u32, outstanding_bytes: u64) -> WindowAdvertisement {
        WindowAdvertisement {
            packet_number,
            granted,
            outstanding_bytes,
        }
    }

    #[test]
    fn a_single_zero_window_is_a_run_of_one() {
        let mut window = WindowObserver::new();
        let facts = window.observe(Some(1_000), claim(3, 0, 10));
        assert_eq!(
            facts,
            vec![WindowFact::ZeroWindowStarted {
                packet_number: 3,
                at_micros: Some(1_000)
            }]
        );
        assert!(window.in_zero_window());
        let facts = window.observe(Some(2_000), claim(4, 64_000, 10));
        assert_eq!(
            facts,
            vec![WindowFact::ZeroWindowEnded {
                packet_number: Some(4),
                consecutive: 1,
                duration_micros: Some(1_000)
            }]
        );
        assert_eq!(window.zero_runs(), 1);
        assert_eq!(window.zero_window_packets(), 1);
        assert_eq!(window.zero_window_micros(), 1_000);
        assert!(!window.in_zero_window());
    }

    #[test]
    fn a_persistent_zero_window_reports_its_length() {
        let mut window = WindowObserver::new();
        window.observe(Some(10), claim(1, 0, 0));
        window.observe(Some(20), claim(2, 0, 0));
        let facts = window.observe(Some(30), claim(3, 0, 0));
        assert_eq!(
            facts,
            vec![WindowFact::ZeroWindowExtended {
                packet_number: 3,
                consecutive: 3
            }]
        );
        let facts = window.observe(Some(80), claim(4, 4_000, 0));
        assert_eq!(
            facts,
            vec![WindowFact::ZeroWindowEnded {
                packet_number: Some(4),
                consecutive: 3,
                duration_micros: Some(70)
            }]
        );
        assert_eq!(window.zero_window_packets(), 3);
        assert_eq!(window.zero_window_micros(), 70, "one run, one duration");
        assert_eq!(window.zero_window_runs_without_duration(), 0);
    }

    #[test]
    fn an_open_run_is_closed_by_the_end_of_the_observation() {
        let mut window = WindowObserver::new();
        window.observe(Some(100), claim(1, 0, 5));
        let facts = window.finish(Some(250));
        assert_eq!(
            facts,
            vec![WindowFact::ZeroWindowEnded {
                packet_number: None,
                consecutive: 1,
                duration_micros: Some(150)
            }]
        );
        assert!(!window.in_zero_window());
        assert!(window.finish(Some(300)).is_empty(), "nothing is left open");
    }

    #[test]
    fn a_missing_timestamp_is_counted_instead_of_invented() {
        let mut window = WindowObserver::new();
        window.observe(None, claim(1, 0, 0));
        let facts = window.observe(Some(500), claim(2, 1_400, 0));
        assert_eq!(facts.len(), 1);
        let WindowFact::ZeroWindowEnded {
            duration_micros,
            consecutive,
            ..
        } = facts[0]
        else {
            panic!("the run has to end: {facts:?}");
        };
        assert_eq!(consecutive, 1);
        assert_eq!(duration_micros, None);
        assert_eq!(window.zero_window_micros(), 0);
        assert_eq!(window.zero_window_runs_without_duration(), 1);
    }

    #[test]
    fn a_full_window_is_reported_against_the_data_outstanding() {
        let mut window = WindowObserver::new();
        let facts = window.observe(Some(1), claim(1, 10, 10));
        assert_eq!(
            facts,
            vec![WindowFact::Full {
                packet_number: 1,
                granted: 10,
                outstanding_bytes: 10
            }]
        );
        assert_eq!(window.window_full_packets(), 1);
        assert_eq!(
            window.observe(Some(2), claim(2, 10, 11)),
            vec![WindowFact::Full {
                packet_number: 2,
                granted: 10,
                outstanding_bytes: 11
            }],
            "11 of 10 leaves no room either"
        );
        assert!(window.observe(Some(3), claim(3, 10, 5)).is_empty());
    }

    #[test]
    fn a_change_of_space_is_an_update() {
        let mut window = WindowObserver::new();
        window.observe(Some(1), claim(1, 1_460, 0));
        let facts = window.observe(Some(2), claim(2, 29_200, 0));
        assert_eq!(
            facts,
            vec![WindowFact::Updated {
                packet_number: 2,
                from: 1_460,
                to: 29_200
            }]
        );
        assert_eq!(window.updates(), 1);
        assert_eq!(window.smallest_granted(), Some(1_460));
        assert_eq!(window.largest_granted(), Some(29_200));
        // Repeating the same number is not an update.
        assert!(window.observe(Some(3), claim(3, 29_200, 0)).is_empty());
        assert_eq!(window.updates(), 1);
    }

    #[test]
    fn elapsed_time_never_reads_backwards() {
        assert_eq!(elapsed_micros(10, 30), Some(20));
        assert_eq!(
            elapsed_micros(30, 10),
            None,
            "a backwards clock is not a duration"
        );
        assert_eq!(
            elapsed_micros(-5, 5),
            Some(10),
            "pre-epoch times still measure"
        );
    }
}
