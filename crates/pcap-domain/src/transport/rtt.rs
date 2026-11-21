//! Round-trip time measurement with Karn's rule (PCAP-SD-003 §10.2,
//! PCAP-PLAN-001 A1.9, R-02).
//!
//! A sample is only trustworthy when the acknowledgement answers exactly one
//! transmission: after a retransmission the same acknowledgement number can
//! belong to either copy, so the sample is *ambiguous* and is counted rather
//! than averaged. Data measured while the receiver advertised no window is
//! likewise kept out, because it is driven by the persist probe rather than by
//! the normal flow. Percentiles are deliberately absent: they become a
//! requirement in phase A3, and storing samples to answer a question nobody has
//! asked would grow the state without a purpose.

/// How one candidate measurement was treated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleOutcome {
    /// Added to the statistics.
    Measured { sample_micros: u64 },
    /// Kept out because a retransmission made the answer ambiguous (R-02).
    ExcludedAmbiguous,
    /// Kept out because the receiver was advertising no window.
    ExcludedZeroWindow,
    /// Kept out because the clock showed the answer before the question.
    ExcludedBackwards,
}

/// One candidate round trip, produced by the flow reducer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RttMeasurement {
    /// Segment that carried the acknowledgement.
    pub acknowledge_packet: u64,
    /// Segment whose data the acknowledgement answered.
    pub measured_packet: u64,
    /// Elapsed microseconds between them, `None` when either timestamp was
    /// missing or the pair is not comparable; the estimator then reports
    /// [`SampleOutcome::ExcludedBackwards`] and counts no sample.
    pub elapsed_micros: Option<u64>,
    /// True when the measured segment was retransmitted, or when more than one
    /// transmission was outstanding at the time of the answer.
    pub ambiguous: bool,
    /// True while the peer's zero window run was open.
    pub during_zero_window: bool,
}

/// The statistics an estimator has reached so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RttStatistics {
    pub samples: u64,
    pub min_micros: Option<u64>,
    pub max_micros: Option<u64>,
    /// Integer mean of the samples that were kept, absent with no samples.
    pub mean_micros: Option<u64>,
    pub excluded_ambiguous: u64,
    pub excluded_zero_window: u64,
    pub excluded_backwards: u64,
}

impl RttStatistics {
    /// True when at least one usable sample exists.
    pub const fn has_samples(&self) -> bool {
        self.samples > 0
    }

    /// Exclusions that keep a report honest about what was not measured.
    pub const fn excluded(&self) -> u64 {
        self.excluded_ambiguous
            .saturating_add(self.excluded_zero_window)
            .saturating_add(self.excluded_backwards)
    }
}

/// Accumulates round trip samples in bounded memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RttEstimator {
    statistics: RttStatistics,
    total_micros: u64,
}

impl RttEstimator {
    pub const fn new() -> Self {
        Self {
            statistics: RttStatistics {
                samples: 0,
                min_micros: None,
                max_micros: None,
                mean_micros: None,
                excluded_ambiguous: 0,
                excluded_zero_window: 0,
                excluded_backwards: 0,
            },
            total_micros: 0,
        }
    }

    /// Folds one candidate in. The order of calls decides the result exactly,
    /// so the same observation sequence always yields the same statistics.
    pub fn observe(&mut self, measurement: RttMeasurement) -> SampleOutcome {
        if measurement.ambiguous {
            self.statistics.excluded_ambiguous =
                self.statistics.excluded_ambiguous.saturating_add(1);
            return SampleOutcome::ExcludedAmbiguous;
        }
        if measurement.during_zero_window {
            self.statistics.excluded_zero_window =
                self.statistics.excluded_zero_window.saturating_add(1);
            return SampleOutcome::ExcludedZeroWindow;
        }
        let Some(sample_micros) = measurement.elapsed_micros else {
            self.statistics.excluded_backwards =
                self.statistics.excluded_backwards.saturating_add(1);
            return SampleOutcome::ExcludedBackwards;
        };
        self.statistics.samples = self.statistics.samples.saturating_add(1);
        self.total_micros = self.total_micros.saturating_add(sample_micros);
        self.statistics.min_micros = Some(
            self.statistics
                .min_micros
                .map_or(sample_micros, |min| min.min(sample_micros)),
        );
        self.statistics.max_micros = Some(
            self.statistics
                .max_micros
                .map_or(sample_micros, |max| max.max(sample_micros)),
        );
        self.statistics.mean_micros = Some(self.total_micros / self.statistics.samples);
        SampleOutcome::Measured { sample_micros }
    }

    pub const fn statistics(&self) -> RttStatistics {
        self.statistics
    }

    pub const fn samples(&self) -> u64 {
        self.statistics.samples
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measurement(elapsed_micros: Option<u64>) -> RttMeasurement {
        RttMeasurement {
            acknowledge_packet: 2,
            measured_packet: 1,
            elapsed_micros,
            ambiguous: false,
            during_zero_window: false,
        }
    }

    #[test]
    fn samples_are_min_max_and_integer_mean() {
        let mut estimator = RttEstimator::new();
        for elapsed in [100u64, 200, 300] {
            assert_eq!(
                estimator.observe(measurement(Some(elapsed))),
                SampleOutcome::Measured {
                    sample_micros: elapsed
                }
            );
        }
        let statistics = estimator.statistics();
        assert_eq!(
            statistics,
            RttStatistics {
                samples: 3,
                min_micros: Some(100),
                max_micros: Some(300),
                mean_micros: Some(200),
                excluded_ambiguous: 0,
                excluded_zero_window: 0,
                excluded_backwards: 0,
            }
        );
        assert!(statistics.has_samples());
    }

    #[test]
    fn an_ambiguous_sample_is_counted_but_never_averaged() {
        let mut estimator = RttEstimator::new();
        estimator.observe(measurement(Some(100)));
        let ambiguous = RttMeasurement {
            ambiguous: true,
            ..measurement(Some(5_000_000))
        };
        assert_eq!(
            estimator.observe(ambiguous),
            SampleOutcome::ExcludedAmbiguous,
            "a retransmitted segment cannot be told apart from its copy"
        );
        let statistics = estimator.statistics();
        assert_eq!(statistics.samples, 1);
        assert_eq!(statistics.mean_micros, Some(100));
        assert_eq!(statistics.excluded_ambiguous, 1);
        assert_eq!(statistics.excluded(), 1);
    }

    #[test]
    fn a_zero_window_sample_is_kept_out() {
        let mut estimator = RttEstimator::new();
        let persist = RttMeasurement {
            during_zero_window: true,
            ..measurement(Some(900))
        };
        assert_eq!(
            estimator.observe(persist),
            SampleOutcome::ExcludedZeroWindow
        );
        assert_eq!(estimator.samples(), 0);
        assert_eq!(estimator.statistics().mean_micros, None);
        assert_eq!(estimator.statistics().excluded_zero_window, 1);
    }

    #[test]
    fn an_unmeasurable_pair_reports_no_sample() {
        let mut estimator = RttEstimator::new();
        assert_eq!(
            estimator.observe(measurement(None)),
            SampleOutcome::ExcludedBackwards
        );
        assert_eq!(estimator.statistics().excluded_backwards, 1);
        assert!(!estimator.statistics().has_samples());
    }

    #[test]
    fn the_same_sequence_produces_the_same_statistics() {
        let build = || {
            let mut estimator = RttEstimator::new();
            for (elapsed, ambiguous) in [(50u64, false), (60, true), (70, false), (80, false)] {
                estimator.observe(RttMeasurement {
                    acknowledge_packet: 1,
                    measured_packet: 0,
                    elapsed_micros: Some(elapsed),
                    ambiguous,
                    during_zero_window: false,
                });
            }
            estimator
        };
        assert_eq!(build(), build(), "deterministic by construction");
        let statistics = build().statistics();
        assert_eq!(statistics.samples, 3);
        assert_eq!(statistics.mean_micros, Some(66), "integer mean of 200/3");
        assert_eq!(statistics.excluded_ambiguous, 1);
    }

    #[test]
    fn totals_saturate_instead_of_wrapping() {
        let mut estimator = RttEstimator::new();
        estimator.observe(measurement(Some(u64::MAX)));
        estimator.observe(measurement(Some(u64::MAX)));
        let statistics = estimator.statistics();
        assert_eq!(statistics.samples, 2);
        assert_eq!(statistics.max_micros, Some(u64::MAX));
        assert_eq!(
            statistics.mean_micros,
            Some(u64::MAX / 2),
            "a saturated total still reports a mean, and it is stated as measured"
        );
    }
}
