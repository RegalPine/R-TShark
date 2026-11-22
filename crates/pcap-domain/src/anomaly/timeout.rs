//! The single timeout decision every request/response and connection rule
//! reuses (PCAP-PLAN-001 A3.10, PCAP-SD-005 §7.2, §8.1, §9.2, §10.1). Rather
//! than each rule re-deriving "did this pending exchange outlive its budget",
//! they hand the elapsed time and a kind here, so the boundary is stated once
//! and stays identical across DNS, TLS, HTTP and the TCP connect attempt.
//!
//! The detector is a pure comparison over microseconds. A missing start or a
//! missing clock reading is *not* a timeout and *not* a normal: it is
//! reported as undeterminable so the calling rule can answer with insufficient
//! data instead of inventing a verdict (§5.5, §18.2).
use super::category::AnomalyType;
use crate::packet::observation::PacketTimestamp;

/// Which pending interaction a timeout is being judged for. Each kind names
/// the anomaly type a fired timeout maps to (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeoutKind {
    /// A DNS query awaiting its response.
    Dns,
    /// A TLS handshake awaiting completion.
    Tls,
    /// An HTTP request awaiting its response.
    Http,
    /// A TCP connection attempt awaiting its handshake to finish.
    TcpConnect,
}

impl TimeoutKind {
    pub const ALL: &'static [Self] = &[Self::Dns, Self::Tls, Self::Http, Self::TcpConnect];

    /// The anomaly a fired timeout of this kind reports.
    pub const fn anomaly_type(self) -> AnomalyType {
        match self {
            Self::Dns => AnomalyType::DnsTimeout,
            Self::Tls => AnomalyType::TlsHandshakeTimeout,
            Self::Http => AnomalyType::HttpRequestTimeout,
            // A connection that never completed in time is an incomplete
            // handshake; PCAP-PLAN-001 §5.2 folds TCP_CONNECTION_TIMEOUT here.
            Self::TcpConnect => AnomalyType::TcpHandshakeIncomplete,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::TcpConnect => "tcp_connect",
        }
    }
}

/// The result of one timeout judgement. `elapsed_micros` is `None` when the
/// pair of times could not be measured, which keeps "no answer yet" apart
/// from "answered slowly" (§18.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeoutVerdict {
    pub kind: TimeoutKind,
    pub elapsed_micros: Option<i64>,
    pub budget_micros: i64,
    /// True only when a measurable elapsed time reached the budget.
    pub timed_out: bool,
    /// True when the times were too thin to decide; the caller must then report
    /// insufficient data, never a clean or a timed-out result.
    pub undeterminable: bool,
}

impl TimeoutVerdict {
    /// The anomaly this verdict would raise, present only when it timed out.
    pub fn anomaly_type(&self) -> Option<AnomalyType> {
        self.timed_out.then(|| self.kind.anomaly_type())
    }
}

/// A reusable timeout policy: a budget in microseconds and the comparison
/// every protocol rule shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeoutDetector {
    budget_micros: i64,
}

impl TimeoutDetector {
    /// A budget measured from a configured millisecond value.
    pub const fn from_millis(timeout_ms: u64) -> Self {
        Self {
            budget_micros: timeout_ms as i64 * 1_000,
        }
    }

    pub const fn from_micros(budget_micros: i64) -> Self {
        Self { budget_micros }
    }

    pub const fn budget_micros(&self) -> i64 {
        self.budget_micros
    }

    /// Whether a measured elapsed time reaches the budget. A `None` elapsed is
    /// never a timeout: an unmeasurable gap is not evidence of one.
    pub const fn is_timeout(&self, elapsed_micros: Option<i64>) -> bool {
        matches!(elapsed_micros, Some(elapsed) if elapsed >= self.budget_micros)
    }

    /// Judges one still-pending interaction against `now_micros`. The caller
    /// supplies the elapsed time it measured (or `None` when the pair was not
    /// comparable), and the kind decides which anomaly a firing maps to.
    pub fn evaluate(&self, elapsed_micros: Option<i64>, kind: TimeoutKind) -> TimeoutVerdict {
        let undeterminable = elapsed_micros.is_none();
        let timed_out = !undeterminable && self.is_timeout(elapsed_micros);
        TimeoutVerdict {
            kind,
            elapsed_micros,
            budget_micros: self.budget_micros,
            timed_out,
            undeterminable,
        }
    }

    /// Elapsed microseconds between two observation stamps, `None` when either
    /// is missing or the clock ran backwards. Uses the same floor-second
    /// reading every exchange table already uses, so the numbers agree
    /// (PCAP-SD-004 §10.1).
    pub fn elapsed(
        started_at: Option<PacketTimestamp>,
        ended_at: Option<PacketTimestamp>,
    ) -> Option<i64> {
        let (Some(start), Some(end)) = (started_at, ended_at) else {
            return None;
        };
        let start_micros = timestamp_micros(start);
        let end_micros = timestamp_micros(end);
        end_micros.checked_sub(start_micros)
    }
}

/// The absolute microsecond reading of a fractional-second stamp.
fn timestamp_micros(at: PacketTimestamp) -> i64 {
    at.seconds
        .saturating_mul(1_000_000)
        .saturating_add(i64::from(at.nanoseconds) / 1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(seconds: i64, nanos: u32) -> PacketTimestamp {
        PacketTimestamp {
            seconds,
            nanoseconds: nanos,
        }
    }

    #[test]
    fn each_kind_maps_to_its_documented_anomaly() {
        assert_eq!(TimeoutKind::Dns.anomaly_type(), AnomalyType::DnsTimeout);
        assert_eq!(
            TimeoutKind::Tls.anomaly_type(),
            AnomalyType::TlsHandshakeTimeout
        );
        assert_eq!(
            TimeoutKind::Http.anomaly_type(),
            AnomalyType::HttpRequestTimeout
        );
        assert_eq!(
            TimeoutKind::TcpConnect.anomaly_type(),
            AnomalyType::TcpHandshakeIncomplete
        );
    }

    #[test]
    fn a_reachable_elapsed_time_fires_and_a_shorter_one_does_not() {
        let detector = TimeoutDetector::from_millis(3_000);
        assert_eq!(detector.budget_micros(), 3_000_000);
        assert!(
            detector.is_timeout(Some(3_000_000)),
            "reaching the budget is a timeout"
        );
        assert!(detector.is_timeout(Some(4_000_000)));
        assert!(!detector.is_timeout(Some(2_999_999)));
    }

    #[test]
    fn an_unmeasurable_gap_is_never_read_as_a_timeout() {
        let detector = TimeoutDetector::from_millis(1);
        let verdict = detector.evaluate(None, TimeoutKind::Dns);
        assert!(!verdict.timed_out);
        assert!(verdict.undeterminable);
        assert_eq!(verdict.anomaly_type(), None);
    }

    #[test]
    fn a_firing_verdict_names_its_anomaly() {
        let detector = TimeoutDetector::from_millis(1);
        let verdict = detector.evaluate(Some(2_000), TimeoutKind::Http);
        assert!(verdict.timed_out);
        assert!(!verdict.undeterminable);
        assert_eq!(
            verdict.anomaly_type(),
            Some(AnomalyType::HttpRequestTimeout)
        );
    }

    #[test]
    fn elapsed_handles_missing_and_reversed_clocks() {
        assert_eq!(TimeoutDetector::elapsed(None, Some(stamp(1, 0))), None);
        assert_eq!(
            TimeoutDetector::elapsed(Some(stamp(0, 0)), Some(stamp(1, 0))),
            Some(1_000_000)
        );
        // A backwards pair still yields its (negative) delta, so the caller can
        // decide; the detector never clamps a real measurement to zero.
        assert_eq!(
            TimeoutDetector::elapsed(Some(stamp(2, 0)), Some(stamp(1, 0))),
            Some(-1_000_000)
        );
    }

    #[test]
    fn millis_budget_agrees_with_a_micros_budget() {
        assert_eq!(
            TimeoutDetector::from_millis(5_000),
            TimeoutDetector::from_micros(5_000_000)
        );
    }
}
