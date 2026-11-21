//! Strongly typed values that are shared by several domain models.
//! These types carry no serialization, IO or engine knowledge.
use crate::DomainError;
use std::fmt;

/// Microseconds per second, used by timestamp conversions.
const MICROS_PER_SECOND: i64 = 1_000_000;

/// Stable identifier of an authorized capture resource inside the service.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CaptureResourceId(String);

impl CaptureResourceId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("capture resource id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CaptureResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Address of one packet inside one capture resource.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketId {
    pub capture: CaptureResourceId,
    pub frame: u64,
}

impl PacketId {
    pub fn new(capture: CaptureResourceId, frame: u64) -> Result<Self, DomainError> {
        if frame == 0 {
            return Err(DomainError::field_out_of_range("frame number", 1));
        }
        Ok(Self { capture, frame })
    }
}

impl fmt::Display for PacketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.capture, self.frame)
    }
}

/// A capture timestamp. Unknown is an explicit state: it is never guessed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Timestamp {
    #[default]
    Unknown,
    /// Microseconds since the Unix epoch.
    MicrosSinceEpoch(i64),
}

impl Timestamp {
    pub const fn micros(micros_since_epoch: i64) -> Self {
        Self::MicrosSinceEpoch(micros_since_epoch)
    }

    pub const fn unknown() -> Self {
        Self::Unknown
    }

    pub const fn is_known(self) -> bool {
        matches!(self, Self::MicrosSinceEpoch(_))
    }

    pub const fn as_micros(self) -> Option<i64> {
        match self {
            Self::MicrosSinceEpoch(value) => Some(value),
            Self::Unknown => None,
        }
    }

    /// Parses the fractional epoch seconds that TShark prints for `frame.time_epoch`.
    ///
    /// The conversion is done on digits rather than floating point so that
    /// microsecond precision survives the whole epoch range of real captures.
    pub fn from_epoch_seconds(value: &str) -> Result<Self, DomainError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(DomainError::invalid_timestamp(value.to_owned()));
        }
        let (sign, digits) = match value.strip_prefix('-') {
            Some(rest) => (-1i64, rest),
            None => (1i64, value.strip_prefix('+').unwrap_or(value)),
        };
        let (seconds, fraction) = match digits.split_once('.') {
            Some(("", fraction)) => ("0", fraction),
            Some((seconds, fraction)) => (seconds, fraction),
            None => (digits, ""),
        };
        let trailing_dot = digits.contains('.') && fraction.is_empty();
        if trailing_dot
            || !seconds.bytes().all(|b| b.is_ascii_digit())
            || !fraction.bytes().all(|b| b.is_ascii_digit())
            || (seconds.is_empty() && fraction.is_empty())
        {
            return Err(DomainError::invalid_timestamp(value.to_owned()));
        }
        let seconds: i64 = seconds
            .parse()
            .map_err(|_| DomainError::invalid_timestamp(value.to_owned()))?;
        let mut micros = seconds
            .checked_mul(MICROS_PER_SECOND)
            .ok_or_else(|| DomainError::invalid_timestamp(value.to_owned()))?;
        if !fraction.is_empty() {
            let padded = format!("{fraction:0<6}");
            let frac: i64 = padded[..6]
                .parse()
                .map_err(|_| DomainError::invalid_timestamp(value.to_owned()))?;
            micros = micros
                .checked_add(frac)
                .ok_or_else(|| DomainError::invalid_timestamp(value.to_owned()))?;
        }
        Ok(Self::MicrosSinceEpoch(sign * micros))
    }

    /// Formats the value back into fractional epoch seconds, or `None` when unknown.
    pub fn to_epoch_seconds(self) -> Option<String> {
        let micros = self.as_micros()?;
        let sign = if micros < 0 { "-" } else { "" };
        let magnitude = micros.unsigned_abs();
        let seconds = magnitude / MICROS_PER_SECOND as u64;
        let fraction = magnitude % MICROS_PER_SECOND as u64;
        if fraction == 0 {
            Some(format!("{sign}{seconds}"))
        } else {
            Some(format!("{sign}{seconds}.{fraction:06}"))
        }
    }

    /// Smallest known bound, ignoring an unknown candidate.
    pub fn earliest(current: Option<Timestamp>, candidate: Timestamp) -> Timestamp {
        match current {
            None => candidate,
            Some(existing) => match (existing, candidate) {
                (Self::Unknown, other) | (other, Self::Unknown) => other,
                (Self::MicrosSinceEpoch(a), Self::MicrosSinceEpoch(b)) => Self::micros(a.min(b)),
            },
        }
    }

    /// Largest known bound, ignoring an unknown candidate.
    pub fn latest(current: Option<Timestamp>, candidate: Timestamp) -> Timestamp {
        match current {
            None => candidate,
            Some(existing) => match (existing, candidate) {
                (Self::Unknown, other) | (other, Self::Unknown) => other,
                (Self::MicrosSinceEpoch(a), Self::MicrosSinceEpoch(b)) => Self::micros(a.max(b)),
            },
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_epoch_seconds() {
            Some(value) => f.write_str(&value),
            None => f.write_str("unknown"),
        }
    }
}

/// A count of bytes, always a measured quantity rather than an estimate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ByteCount(pub u64);

impl ByteCount {
    pub const fn zero() -> Self {
        Self(0)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl fmt::Display for ByteCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A count of records, typically packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketCount(pub u64);

impl PacketCount {
    pub const fn zero() -> Self {
        Self(0)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl fmt::Display for PacketCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// How completely a record was dissected by the analysis engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DissectionStatus {
    /// The engine dissected the record and reported every requested field.
    Dissected,
    /// The stored record is shorter than the original, so fields may be missing.
    Truncated,
    /// The record was decoded but flagged as malformed by the engine.
    Malformed,
    /// No dissection was requested for this record.
    NotRequested,
    /// The engine gave no evidence either way.
    Unknown,
}

impl DissectionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dissected => "dissected",
            Self::Truncated => "truncated",
            Self::Malformed => "malformed",
            Self::NotRequested => "not_requested",
            Self::Unknown => "unknown",
        }
    }

    /// A truncated original record dominates over a merely malformed one.
    pub const fn original_length_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

impl fmt::Display for DissectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a result covers the whole scope that was requested.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Completeness {
    Complete,
    Partial,
    #[default]
    Unknown,
}

impl Completeness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }

    /// Combines two scopes: any partial or unknown part makes the whole result partial.
    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Partial, _) | (_, Self::Partial) => Self::Partial,
            (Self::Complete, Self::Complete) => Self::Complete,
        }
    }
}

impl fmt::Display for Completeness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why record consumption stopped, reported alongside partial results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TerminationReason {
    /// The stream was exhausted before the requested scope ended.
    Exhausted,
    /// The caller cancelled the analysis.
    Cancelled,
    /// The analysis exceeded its time budget.
    TimedOut,
    /// The configured record cap was reached.
    RecordLimit,
    /// The configured output size cap was reached.
    OutputLimit,
    /// The engine stopped unexpectedly.
    EngineFailure,
    /// Consumption stopped for a reason the engine did not report.
    #[default]
    Unknown,
}

impl TerminationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exhausted => "exhausted",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::RecordLimit => "record_limit",
            Self::OutputLimit => "output_limit",
            Self::EngineFailure => "engine_failure",
            Self::Unknown => "unknown",
        }
    }

    /// Only a fully exhausted scope may claim completeness.
    pub const fn implies_partial(self) -> bool {
        !matches!(self, Self::Exhausted)
    }
}

impl fmt::Display for TerminationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_resource_ids_reject_blank_values() {
        for value in ["", "   ", "\t\n"] {
            assert!(
                CaptureResourceId::new(value).is_err(),
                "blank id {value:?} must be rejected"
            );
        }
        assert_eq!(
            CaptureResourceId::new(" captures/a.pcap ")
                .expect("valid id")
                .as_str(),
            " captures/a.pcap "
        );
    }

    #[test]
    fn packet_ids_require_a_positive_frame() {
        let capture = CaptureResourceId::new("a.pcap").expect("valid capture");
        assert!(matches!(
            PacketId::new(capture.clone(), 0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
        let id = PacketId::new(capture, 7).expect("valid packet id");
        assert_eq!(id.to_string(), "a.pcap#7");
    }

    #[test]
    fn epoch_seconds_round_trip_without_float_drift() {
        let cases = [
            ("1700000000", 1_700_000_000_000_000i64),
            ("1700000000.123456", 1_700_000_000_123_456),
            ("1700000000.5", 1_700_000_000_500_000),
            ("1700000000.1234567", 1_700_000_000_123_456),
            ("0.000001", 1),
            ("-1700000000.25", -1_700_000_000_250_000),
        ];
        for (text, micros) in cases {
            let parsed = Timestamp::from_epoch_seconds(text).expect("parses");
            assert_eq!(parsed, Timestamp::micros(micros), "parsing {text}");
        }
        assert_eq!(
            Timestamp::micros(1_700_000_000_123_456).to_epoch_seconds(),
            Some("1700000000.123456".into())
        );
        assert_eq!(
            Timestamp::micros(1_700_000_000_000_000).to_epoch_seconds(),
            Some("1700000000".into())
        );
        assert_eq!(Timestamp::Unknown.to_epoch_seconds(), None);
    }

    #[test]
    fn malformed_timestamps_are_rejected_not_guessed() {
        for value in [
            "",
            "  ",
            "abc",
            "1.2.3",
            "1e9",
            "1700000000.",
            ".1700000000x",
        ] {
            assert!(
                Timestamp::from_epoch_seconds(value).is_err(),
                "{value:?} must not parse"
            );
        }
    }

    #[test]
    fn timestamp_bounds_ignore_unknown() {
        let early = Timestamp::micros(10);
        let late = Timestamp::micros(20);
        assert_eq!(Timestamp::earliest(Some(late), early), early);
        assert_eq!(Timestamp::latest(Some(early), late), late);
        assert_eq!(Timestamp::earliest(Some(late), Timestamp::Unknown), late);
        assert_eq!(Timestamp::latest(Some(early), Timestamp::Unknown), early);
        assert_eq!(Timestamp::earliest(None, late), late);
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        assert_eq!(
            ByteCount(u64::MAX).saturating_add(ByteCount(1)),
            ByteCount(u64::MAX)
        );
        assert_eq!(
            PacketCount(3).saturating_add(PacketCount(4)),
            PacketCount(7)
        );
        assert_eq!(ByteCount::zero().get(), 0);
        assert_eq!(PacketCount::zero().get(), 0);
    }

    #[test]
    fn completeness_merge_takes_the_weakest_part() {
        use Completeness::*;
        assert_eq!(Complete.merge(Complete), Complete);
        assert_eq!(Complete.merge(Partial), Partial);
        assert_eq!(Partial.merge(Complete), Partial);
        assert_eq!(Complete.merge(Unknown), Unknown);
        assert_eq!(Unknown.merge(Partial), Unknown);
        assert_eq!(Completeness::default(), Unknown);
    }

    #[test]
    fn only_exhaustion_keeps_a_result_complete() {
        assert!(!TerminationReason::Exhausted.implies_partial());
        for reason in [
            TerminationReason::Cancelled,
            TerminationReason::TimedOut,
            TerminationReason::RecordLimit,
            TerminationReason::OutputLimit,
            TerminationReason::EngineFailure,
            TerminationReason::Unknown,
        ] {
            assert!(reason.implies_partial(), "{reason} must be partial");
        }
        assert_eq!(TerminationReason::default(), TerminationReason::Unknown);
    }

    #[test]
    fn dissection_status_names_are_stable_labels() {
        assert_eq!(DissectionStatus::Dissected.as_str(), "dissected");
        assert_eq!(DissectionStatus::Truncated.as_str(), "truncated");
        assert_eq!(DissectionStatus::Malformed.as_str(), "malformed");
        assert_eq!(DissectionStatus::NotRequested.as_str(), "not_requested");
        assert_eq!(DissectionStatus::Unknown.as_str(), "unknown");
        assert!(!DissectionStatus::Unknown.original_length_known());
    }
}
