//! Result scope and completeness reporting shared by every analysis use case.
use crate::shared::value_objects::{Completeness, PacketCount, TerminationReason};
use std::fmt;

/// What an analysis was asked to cover, recorded so numbers can be re-read later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalysisScope {
    pub capture_id: String,
    pub filter: Option<String>,
    pub record_limit: Option<u64>,
    pub time_range: Option<(i64, i64)>,
}

impl AnalysisScope {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            filter: None,
            record_limit: None,
            time_range: None,
        }
    }

    pub fn with_filter(mut self, filter: Option<String>) -> Self {
        self.filter = filter.filter(|value| !value.trim().is_empty());
        self
    }

    pub fn with_record_limit(mut self, limit: Option<u64>) -> Self {
        self.record_limit = limit;
        self
    }

    /// Left-closed, right-open window in microseconds since the epoch.
    pub fn with_time_range(mut self, start_micros: i64, end_micros: i64) -> Self {
        self.time_range = Some((start_micros, end_micros));
        self
    }

    pub const fn has_time_range(&self) -> bool {
        self.time_range.is_some()
    }
}

impl fmt::Display for AnalysisScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "capture={}", self.capture_id)?;
        if let Some(filter) = &self.filter {
            write!(f, ", filter={filter}")?;
        }
        if let Some(limit) = self.record_limit {
            write!(f, ", limit={limit}")?;
        }
        if let Some((start, end)) = self.time_range {
            write!(f, ", time=[{start},{end})")?;
        }
        Ok(())
    }
}

/// Measured coverage of an analysis result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalysisResult {
    pub completeness: Completeness,
    pub records_processed: PacketCount,
    pub records_failed: PacketCount,
    pub termination_reason: TerminationReason,
    pub scope: AnalysisScope,
}

impl AnalysisResult {
    /// Builds the report for one completed consumption of a scope.
    pub fn new(
        scope: AnalysisScope,
        records_processed: PacketCount,
        records_failed: PacketCount,
        termination_reason: TerminationReason,
    ) -> Self {
        let completeness = if termination_reason.implies_partial() || records_failed.get() > 0 {
            Completeness::Partial
        } else {
            Completeness::Complete
        };
        Self {
            completeness,
            records_processed,
            records_failed,
            termination_reason,
            scope,
        }
    }

    /// Reports a different end of reading, re-deriving the coverage it implies.
    ///
    /// An aggregator that could not report everything it measured declares an
    /// output limit here; completeness is never left claiming what the new
    /// reason contradicts.
    #[must_use]
    pub fn with_termination(self, termination_reason: TerminationReason) -> Self {
        Self::new(
            self.scope,
            self.records_processed,
            self.records_failed,
            termination_reason,
        )
    }

    /// Report for a scope that could not be measured at all.
    pub fn unknown(scope: AnalysisScope, termination_reason: TerminationReason) -> Self {
        Self {
            completeness: Completeness::Unknown,
            records_processed: PacketCount::zero(),
            records_failed: PacketCount::zero(),
            termination_reason,
            scope,
        }
    }

    pub const fn is_partial(&self) -> bool {
        !matches!(self.completeness, Completeness::Complete)
    }

    pub const fn records_failed(&self) -> u64 {
        self.records_failed.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> AnalysisScope {
        AnalysisScope::new("captures/a.pcap")
            .with_filter(Some("tcp".into()))
            .with_record_limit(Some(1000))
    }

    #[test]
    fn exhausted_and_error_free_runs_are_complete() {
        let result = AnalysisResult::new(
            scope(),
            PacketCount(10),
            PacketCount::zero(),
            TerminationReason::Exhausted,
        );
        assert_eq!(result.completeness, Completeness::Complete);
        assert!(!result.is_partial());
    }

    #[test]
    fn any_early_stop_or_failure_is_partial() {
        for reason in [
            TerminationReason::RecordLimit,
            TerminationReason::OutputLimit,
            TerminationReason::Cancelled,
            TerminationReason::TimedOut,
            TerminationReason::EngineFailure,
            TerminationReason::Unknown,
        ] {
            let result = AnalysisResult::new(scope(), PacketCount(10), PacketCount::zero(), reason);
            assert_eq!(
                result.completeness,
                Completeness::Partial,
                "reason {reason} must be partial"
            );
        }
        let failed = AnalysisResult::new(
            scope(),
            PacketCount(10),
            PacketCount(1),
            TerminationReason::Exhausted,
        );
        assert_eq!(failed.completeness, Completeness::Partial);
        assert_eq!(failed.records_failed(), 1);
    }

    #[test]
    fn unmeasurable_scopes_stay_unknown() {
        let result = AnalysisResult::unknown(scope(), TerminationReason::EngineFailure);
        assert_eq!(result.completeness, Completeness::Unknown);
        assert_eq!(result.records_processed, PacketCount::zero());
        assert!(result.is_partial());
    }

    #[test]
    fn blank_filters_do_not_appear_in_the_scope() {
        let scope = AnalysisScope::new("a.pcap").with_filter(Some("   ".into()));
        assert_eq!(scope.filter, None);
        assert_eq!(scope.to_string(), "capture=a.pcap");
    }

    #[test]
    fn scopes_render_every_constraint() {
        let scope = scope().with_time_range(1_700_000_000_000_000, 1_700_000_060_000_000);
        assert!(scope.has_time_range());
        assert_eq!(
            scope.to_string(),
            "capture=captures/a.pcap, filter=tcp, limit=1000, time=[1700000000000000,1700000060000000)"
        );
    }
}
