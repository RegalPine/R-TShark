//! Record consumption with honest completeness.
//!
//! Every use case that measures a capture reads the same stream under the same
//! rules: good records fold into an accumulator, a single undecodable record is
//! counted and skipped, and a stop is reported with the reason that caused it so
//! the records already read are never lost.
use crate::execution::registry::ProgressReporter;
use futures::stream::BoxStream;
use futures::StreamExt;
use pcap_domain::{
    AnalysisResult, AnalysisScope, PacketCount, PacketRecord, TaskProgress, TerminationReason,
};
use pcap_ports::AnalysisError;

/// Classification of one stream error.
///
/// `Some(reason)` means consumption stopped but the records read so far remain
/// valid; `None` for [`is_record_defect`] records means the stream continues.
pub fn stop_reason(error: &AnalysisError) -> Option<TerminationReason> {
    match error {
        AnalysisError::Timeout => Some(TerminationReason::TimedOut),
        AnalysisError::Cancelled => Some(TerminationReason::Cancelled),
        AnalysisError::ResourceLimit(_) => Some(TerminationReason::OutputLimit),
        _ => None,
    }
}

/// True when one record failed to decode while the stream stays usable.
pub fn is_record_defect(error: &AnalysisError) -> bool {
    matches!(error, AnalysisError::ParseFailed(_))
}

/// Measured outcome of one consumption of a record stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub termination: TerminationReason,
    pub processed: PacketCount,
    pub failed: PacketCount,
}

impl ScanReport {
    fn record_success(&mut self, progress: Option<&ProgressReporter>) {
        self.processed = PacketCount(self.processed.get().saturating_add(1));
        if let Some(progress) = progress {
            progress.record_success();
        }
    }

    fn record_failure(&mut self, progress: Option<&ProgressReporter>) {
        self.failed = PacketCount(self.failed.get().saturating_add(1));
        if let Some(progress) = progress {
            progress.record_failure();
        }
    }

    /// Progress counters, where attempted records include the failed ones.
    pub fn progress(&self) -> TaskProgress {
        TaskProgress::new(
            PacketCount(self.processed.get().saturating_add(self.failed.get())),
            self.failed,
        )
    }

    /// Coverage report of the scope that was read.
    pub fn result(&self, scope: AnalysisScope) -> AnalysisResult {
        AnalysisResult::new(scope, self.processed, self.failed, self.termination)
    }
}

/// Folds a record stream into an accumulator.
///
/// `budget` is the number of records the caller agreed to absorb. One record
/// above it is still read so that hitting the budget is a measured fact rather
/// than an assumption: when the stream yields record `budget + 1`, the report
/// says `RecordLimit` instead of pretending the scope was exhausted.
pub async fn scan<F>(
    mut records: BoxStream<'_, Result<PacketRecord, AnalysisError>>,
    budget: Option<u64>,
    progress: Option<&ProgressReporter>,
    mut fold: F,
) -> Result<ScanReport, AnalysisError>
where
    F: FnMut(&PacketRecord),
{
    let mut report = ScanReport::default();
    let mut stopped = None;
    while let Some(item) = records.next().await {
        match item {
            Ok(record) => {
                if budget.is_some_and(|limit| report.processed.get() >= limit) {
                    stopped = Some(TerminationReason::RecordLimit);
                    break;
                }
                fold(&record);
                report.record_success(progress);
            }
            Err(error) if is_record_defect(&error) => report.record_failure(progress),
            Err(error) => {
                match stop_reason(&error) {
                    Some(reason) => {
                        stopped = Some(reason);
                        break;
                    }
                    // The engine refused the request outright: nothing about the
                    // partial records would be trustworthy, so the failure is
                    // reported instead of a result.
                    None => return Err(error),
                }
            }
        }
    }
    report.termination = stopped.unwrap_or(TerminationReason::Exhausted);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{record_with, records_of, stream_of, NON_UTF8};
    use pcap_domain::{ByteCount, Endpoint, PacketNumber};

    fn scope() -> AnalysisScope {
        AnalysisScope::new("captures/a.pcap")
    }

    #[tokio::test]
    async fn an_exhausted_stream_is_complete() {
        let mut seen = Vec::new();
        let report = scan(stream_of(records_of(3), None), None, None, |record| {
            seen.push(record.number)
        })
        .await
        .expect("scan");
        assert_eq!(
            report,
            ScanReport {
                termination: TerminationReason::Exhausted,
                processed: PacketCount(3),
                failed: PacketCount::zero(),
            }
        );
        assert_eq!(seen.len(), 3, "every record reached the accumulator");
        assert_eq!(report.result(scope()).completeness.to_string(), "complete");
    }

    #[tokio::test]
    async fn reaching_the_budget_is_measured_not_assumed() {
        let report = scan(stream_of(records_of(5), None), Some(4), None, |_| {})
            .await
            .expect("scan");
        assert_eq!(report.termination, TerminationReason::RecordLimit);
        assert_eq!(report.processed, PacketCount(4), "the probe is not folded");
        assert_eq!(report.result(scope()).completeness.to_string(), "partial");

        // Exactly the budget and nothing more: the scope really was exhausted.
        let exact = scan(stream_of(records_of(4), None), Some(4), None, |_| {})
            .await
            .expect("scan");
        assert_eq!(exact.termination, TerminationReason::Exhausted);
        assert_eq!(exact.processed, PacketCount(4));
    }

    #[tokio::test]
    async fn a_single_bad_record_does_not_stop_the_analysis() {
        let items = vec![
            Ok(record_with(1)),
            Err(AnalysisError::ParseFailed(NON_UTF8.into())),
            Ok(record_with(2)),
        ];
        let mut folded = 0;
        let report = scan(stream_of(items, None), None, None, |_| folded += 1)
            .await
            .expect("scan");
        assert_eq!(folded, 2, "the stream continued past the defect");
        assert_eq!(report.processed, PacketCount(2));
        assert_eq!(report.failed, PacketCount(1));
        assert_eq!(report.termination, TerminationReason::Exhausted);
        assert!(
            report.result(scope()).is_partial(),
            "a failure is not complete"
        );
    }

    #[tokio::test]
    async fn a_stop_keeps_the_records_already_read() {
        for (error, expected) in [
            (AnalysisError::Timeout, TerminationReason::TimedOut),
            (AnalysisError::Cancelled, TerminationReason::Cancelled),
            (
                AnalysisError::ResourceLimit("output limit".into()),
                TerminationReason::OutputLimit,
            ),
        ] {
            let report = scan(
                stream_of(records_of(2), Some(error.clone())),
                None,
                None,
                |_| {},
            )
            .await
            .expect("scan");
            assert_eq!(report.termination, expected, "reason of {error:?}");
            assert_eq!(report.processed, PacketCount(2), "records survive");
        }
    }

    #[tokio::test]
    async fn a_refused_request_propagates_instead_of_reporting_a_result() {
        for error in [
            AnalysisError::AccessDenied("outside root".into()),
            AnalysisError::CaptureNotFound("gone".into()),
            AnalysisError::TsharkUnavailable("tshark".into()),
        ] {
            let failure = scan(
                stream_of(records_of(2), Some(error.clone())),
                None,
                None,
                |_| {},
            )
            .await
            .expect_err("the request failed");
            assert_eq!(failure, error);
        }
    }

    #[tokio::test]
    async fn progress_is_reported_while_records_are_read() {
        let reporter = ProgressReporter::default();
        let items = vec![
            Ok(record_with(1)),
            Err(AnalysisError::ParseFailed("bad".into())),
            Ok(record_with(2)),
        ];
        scan(stream_of(items, None), None, Some(&reporter), |_| {})
            .await
            .expect("scan");
        let live = reporter.snapshot();
        assert_eq!(live.records_processed(), 3, "attempted records count");
        assert_eq!(live.records_failed(), 1);
    }

    #[test]
    fn error_classification_is_exhaustive_for_the_stopping_cases() {
        assert_eq!(
            stop_reason(&AnalysisError::Timeout),
            Some(TerminationReason::TimedOut)
        );
        assert!(stop_reason(&AnalysisError::InvalidArgument("x".into())).is_none());
        assert!(is_record_defect(&AnalysisError::ParseFailed("x".into())));
        assert!(!is_record_defect(&AnalysisError::Cancelled));
    }

    #[test]
    fn progress_and_totals_stay_consistent() {
        let report = ScanReport {
            termination: TerminationReason::Exhausted,
            processed: PacketCount(7),
            failed: PacketCount(2),
        };
        let progress = report.progress();
        assert_eq!(progress, TaskProgress::new(PacketCount(9), PacketCount(2)));
        let result = report.result(AnalysisScope::new("a.pcap").with_record_limit(Some(9)));
        assert_eq!(result.records_processed, PacketCount(7));
        assert_eq!(result.scope.record_limit, Some(9));
    }

    #[test]
    fn classification_never_depends_on_message_text() {
        let lookalike = AnalysisError::ParseFailed("execution timed out".into());
        assert!(is_record_defect(&lookalike));
        assert!(stop_reason(&lookalike).is_none());
        let endpoint = Endpoint::network("10.0.0.1", Some(1));
        assert_eq!(endpoint.display(), "10.0.0.1:1");
        assert_eq!(record_with(1).captured_length, ByteCount(60));
        assert_eq!(PacketNumber::new(1).expect("valid").get(), 1);
    }
}
