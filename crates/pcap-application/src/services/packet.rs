//! Record pages and single-frame dissection: `packet_list`, `packet_search`
//! and `packet_get_detail`.
//!
//! A page is filled by counting what the stream delivered, never by asking the
//! engine for a slice it does not offer. The reader consumes exactly the records
//! the page needs plus one more, so `has_more` is a measured fact.
use crate::execution::scan::{is_record_defect, stop_reason};
use crate::services::{record_stream, AggregateLimits, RequestScope};
use futures::StreamExt;
use pcap_contracts::{PacketDetailRequest, PacketPageRequest};
use pcap_domain::{
    AnalysisResult, CaptureSource, PacketCount, PacketDetail, PacketNumber, PacketRecord,
    TerminationReason,
};
use pcap_ports::{AnalysisError, PacketAnalyzer, PacketDetailAnalyzer};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// One page of records with the coverage its reading measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketPage {
    pub records: Vec<PacketRecord>,
    pub offset: u64,
    pub limit: u64,
    /// True when the engine delivered a record beyond the requested page.
    pub has_more: bool,
    pub result: AnalysisResult,
}

impl PacketPage {
    pub fn page_size(&self) -> usize {
        self.records.len()
    }

    /// Frame numbers in page order, used by the protocol layer for its rows.
    pub fn frame_numbers(&self) -> Vec<u64> {
        self.records
            .iter()
            .map(|record| record.number.get())
            .collect()
    }
}

/// Paging and per-frame dissection over one capture.
pub struct PacketService {
    analyzer: Arc<dyn PacketAnalyzer>,
    detail: Arc<dyn PacketDetailAnalyzer>,
    limits: AggregateLimits,
}

impl PacketService {
    pub fn new(analyzer: Arc<dyn PacketAnalyzer>, detail: Arc<dyn PacketDetailAnalyzer>) -> Self {
        Self {
            analyzer,
            detail,
            limits: AggregateLimits::default(),
        }
    }

    pub fn with_limits(mut self, limits: AggregateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// A page of the records the engine reports for the requested scope.
    pub async fn list(
        &self,
        request: &PacketPageRequest,
        cancel: CancellationToken,
    ) -> Result<PacketPage, AnalysisError> {
        self.page(request, None, cancel).await
    }

    /// A page of records matching a filter the client wrote.
    ///
    /// The filter text is validated but never rewritten: the engine is the
    /// authority on whether an expression means anything.
    pub async fn search(
        &self,
        request: &PacketPageRequest,
        cancel: CancellationToken,
    ) -> Result<PacketPage, AnalysisError> {
        if request
            .display_filter
            .as_deref()
            .is_none_or(|filter| filter.trim().is_empty())
        {
            return Err(AnalysisError::InvalidArgument(
                "display_filter is required for a search".into(),
            ));
        }
        self.page(request, None, cancel).await
    }

    /// Decoded protocol tree of one frame.
    pub async fn detail(
        &self,
        request: &PacketDetailRequest,
        cancel: CancellationToken,
    ) -> Result<PacketDetail, AnalysisError> {
        if request.capture_id.trim().is_empty() {
            return Err(AnalysisError::InvalidArgument(
                "capture_id must not be empty".into(),
            ));
        }
        let frame = PacketNumber::new(request.frame_number).map_err(crate::error::domain_error)?;
        let scope =
            RequestScope::from_parts(request.capture_id.clone(), None, Default::default(), None);
        scope.validate()?;
        self.detail
            .detail(
                &CaptureSource::new(request.capture_id.clone()),
                frame.get(),
                cancel,
            )
            .await
    }

    async fn page(
        &self,
        request: &PacketPageRequest,
        required: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<PacketPage, AnalysisError> {
        let scope = RequestScope::from_parts(
            request.capture_id.clone(),
            request.display_filter.clone(),
            request.time_range.clone(),
            request.endpoint.clone(),
        );
        let filter = scope.engine_filter(required)?;
        let window = self.limits.page_window(request.offset, request.limit)?;
        let mut stream = record_stream(
            self.analyzer.as_ref(),
            &scope.source,
            filter.clone(),
            Some(window),
            cancel,
        );
        let mut page: Vec<PacketRecord> = Vec::with_capacity(request.limit as usize);
        let mut skipped: u64 = 0;
        let mut processed: u64 = 0;
        let mut failed: u64 = 0;
        let mut read: u64 = 0;
        let mut has_more = false;
        let mut termination = TerminationReason::Exhausted;
        while let Some(item) = stream.next().await {
            match item {
                Ok(record) => {
                    read = read.saturating_add(1);
                    processed = processed.saturating_add(1);
                    if skipped < request.offset {
                        skipped = skipped.saturating_add(1);
                    } else if page.len() as u64 >= request.limit {
                        // The record past the end of the page is what proves
                        // that more records exist.
                        has_more = true;
                        break;
                    } else {
                        page.push(record);
                    }
                    if read >= window
                        && (skipped < request.offset || (page.len() as u64) < request.limit)
                    {
                        // The reading window ran out before the page was filled.
                        termination = TerminationReason::RecordLimit;
                        break;
                    }
                }
                Err(error) if is_record_defect(&error) => {
                    read = read.saturating_add(1);
                    failed = failed.saturating_add(1);
                    if read >= window && (page.len() as u64) < request.limit {
                        termination = TerminationReason::RecordLimit;
                        break;
                    }
                }
                Err(error) => match stop_reason(&error) {
                    Some(reason) => {
                        termination = reason;
                        break;
                    }
                    None => return Err(error),
                },
            }
        }
        // Records the page did not use were still read and measured; counting
        // them keeps the reported totals about the scope, not about the slice.
        // `processed` only ever counted records that decoded, so it is reported
        // as it stands: subtracting the defects would discount a good record for
        // every bad one that came before it.
        let result = AnalysisResult::new(
            scope.scope(filter.as_deref(), Some(window)),
            PacketCount(processed),
            PacketCount(failed),
            termination,
        );
        Ok(PacketPage {
            records: page,
            offset: request.offset,
            limit: request.limit,
            has_more,
            result,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{
        record_at, stream_failure, FailedDetail, FakeAnalyzer, FakeDetail, Recording,
    };
    use pcap_contracts::TimeRange;
    use pcap_domain::{Completeness, Endpoint, Timestamp};
    use pcap_ports::AnalysisErrorKind;

    fn records(count: u64) -> Vec<PacketRecord> {
        (1..=count)
            .map(|index| record_at(index, 1_700_000_000_000_000 + index as i64))
            .collect()
    }

    fn service(items: Vec<Result<PacketRecord, AnalysisError>>) -> (PacketService, Recording) {
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> =
            Arc::new(FakeAnalyzer::replaying(items).with_recording(recorder.clone()));
        let detail: Arc<dyn PacketDetailAnalyzer> = Arc::new(FakeDetail::one_layer());
        (
            PacketService::new(Arc::clone(&analyzer), detail).with_limits(AggregateLimits {
                max_page_size: 10,
                max_offset: 100,
                ..AggregateLimits::default()
            }),
            recorder,
        )
    }

    fn request(offset: u64, limit: u64) -> PacketPageRequest {
        PacketPageRequest::new("captures/a.pcap")
            .with_page(pcap_contracts::PageRequest::new(offset, limit))
    }

    #[tokio::test]
    async fn a_page_reports_the_records_it_read() {
        let (service, recorder) = service(records_of_results(4));
        let page = service
            .list(&request(0, 3), CancellationToken::new())
            .await
            .expect("page");
        assert_eq!(page.frame_numbers(), vec![1, 2, 3]);
        assert!(page.has_more, "a fourth record was delivered");
        assert_eq!(page.result.records_processed, PacketCount(4));
        assert_eq!(page.result.completeness, Completeness::Complete);
        // The engine was asked for the page plus one probe record.
        assert_eq!(recorder.queries()[0].record_limit, Some(4));
    }

    #[tokio::test]
    async fn an_offset_skips_without_changing_the_scope() {
        let (service, recorder) = service(records_of_results(5));
        let page = service
            .list(&request(2, 2), CancellationToken::new())
            .await
            .expect("page");
        assert_eq!(page.frame_numbers(), vec![3, 4]);
        assert!(page.has_more);
        assert_eq!(recorder.queries()[0].record_limit, Some(5));
        assert_eq!(page.result.records_processed, PacketCount(5));
    }

    #[tokio::test]
    async fn a_short_final_page_claims_no_more_records() {
        let (service, _recorder) = service(records_of_results(3));
        let page = service
            .list(&request(0, 5), CancellationToken::new())
            .await
            .expect("page");
        assert_eq!(page.page_size(), 3);
        assert!(!page.has_more);
        assert_eq!(page.result.completeness, Completeness::Complete);
        let beyond = service
            .list(&request(3, 2), CancellationToken::new())
            .await
            .expect("empty page");
        assert!(
            beyond.records.is_empty(),
            "nothing lies past the last record"
        );
        assert!(!beyond.has_more);
    }

    #[tokio::test]
    async fn pages_out_of_bounds_are_refused_before_the_engine_runs() {
        let (service, recorder) = service(records_of_results(2));
        for (offset, limit) in [(0, 0), (0, 11), (101, 5)] {
            let error = service
                .list(&request(offset, limit), CancellationToken::new())
                .await
                .expect_err("out of bounds");
            assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument, "{error}");
        }
        assert!(recorder.queries().is_empty(), "the engine was not asked");
    }

    #[tokio::test]
    async fn a_search_requires_a_filter_and_passes_it_through() {
        let (service, recorder) = service(records_of_results(1));
        let error = service
            .search(&request(0, 10), CancellationToken::new())
            .await
            .expect_err("no filter");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        let filtered = request(0, 10).with_filter(Some("tcp.port == 443".into()));
        let page = service
            .search(&filtered, CancellationToken::new())
            .await
            .expect("page");
        assert_eq!(page.result.scope.filter.as_deref(), Some("tcp.port == 443"));
        assert_eq!(
            recorder.queries()[0].filter.as_deref(),
            Some("tcp.port == 443")
        );
        let oversized = request(0, 10).with_filter(Some(format!(
            "ip.addr == 10.0.0.1 && {}",
            "x".repeat(2_100)
        )));
        let error = service
            .search(&oversized, CancellationToken::new())
            .await
            .expect_err("over-budget filter");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
    }

    #[tokio::test]
    async fn a_time_window_is_composed_server_side() {
        let (service, recorder) = service(records_of_results(1));
        let scoped = PacketPageRequest::new("captures/a.pcap")
            .with_time_range(TimeRange::new("1795161600", Some("1795162200".into())))
            .with_endpoint("192.0.2.10:443")
            .with_page(pcap_contracts::PageRequest::new(0, 5));
        service
            .list(&scoped, CancellationToken::new())
            .await
            .expect("page");
        let filter = recorder.queries()[0].filter.clone().expect("composed");
        assert!(
            filter.contains("frame.time_epoch >= 1795161600"),
            "{filter}"
        );
        assert!(filter.contains("frame.time_epoch < 1795162200"), "{filter}");
        assert!(filter.contains("ip.addr == 192.0.2.10"), "{filter}");
    }

    #[tokio::test]
    async fn a_undecodable_record_is_counted_not_fatal() {
        let mut items = records_of_results(3);
        items.insert(
            1,
            stream_failure(AnalysisError::ParseFailed("bad line".into())),
        );
        let (service, _recorder) = service(items);
        let page = service
            .list(&request(0, 3), CancellationToken::new())
            .await
            .expect("page");
        assert_eq!(page.frame_numbers(), vec![1, 2, 3], "the page stayed full");
        assert_eq!(page.result.records_failed, PacketCount(1));
        assert_eq!(
            page.result.records_processed,
            PacketCount(3),
            "a defect is counted beside the records that decoded, not off them"
        );
        assert_eq!(page.result.completeness, Completeness::Partial);
    }

    #[tokio::test]
    async fn a_window_that_runs_out_reports_a_record_limit() {
        // Every record the engine sent is undecodable, so the page stays empty.
        let items = vec![
            stream_failure(AnalysisError::ParseFailed("bad".into())),
            stream_failure(AnalysisError::ParseFailed("bad".into())),
            stream_failure(AnalysisError::ParseFailed("bad".into())),
        ];
        let (service, _recorder) = service(items);
        let page = service
            .list(&request(0, 2), CancellationToken::new())
            .await
            .expect("page");
        assert!(page.records.is_empty());
        assert_eq!(
            page.result.termination_reason,
            TerminationReason::RecordLimit
        );
        assert_eq!(page.result.records_failed, PacketCount(3));
        assert!(!page.has_more, "nothing was measured past the window");
    }

    #[tokio::test]
    async fn a_stop_keeps_the_page_read_so_far() {
        for (error, reason) in [
            (AnalysisError::Timeout, TerminationReason::TimedOut),
            (AnalysisError::Cancelled, TerminationReason::Cancelled),
            (
                AnalysisError::ResourceLimit("output limit".into()),
                TerminationReason::OutputLimit,
            ),
        ] {
            let items = vec![
                Ok(record_at(1, 1)),
                Ok(record_at(2, 2)),
                stream_failure(error),
            ];
            let (service, _recorder) = service(items);
            let page = service
                .list(&request(0, 5), CancellationToken::new())
                .await
                .expect("page");
            assert_eq!(page.page_size(), 2, "{reason} keeps read records");
            assert_eq!(page.result.termination_reason, reason);
            assert_eq!(page.result.completeness, Completeness::Partial);
        }
    }

    #[tokio::test]
    async fn a_refused_request_is_not_reported_as_a_page() {
        let items = vec![
            Ok(record_at(1, 1)),
            stream_failure(AnalysisError::CaptureNotFound("gone".into())),
        ];
        let (service, _recorder) = service(items);
        let error = service
            .list(&request(0, 5), CancellationToken::new())
            .await
            .expect_err("the capture is not there");
        assert_eq!(error.kind(), AnalysisErrorKind::CaptureNotFound);
    }

    #[tokio::test]
    async fn detail_returns_the_typed_tree_it_was_given() {
        let detail: Arc<dyn PacketDetailAnalyzer> = Arc::new(FakeDetail::one_layer());
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(vec![]));
        let service = PacketService::new(analyzer, detail);
        let decoded = service
            .detail(
                &PacketDetailRequest::new("captures/a.pcap", 3),
                CancellationToken::new(),
            )
            .await
            .expect("detail");
        assert_eq!(decoded.frame_number, PacketNumber::new(3).expect("valid"));
        assert_eq!(decoded.layers[0].name, "frame");
        assert_eq!(decoded.completeness, Completeness::Complete);
    }

    #[tokio::test]
    async fn detail_refuses_an_unknown_frame_and_a_blank_capture() {
        let (service, _recorder) = service(vec![]);
        let error = service
            .detail(
                &PacketDetailRequest::new("captures/a.pcap", 0),
                CancellationToken::new(),
            )
            .await
            .expect_err("frame zero");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        let error = service
            .detail(&PacketDetailRequest::new("  ", 1), CancellationToken::new())
            .await
            .expect_err("blank capture");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        let failing: Arc<dyn PacketDetailAnalyzer> =
            Arc::new(FailedDetail(AnalysisError::ParseFailed("truncated".into())));
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(FakeAnalyzer::replaying(vec![]));
        let error = PacketService::new(analyzer, failing)
            .detail(
                &PacketDetailRequest::new("a.pcap", 1),
                CancellationToken::new(),
            )
            .await
            .expect_err("decode failed");
        assert_eq!(error.kind(), AnalysisErrorKind::ParseFailed);
    }

    #[tokio::test]
    async fn cancellation_reaches_the_engine_and_keeps_the_page_read() {
        let recorder = Recording::default();
        let analyzer: Arc<dyn PacketAnalyzer> = Arc::new(
            FakeAnalyzer::waiting_for_cancel(vec![Ok(record_at(1, 1))])
                .with_recording(recorder.clone()),
        );
        let detail: Arc<dyn PacketDetailAnalyzer> = Arc::new(FakeDetail::one_layer());
        let service = PacketService::new(analyzer, detail);
        let token = CancellationToken::new();
        token.cancel();
        let page = service
            .list(&request(0, 10), token.clone())
            .await
            .expect("a cancelled page is still a page");
        assert_eq!(page.page_size(), 1, "the record read before the stop stays");
        assert_eq!(page.result.termination_reason, TerminationReason::Cancelled);
        assert_eq!(page.result.completeness, Completeness::Partial);
        assert!(
            recorder.tokens()[0].is_cancelled(),
            "the engine was handed the caller's token"
        );
    }

    fn records_of_results(count: u64) -> Vec<Result<PacketRecord, AnalysisError>> {
        records(count).into_iter().map(Ok).collect()
    }

    #[test]
    fn endpoint_helpers_expose_the_page_shape() {
        assert_eq!(
            Endpoint::network("10.0.0.1", Some(80)).display(),
            "10.0.0.1:80"
        );
        assert_eq!(Timestamp::micros(1).as_micros(), Some(1));
    }
}
