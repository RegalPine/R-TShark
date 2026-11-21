//! Capture identification: what the filesystem says plus what the engine measures.
use crate::services::MAX_FILTER_BYTES;
use pcap_contracts::CaptureRequest;
use pcap_domain::CaptureSource;
use pcap_ports::{
    AnalysisError, CaptureInfo, CaptureInfoPort, CaptureMetadata, CaptureMetadataReader,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Everything knowable about a capture before a single record is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureFacts {
    /// Measured from the filesystem: name, size and format signature.
    pub metadata: CaptureMetadata,
    /// Measured by the engine: record count and time bounds, best effort.
    pub info: CaptureInfo,
}

/// `capture_get_info`.
pub struct CaptureService {
    reader: Arc<dyn CaptureMetadataReader>,
    info: Option<Arc<dyn CaptureInfoPort>>,
}

impl CaptureService {
    pub fn new(reader: Arc<dyn CaptureMetadataReader>) -> Self {
        Self { reader, info: None }
    }

    /// Adds the engine-facing port that measures counts and time bounds.
    pub fn with_info_port(mut self, info: Arc<dyn CaptureInfoPort>) -> Self {
        self.info = Some(info);
        self
    }

    pub async fn execute(
        &self,
        request: &CaptureRequest,
        cancel: CancellationToken,
    ) -> Result<CaptureFacts, AnalysisError> {
        if request.capture_id.trim().is_empty() {
            return Err(AnalysisError::InvalidArgument(
                "capture_id must not be empty".into(),
            ));
        }
        if request.capture_id.len() > MAX_FILTER_BYTES {
            return Err(AnalysisError::InvalidArgument(
                "capture_id is unreasonably long".into(),
            ));
        }
        let metadata = self.reader.inspect(&request.capture_id)?;
        let info = match &self.info {
            // Without an engine-facing port nothing was measured, which is
            // reported as unknown rather than guessed from the file size.
            None => CaptureInfo::unknown(),
            Some(port) => match port
                .capture_info(&CaptureSource::new(request.capture_id.clone()), cancel)
                .await
            {
                Ok(info) => info,
                // A capture the engine cannot measure is still a capture the
                // filesystem described, so an unmeasurable scope is reported as
                // unknown. An access problem is not: hiding it would conceal
                // that the caller was pointed at something they may not read.
                Err(error) if propagates(error.kind()) => return Err(error),
                Err(_) => CaptureInfo::unknown(),
            },
        };
        Ok(CaptureFacts { metadata, info })
    }
}

/// True when an unmeasurable capture should not fail the whole request.
///
/// Access problems are the exception: refusing to report them would hide that a
/// caller was pointed at something they may not read.
fn propagates(kind: pcap_ports::AnalysisErrorKind) -> bool {
    use pcap_ports::AnalysisErrorKind as Kind;
    matches!(
        kind,
        Kind::AccessDenied | Kind::CaptureNotFound | Kind::UnsupportedFormat | Kind::Cancelled
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{FakeInfoPort, FakeReader, Recording};
    use pcap_domain::{ByteCount, CaptureFormat, Completeness, PacketCount, Timestamp};
    use pcap_ports::AnalysisErrorKind;

    fn request(id: &str) -> CaptureRequest {
        CaptureRequest::new(id)
    }

    fn service(recorder: Recording, info: Option<Arc<dyn CaptureInfoPort>>) -> CaptureService {
        let reader: Arc<dyn CaptureMetadataReader> = Arc::new(FakeReader::new(recorder.clone()));
        let service = CaptureService::new(reader);
        match info {
            Some(port) => service.with_info_port(port),
            None => service,
        }
    }

    #[tokio::test]
    async fn filesystem_facts_are_reported_without_an_engine() {
        let facts = service(Recording::default(), None)
            .execute(&request("captures/a.pcap"), CancellationToken::new())
            .await
            .expect("facts");
        assert_eq!(facts.metadata.file_name, "a.pcap");
        assert_eq!(facts.metadata.format, CaptureFormat::PcapNg);
        assert_eq!(facts.metadata.file_size, ByteCount(4096));
        assert_eq!(facts.info.completeness, Completeness::Unknown);
        assert_eq!(facts.info.packet_count, None, "nothing was measured");
    }

    #[tokio::test]
    async fn engine_facts_complete_the_picture() {
        let info: Arc<dyn CaptureInfoPort> = Arc::new(FakeInfoPort::measured());
        let facts = service(Recording::default(), Some(info))
            .execute(&request("captures/a.pcap"), CancellationToken::new())
            .await
            .expect("facts");
        assert_eq!(facts.info.packet_count, Some(PacketCount(42)));
        assert_eq!(facts.info.first_timestamp, Timestamp::micros(10));
        assert_eq!(facts.info.completeness, Completeness::Complete);
    }

    #[tokio::test]
    async fn an_unmeasurable_capture_stays_unknown() {
        let info: Arc<dyn CaptureInfoPort> = Arc::new(FakeInfoPort::failing(
            AnalysisError::TsharkUnavailable("no engine".into()),
        ));
        let facts = service(Recording::default(), Some(info))
            .execute(&request("captures/a.pcap"), CancellationToken::new())
            .await
            .expect("facts");
        assert_eq!(facts.info, CaptureInfo::unknown());
        assert_eq!(facts.metadata.file_name, "a.pcap");
    }

    #[tokio::test]
    async fn an_access_problem_is_never_swallowed() {
        let info: Arc<dyn CaptureInfoPort> = Arc::new(FakeInfoPort::failing(
            AnalysisError::AccessDenied("outside the root".into()),
        ));
        let error = service(Recording::default(), Some(info))
            .execute(&request("captures/a.pcap"), CancellationToken::new())
            .await
            .expect_err("access is denied");
        assert_eq!(error.kind(), AnalysisErrorKind::AccessDenied);
    }

    #[tokio::test]
    async fn a_denied_file_never_reaches_the_engine() {
        let recorder = Recording::default();
        let info: Arc<dyn CaptureInfoPort> = Arc::new(FakeInfoPort::measured());
        let error = service(recorder.clone(), Some(info))
            .execute(&request(""), CancellationToken::new())
            .await
            .expect_err("blank id");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        assert_eq!(recorder.engine_calls(), 0, "the engine was not started");
        let long = "x".repeat(MAX_FILTER_BYTES + 1);
        let error = service(recorder.clone(), None)
            .execute(&request(&long), CancellationToken::new())
            .await
            .expect_err("over-long id");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
    }

    #[tokio::test]
    async fn a_failure_of_the_filesystem_layer_propagates() {
        let reader: Arc<dyn CaptureMetadataReader> = Arc::new(FakeReader::denied());
        let error = CaptureService::new(reader)
            .execute(&request("secrets/a.pcap"), CancellationToken::new())
            .await
            .expect_err("outside the root");
        assert_eq!(error.kind(), AnalysisErrorKind::AccessDenied);
    }

    #[tokio::test]
    async fn the_cancellation_token_reaches_the_engine() {
        let recorder = Recording::default();
        let info: Arc<dyn CaptureInfoPort> = Arc::new(FakeInfoPort::measured());
        let token = CancellationToken::new();
        token.cancel();
        let error = service(recorder.clone(), Some(info))
            .execute(&request("captures/a.pcap"), token)
            .await
            .expect_err("a cancelled request stops");
        assert_eq!(error.kind(), AnalysisErrorKind::Cancelled);
    }
}
