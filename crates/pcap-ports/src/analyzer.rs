//! Streaming packet ports. Records leave the engine as a bounded stream so that
//! use cases never hold an entire capture in memory.
use crate::AnalysisError;
use futures::stream::BoxStream;
use pcap_domain::{CaptureSource, PacketDetail, PacketRecord};
use tokio_util::sync::CancellationToken;

/// Scope of one record stream request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketStreamQuery {
    pub source: CaptureSource,
    /// Hard cap on the number of records the engine may emit. `None` lets the
    /// engine read to the end of the capture. Callers that need to know whether
    /// more records exist request one record above their own limit.
    pub record_limit: Option<u64>,
    /// Display filter, validated by the caller. Adapters pass it to the engine
    /// as a single argument and never interpolate it into a shell command.
    pub filter: Option<String>,
}

impl PacketStreamQuery {
    pub fn new(source: CaptureSource) -> Self {
        Self {
            source,
            record_limit: None,
            filter: None,
        }
    }

    pub fn with_record_limit(mut self, record_limit: Option<u64>) -> Self {
        self.record_limit = record_limit;
        self
    }

    pub fn with_filter(mut self, filter: Option<String>) -> Self {
        self.filter = filter;
        self
    }
}

pub trait PacketAnalyzer: Send + Sync {
    /// Emits decoded records as the engine produces them, applying back pressure
    /// through a bounded channel. The stream ends after the final record, or with
    /// one trailing `Err` item when the engine fails, exceeds a limit, times out
    /// or is cancelled. A trailing timeout or cancellation error still carries the
    /// records that were produced before it.
    fn summarize_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> BoxStream<'_, Result<PacketRecord, AnalysisError>>;
}

/// Collects a record stream for use cases that genuinely need the whole result.
pub async fn collect_records<S>(stream: S) -> Result<Vec<PacketRecord>, AnalysisError>
where
    S: futures::Stream<Item = Result<PacketRecord, AnalysisError>> + Unpin,
{
    use futures::TryStreamExt;
    stream.try_collect().await
}

#[async_trait::async_trait]
pub trait PacketDetailAnalyzer: Send + Sync {
    /// Decodes one frame into a typed protocol tree.
    async fn detail(
        &self,
        source: &CaptureSource,
        frame_number: u64,
        cancel: CancellationToken,
    ) -> Result<PacketDetail, AnalysisError>;
}
