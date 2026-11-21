//! Capture-facing ports: filesystem metadata and engine-measured capture facts.
use crate::AnalysisError;
use pcap_domain::{
    ByteCount, CaptureFormat, CaptureSource, Completeness, ContentHash, PacketCount, Timestamp,
};
use tokio_util::sync::CancellationToken;

/// Measured facts about a capture file, taken from the filesystem alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureMetadata {
    pub file_name: String,
    pub file_size: ByteCount,
    pub format: CaptureFormat,
    /// Content digest identifying the input version for traceability
    /// (PCAP-SD-002 §3.2). Absent when the reader does not compute one.
    pub content_hash: Option<ContentHash>,
}

pub trait CaptureMetadataReader: Send + Sync {
    fn inspect(&self, capture_path: &str) -> Result<CaptureMetadata, AnalysisError>;
}

/// Record count and time bounds measured by the analysis engine.
///
/// Values the engine could not measure stay absent instead of being guessed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureInfo {
    /// Total records the engine counted, absent when none could be counted.
    pub packet_count: Option<PacketCount>,
    pub first_timestamp: Timestamp,
    pub last_timestamp: Timestamp,
    /// How much of the capture the counts cover.
    pub completeness: Completeness,
}

impl CaptureInfo {
    pub fn unknown() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
pub trait CaptureInfoPort: Send + Sync {
    /// Best-effort measurement of the capture's time bounds over the records the
    /// engine could read within the configured budget.
    async fn capture_info(
        &self,
        source: &CaptureSource,
        cancel: CancellationToken,
    ) -> Result<CaptureInfo, AnalysisError>;
}
