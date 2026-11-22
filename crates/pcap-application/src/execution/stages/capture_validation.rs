//! STG-001: capture validation (PCAP-SD-008 §6.1 STG-001, PCAP-PLAN-001 A5.1).
//!
//! The first stage answers the question every later one depends on: is the
//! capture there and readable at all? It wraps the filesystem metadata port
//! and files what it measured under the run workspace's capture key. The
//! blocking `inspect` runs off the async worker threads, so a slow disk never
//! stalls a task that is merely waiting to start.
use crate::execution::artifacts::keys;
use pcap_domain::{ArtifactKind, StageKind};
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, CaptureMetadataReader, StageContext,
    StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Validates the capture through the metadata port and files the facts.
pub struct CaptureValidationStage {
    reader: Arc<dyn CaptureMetadataReader>,
}

impl CaptureValidationStage {
    pub fn new(reader: Arc<dyn CaptureMetadataReader>) -> Self {
        Self { reader }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for CaptureValidationStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::CaptureValidation)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::CaptureMetadata]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        Vec::new()
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let capture_id = context.scope.capture_id.clone();
        let reader = Arc::clone(&self.reader);
        let metadata = tokio::task::spawn_blocking(move || reader.inspect(&capture_id))
            .await
            .map_err(|join| {
                AnalysisError::Internal(format!("capture inspection failed: {join}"))
            })??;
        context
            .values
            .put(keys::CAPTURE_METADATA, Arc::new(metadata));
        let handle = crate::execution::stages::memory_handle(
            &context,
            keys::CAPTURE_METADATA,
            ArtifactKind::CaptureMetadata,
        );
        Ok(StageOutcome::completed(vec![handle]))
    }
}
