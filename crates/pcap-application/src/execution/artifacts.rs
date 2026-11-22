//! The per-run workspace the stages exchange artifacts through
//! (PCAP-PLAN-001 A5.1, PCAP-SD-008 §10).
//!
//! One run owns one [`RunArtifacts`]; the plan names the handles, this store
//! moves the values (DR-021: all in memory, keyed references, no copied
//! datasets — every stage files its outcome once and later stages read the
//! same `Arc`). The keys are fixed by the stages' own modules, so a missing
//! or mistyped value is a wiring bug and fails loudly instead of degrading.
use crate::detection::DetectionRequest;
use pcap_ports::{AnalysisError, ArtifactValues};
use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The keys the nine stages file their artifacts under (PCAP-SD-008 §10.2).
///
/// One key per artifact, owned by its producing stage; a consumer names the
/// key, the kind and the producer it expects, and the plan checks that
/// contract before anything runs (A5.2).
pub mod keys {
    /// STG-001: the capture the run speaks about.
    pub const CAPTURE_METADATA: &str = "capture-metadata";
    /// STG-002: the records the one engine reading absorbed.
    pub const RECORDS: &str = "records";
    /// STG-002: the same reading in the observation decode.
    pub const OBSERVATIONS: &str = "observations";
    /// STG-003: ranked flows with the behaviour facts attached.
    pub const FLOWS: &str = "flows";
    /// STG-004: reconstructed transport sessions.
    pub const SESSIONS: &str = "sessions";
    /// STG-005: correlated protocol exchanges.
    pub const EXCHANGES: &str = "exchanges";
    /// STG-006: the rule set's verdict over the facts.
    pub const ANOMALIES: &str = "anomalies";
    /// STG-007: the diagnosis.
    pub const DIAGNOSIS: &str = "diagnosis";
    /// STG-008: the ordered timeline.
    pub const TIMELINE: &str = "timeline";
    /// STG-009: the composed report.
    pub const REPORT: &str = "report";
    /// The run's request-shaped inputs; no stage produces this (A5.2).
    pub const RUN_PARAMETERS: &str = "run-parameters";
}

/// What a run carries besides artifacts: the inputs the plan builder resolved
/// from the tool request (A5.2). Not an artifact — no stage produces it — so
/// it rides the same store under its own key and every stage that needs a
/// client choice reads it from there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunParameters {
    /// The detection the anomaly stage judges under (protocol and type
    /// filters included).
    pub detection: DetectionRequest,
    /// The flow stage's ranking width.
    pub flow_top_n: usize,
    /// The session stage's ranking width.
    pub session_top_n: usize,
    /// The report stage's rendering format, when a client named one.
    pub file_format: Option<String>,
}

/// One run's artifact workspace: the typed values behind the handles.
#[derive(Default)]
pub struct RunArtifacts {
    values: Mutex<HashMap<String, Arc<dyn Any + Send + Sync>>>,
}

impl RunArtifacts {
    /// An empty workspace; the plan builder files the run parameters before
    /// the first stage runs.
    pub fn new() -> Self {
        Self::default()
    }

    /// Files one artifact under the key its stage owns.
    pub fn put<T: Any + Send + Sync>(&self, key: &str, value: Arc<T>) {
        if let Ok(mut values) = self.values.lock() {
            values.insert(key.to_owned(), value);
        }
    }

    /// Reads one artifact, typed. A missing value or a mistyped one is an
    /// internal wiring error, not a data condition: the plan validated the
    /// contract before anything ran (A5.2).
    pub fn take<T: Any + Send + Sync>(&self, key: &str) -> Result<Arc<T>, AnalysisError> {
        let value = self.get(key).ok_or_else(|| {
            AnalysisError::Internal(format!("artifact {key:?} was never produced"))
        })?;
        value.downcast::<T>().map_err(|_| {
            AnalysisError::Internal(format!("artifact {key:?} is not the expected type"))
        })
    }

    /// Reads one optional artifact. `None` means the producing stage stated a
    /// gap (an unwired observation port, say) — the consumer's own vocabulary
    /// carries that distinction, so this stays typed and honest (§18.2).
    pub fn find<T: Any + Send + Sync>(&self, key: &str) -> Option<Arc<T>> {
        self.get(key)?.downcast::<T>().ok()
    }

    /// Takes the run parameters, which the plan builder always files.
    pub fn parameters(&self) -> Result<Arc<RunParameters>, AnalysisError> {
        self.take::<RunParameters>(keys::RUN_PARAMETERS)
    }
}

/// Typed read through the trait object a [`StageContext`] carries
/// (PCAP-SD-008 §10.4).
///
/// [`RunArtifacts::take`] is the direct path when the caller owns the store;
/// a stage only sees `Arc<dyn ArtifactValues>`, so these free functions
/// downcast through the trait. The error vocabulary matches the store's: a
/// missing value or a mistyped one is an internal wiring error, never a data
/// condition, because the plan checked the contract before anything ran.
pub fn take<T: Any + Send + Sync>(
    values: &dyn ArtifactValues,
    key: &str,
) -> Result<Arc<T>, AnalysisError> {
    let value = values
        .get(key)
        .ok_or_else(|| AnalysisError::Internal(format!("artifact {key:?} was never produced")))?;
    value
        .downcast::<T>()
        .map_err(|_| AnalysisError::Internal(format!("artifact {key:?} is not the expected type")))
}

/// The optional read: `None` means the producing stage stated a gap (an
/// unwired observation port, say) and the consumer's own vocabulary carries
/// the none-versus-empty distinction (PCAP-SD-008 §18.2).
pub fn find<T: Any + Send + Sync>(values: &dyn ArtifactValues, key: &str) -> Option<Arc<T>> {
    values.get(key)?.downcast::<T>().ok()
}

impl ArtifactValues for RunArtifacts {
    fn put(&self, key: &str, value: Arc<dyn Any + Send + Sync>) {
        if let Ok(mut values) = self.values.lock() {
            values.insert(key.to_owned(), value);
        }
    }

    fn get(&self, key: &str) -> Option<Arc<dyn Any + Send + Sync>> {
        self.values.lock().ok()?.get(key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_artifact_round_trips_through_the_typed_store() {
        let store = RunArtifacts::new();
        store.put(keys::FLOWS, Arc::new(Vec::<u32>::from([1, 2, 3])));
        let flows = store.take::<Vec<u32>>(keys::FLOWS).expect("filed");
        assert_eq!(flows.len(), 3);
        assert!(store.find::<String>(keys::FLOWS).is_none(), "wrong type");
    }

    #[test]
    fn a_missing_artifact_is_an_internal_error_not_a_default() {
        let store = RunArtifacts::new();
        let error = store
            .take::<Vec<u32>>(keys::FLOWS)
            .expect_err("never produced");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }

    #[test]
    fn an_absent_optional_artifact_reads_as_none() {
        let store = RunArtifacts::new();
        assert!(store.find::<String>(keys::EXCHANGES).is_none());
        store.put(keys::EXCHANGES, Arc::new("present".to_owned()));
        assert_eq!(
            store
                .find::<String>(keys::EXCHANGES)
                .map(|text| (*text).clone()),
            Some("present".to_owned())
        );
    }

    #[test]
    fn a_stage_reads_the_workspace_through_the_trait_object() {
        let store = RunArtifacts::new();
        let values: Arc<dyn ArtifactValues> = Arc::new(store);
        values.put(keys::RECORDS, Arc::new(Vec::<u8>::from([7])));
        let record_set = super::take::<Vec<u8>>(values.as_ref(), keys::RECORDS).expect("filed");
        assert_eq!(record_set.len(), 1);
        assert!(super::find::<String>(values.as_ref(), keys::RECORDS).is_none());
        let error =
            super::take::<Vec<u8>>(values.as_ref(), keys::TIMELINE).expect_err("never produced");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }
}
