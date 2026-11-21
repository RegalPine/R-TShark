//! The single response envelope every tool and resource returns.
//!
//! A payload always answers the same four questions in the same place: whether
//! the call succeeded, which call it answers, how much of the capture the answer
//! covers, and how long it took. The envelope is the only place these are stated,
//! so a client never has to guess whether a missing field means "zero" or "not
//! measured", and a shape change is announced by `schema_version` rather than by
//! silently reshaping `data`.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Version of the `data` shapes this build emits.
pub const SCHEMA_VERSION: &str = "1.0.0";

/// How much of the requested scope a result covers.
///
/// A tool that measured nothing says so with `unknown`; record counts are only
/// present when records were actually read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub completeness: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_processed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_failed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<String>,
}

impl Coverage {
    /// A result that read no records: an inspection, a task acceptance.
    pub fn unmeasured(completeness: impl Into<String>) -> Self {
        Self {
            completeness: completeness.into(),
            ..Self::default()
        }
    }
}

/// The `metadata` member of the envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseMetadata {
    pub schema_version: String,
    pub completeness: String,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_processed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_failed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<String>,
}

impl ResponseMetadata {
    fn new(coverage: &Coverage, elapsed: Duration) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            completeness: coverage.completeness.clone(),
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            records_processed: coverage.records_processed,
            records_failed: coverage.records_failed,
            termination_reason: coverage.termination_reason.clone(),
        }
    }
}

/// The structured explanation of a refused call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Stable `PCAP-nnn` code from the protocol contract.
    pub code: String,
    /// Stable machine-readable category.
    pub category: String,
    pub message: String,
    pub retryable: bool,
    /// Task the refusal belongs to, when the call named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Machine-readable facts behind the refusal. Boxed so a refusal stays a
    /// small value to move: a refusal is returned on every rejected call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<Value>>,
}

impl ApiError {
    pub fn new(
        code: impl Into<String>,
        category: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            code: code.into(),
            category: category.into(),
            message: message.into(),
            retryable,
            task_id: None,
            details: None,
        }
    }

    /// Names the task a failure belongs to, so a client can poll or forget it.
    #[must_use]
    pub fn with_task(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = Some(task_id.into());
        self
    }

    /// Carries the machine-readable facts behind a refusal.
    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(Box::new(details));
        self
    }
}

/// The envelope: `{success, request_id, data, metadata, error?}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    pub metadata: ResponseMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

/// A refused call has no payload, so its envelope carries an absent value.
pub type Failure = ApiResponse<Value>;

impl<T: Serialize> ApiResponse<T> {
    /// Renders the envelope, which the protocol layer sends as tool text.
    ///
    /// # Errors
    ///
    /// Returns the serialization failure when the payload cannot be rendered.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// One call in flight: its identifier and the moment it started.
///
/// Every tool stamps the same shell, so elapsed time is measured from receiving
/// the request to rendering its answer, and the identifier returned is the one a
/// log line can later be matched against.
pub struct RequestShell {
    request_id: String,
    started: Instant,
}

impl Default for RequestShell {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestShell {
    pub fn new() -> Self {
        Self {
            request_id: Uuid::new_v4().to_string(),
            started: Instant::now(),
        }
    }

    /// Identifier this call must report.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// A successful answer over a scope no records were read from.
    pub fn ok<T: Serialize>(&self, completeness: impl Into<String>, data: T) -> ApiResponse<T> {
        self.measured(Coverage::unmeasured(completeness), data)
    }

    /// A successful answer carrying the coverage the analysis measured.
    pub fn measured<T: Serialize>(&self, coverage: Coverage, data: T) -> ApiResponse<T> {
        ApiResponse {
            success: true,
            request_id: self.request_id.clone(),
            data: Some(data),
            metadata: ResponseMetadata::new(&coverage, self.elapsed()),
            error: None,
        }
    }

    /// A refusal whose scope was partially read before it failed.
    pub fn failure(&self, coverage: Coverage, error: ApiError) -> Failure {
        ApiResponse {
            success: false,
            request_id: self.request_id.clone(),
            data: None,
            metadata: ResponseMetadata::new(&coverage, self.elapsed()),
            error: Some(error),
        }
    }

    /// A refusal that read nothing at all.
    pub fn refused(&self, error: ApiError) -> Failure {
        self.failure(Coverage::unmeasured("unknown"), error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shell() -> RequestShell {
        RequestShell {
            request_id: "req-1".to_owned(),
            started: Instant::now(),
        }
    }

    #[test]
    fn an_answer_names_its_schema_and_request() {
        let answer = shell().ok("complete", json!({"packets": 3}));
        let value = serde_json::to_value(&answer).expect("serializable");
        assert_eq!(value["success"], true);
        assert_eq!(value["request_id"], "req-1");
        assert_eq!(value["metadata"]["schema_version"], SCHEMA_VERSION);
        assert_eq!(value["metadata"]["completeness"], "complete");
        assert_eq!(value["data"]["packets"], 3);
        assert!(
            value.get("error").is_none(),
            "a success carries no error: {value}"
        );
        assert!(
            value["metadata"].get("records_processed").is_none(),
            "nothing was measured: {value}"
        );
    }

    #[test]
    fn a_refusal_keeps_coverage_honest() {
        let answer = shell().refused(ApiError::new(
            "PCAP-001",
            "INVALID_ARGUMENT",
            "capture_id must not be empty",
            false,
        ));
        let value = serde_json::to_value(&answer).expect("serializable");
        assert_eq!(value["success"], false);
        assert_eq!(value["metadata"]["completeness"], "unknown");
        assert!(value.get("data").is_none(), "{value}");
        assert_eq!(value["error"]["code"], "PCAP-001");
        assert!(value["error"].get("task_id").is_none());
        assert!(value["error"].get("details").is_none());
    }

    #[test]
    fn measured_coverage_reaches_the_metadata() {
        let coverage = Coverage {
            completeness: "partial".to_owned(),
            records_processed: Some(9),
            records_failed: Some(1),
            termination_reason: Some("record_limit".to_owned()),
        };
        let answer = shell().measured(coverage, json!([]));
        assert_eq!(answer.metadata.completeness, "partial");
        assert_eq!(answer.metadata.records_processed, Some(9));
        assert_eq!(answer.metadata.records_failed, Some(1));
        assert_eq!(
            answer.metadata.termination_reason.as_deref(),
            Some("record_limit")
        );
    }

    #[test]
    fn a_task_failure_points_at_the_task() {
        let error = ApiError::new("PCAP-007", "TASK_NOT_FOUND", "no such task", false)
            .with_task("task-0007")
            .with_details(json!({"limit": 4}));
        let value = serde_json::to_value(error).expect("serializable");
        assert_eq!(value["task_id"], "task-0007");
        assert_eq!(value["details"]["limit"], 4);
    }

    #[test]
    fn request_identifiers_are_distinct() {
        assert_ne!(
            RequestShell::new().request_id(),
            RequestShell::new().request_id()
        );
    }

    #[test]
    fn the_envelope_round_trips() {
        let answer = shell().ok("complete", json!({"a": 1}));
        let text = answer.to_json_string().expect("renderable");
        let parsed: ApiResponse<Value> = serde_json::from_str(&text).expect("parsable");
        assert_eq!(parsed.request_id, "req-1");
        assert_eq!(parsed.metadata.schema_version, SCHEMA_VERSION);
    }
}
