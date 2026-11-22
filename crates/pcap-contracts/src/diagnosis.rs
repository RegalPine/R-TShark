//! Troubleshooting diagnosis requests (PCAP-REQ-006 §2, MCP-T12).
//!
//! The names a client may send stay raw here, as every other request does:
//! turning them into typed values and rejecting what does not parse belongs
//! to the application layer.
use crate::common::{EndpointSelector, TimeRange};

/// One diagnosis run over one scope: the detection is judged first and the
/// diagnosis reasons over its finished facts (PCAP-SD-006 §3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TroubleshootingRequest {
    pub capture_id: String,
    /// The scope object's narrowing parts, as every other analysis names them.
    pub display_filter: Option<String>,
    pub time_range: TimeRange,
    pub endpoint: Option<EndpointSelector>,
    /// How many records the caller agrees to have measured; the server caps it.
    pub record_limit: Option<u64>,
}

impl TroubleshootingRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            time_range: TimeRange::default(),
            endpoint: None,
            record_limit: None,
        }
    }

    pub fn with_filter(mut self, display_filter: Option<String>) -> Self {
        self.display_filter = display_filter;
        self
    }

    pub fn with_time_range(mut self, time_range: TimeRange) -> Self {
        self.time_range = time_range;
        self
    }

    pub fn with_endpoint(mut self, endpoint: Option<EndpointSelector>) -> Self {
        self.endpoint = endpoint;
        self
    }

    pub fn with_record_limit(mut self, record_limit: Option<u64>) -> Self {
        self.record_limit = record_limit;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_diagnosis_request_defaults_to_an_unbounded_scope() {
        let request = TroubleshootingRequest::new("captures/a.pcap");
        assert_eq!(request.capture_id, "captures/a.pcap");
        assert_eq!(request.display_filter, None);
        assert!(request.time_range.is_empty());
        assert_eq!(request.endpoint, None);
        assert_eq!(request.record_limit, None);
    }

    #[test]
    fn builders_keep_the_narrowing_parts_explicit() {
        let request = TroubleshootingRequest::new("a.pcap")
            .with_filter(Some("tcp".into()))
            .with_time_range(TimeRange::new("2026-11-20T08:00:00Z", None))
            .with_endpoint(Some(EndpointSelector::new("192.0.2.10:443")))
            .with_record_limit(Some(5_000));
        assert_eq!(request.display_filter.as_deref(), Some("tcp"));
        assert_eq!(
            request.endpoint.map(|selector| selector.into_raw()),
            Some("192.0.2.10:443".to_owned())
        );
        assert_eq!(request.record_limit, Some(5_000));
    }
}
