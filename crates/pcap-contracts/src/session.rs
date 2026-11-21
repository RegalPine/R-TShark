//! TCP session analysis requests.
use crate::common::{EndpointSelector, TimeRange};

/// TCP sessions over a scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRequest {
    pub capture_id: String,
    pub display_filter: Option<String>,
    pub time_range: TimeRange,
    pub endpoint: Option<EndpointSelector>,
    pub top_n: Option<u64>,
    /// How many records the client agrees to have measured; the server caps it.
    pub record_limit: Option<u64>,
}

impl SessionRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            time_range: TimeRange::default(),
            endpoint: None,
            top_n: None,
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

    pub fn with_top_n(mut self, top_n: Option<u64>) -> Self {
        self.top_n = top_n;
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
    fn a_session_request_states_nothing_by_default() {
        let request = SessionRequest::new("a.pcap");
        assert_eq!(request.display_filter, None);
        assert!(request.time_range.is_empty());
        assert_eq!(request.endpoint, None);
    }
}
