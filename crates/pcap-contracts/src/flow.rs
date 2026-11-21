//! Flow analysis requests.
use crate::common::{EndpointSelector, TimeRange};

/// Communication flows over a scope, grouped by a stated rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRequest {
    pub capture_id: String,
    pub display_filter: Option<String>,
    pub time_range: TimeRange,
    pub endpoint: Option<EndpointSelector>,
    /// Grouping rule, `five_tuple` being the only one defined so far.
    pub grouping: Option<String>,
    pub top_n: Option<u64>,
    /// How many records the client agrees to have measured; the server caps it.
    pub record_limit: Option<u64>,
}

impl FlowRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            time_range: TimeRange::default(),
            endpoint: None,
            grouping: Some(crate::flow::GROUP_BY_FIVE_TUPLE.into()),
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

    pub fn with_grouping(mut self, grouping: Option<String>) -> Self {
        self.grouping = grouping;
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

/// The only flow identification rule the service supports.
pub const GROUP_BY_FIVE_TUPLE: &str = "five_tuple";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_tuple_is_the_supported_rule() {
        let request = FlowRequest::new("a.pcap");
        assert_eq!(request.grouping.as_deref(), Some(GROUP_BY_FIVE_TUPLE));
        let rejected = request.with_grouping(Some("application".into()));
        assert_eq!(rejected.grouping.as_deref(), Some("application"));
    }
}
