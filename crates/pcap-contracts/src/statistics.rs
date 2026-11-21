//! Traffic statistics requests.
use crate::common::{EndpointSelector, TimeRange};

/// Supported `group_by` values, named as the protocol declares them.
pub const GROUP_BY_PROTOCOL: &str = "protocol";
pub const GROUP_BY_ADDRESS: &str = "ip";
pub const GROUP_BY_PORT: &str = "port";

/// Measured traffic over a scope, optionally cut by protocol, address or port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatisticsRequest {
    pub capture_id: String,
    pub display_filter: Option<String>,
    pub time_range: TimeRange,
    pub endpoint: Option<EndpointSelector>,
    pub group_by: Option<String>,
    /// How many ranked categories to report; the server keeps its own ceiling.
    pub top_n: Option<u64>,
    /// How many records the client agrees to have measured; the server caps it.
    pub record_limit: Option<u64>,
}

impl StatisticsRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            time_range: TimeRange::default(),
            endpoint: None,
            group_by: Some(GROUP_BY_PROTOCOL.into()),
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

    pub fn with_group_by(mut self, group_by: Option<String>) -> Self {
        self.group_by = group_by;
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
    fn protocol_grouping_is_the_documented_default() {
        let request = StatisticsRequest::new("a.pcap");
        assert_eq!(request.group_by.as_deref(), Some(GROUP_BY_PROTOCOL));
        assert_eq!(request.top_n, None);
    }

    #[test]
    fn every_narrowing_is_optional() {
        let request = StatisticsRequest::new("a.pcap")
            .with_filter(Some("ip".into()))
            .with_time_range(TimeRange::new("2026-11-20T08:00:00Z", None))
            .with_endpoint(Some(EndpointSelector::new("192.0.2.1")))
            .with_group_by(Some(GROUP_BY_PORT.into()))
            .with_top_n(Some(5));
        assert_eq!(request.group_by.as_deref(), Some(GROUP_BY_PORT));
        assert_eq!(request.top_n, Some(5));
        assert_eq!(
            request.endpoint.as_ref().map(EndpointSelector::as_str),
            Some("192.0.2.1")
        );
    }
}
