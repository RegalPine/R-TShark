//! Packet-facing requests.
use crate::common::{EndpointSelector, TimeRange};

/// One page of records, optionally narrowed by filter, window and partner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketPageRequest {
    pub capture_id: String,
    pub display_filter: Option<String>,
    pub time_range: TimeRange,
    pub endpoint: Option<EndpointSelector>,
    pub offset: u64,
    pub limit: u64,
}

impl PacketPageRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            time_range: TimeRange::default(),
            endpoint: None,
            offset: 0,
            limit: 100,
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

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(EndpointSelector::new(endpoint));
        self
    }

    pub fn with_page(mut self, page: crate::common::PageRequest) -> Self {
        self.offset = page.offset;
        self.limit = page.limit;
        self
    }
}

/// Decoded contents of one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketDetailRequest {
    pub capture_id: String,
    pub frame_number: u64,
}

impl PacketDetailRequest {
    pub fn new(capture_id: impl Into<String>, frame_number: u64) -> Self {
        Self {
            capture_id: capture_id.into(),
            frame_number,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_starts_at_the_beginning_with_a_bounded_size() {
        let request = PacketPageRequest::new("a.pcap");
        assert_eq!((request.offset, request.limit), (0, 100));
        assert_eq!(request.time_range, TimeRange::default());
    }

    #[test]
    fn detail_requests_remember_the_frame() {
        assert_eq!(PacketDetailRequest::new("a.pcap", 42).frame_number, 42);
    }
}
