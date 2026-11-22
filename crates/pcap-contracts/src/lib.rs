//! Shared request types crossed between the protocol layer and the use cases.
//!
//! These are deliberately raw and bounded: they say what a client asked for, not
//! what the engine measured. Validation belongs to the application services,
//! typed facts belong to the domain, and response shapes belong to the protocol
//! layer, so this crate needs no dependency on any of them.
pub mod anomaly;
pub mod capture;
pub mod common;
pub mod diagnosis;
pub mod flow;
pub mod packet;
pub mod session;
pub mod statistics;

pub use anomaly::{AnomalyRequest, EvidenceRequest};
pub use capture::CaptureRequest;
pub use common::{EndpointSelector, PageRequest, TaskRequest, TimeRange};
pub use diagnosis::TroubleshootingRequest;
pub use flow::{FlowRequest, GROUP_BY_FIVE_TUPLE};
pub use packet::{PacketDetailRequest, PacketPageRequest};
pub use session::SessionRequest;
pub use statistics::{StatisticsRequest, GROUP_BY_ADDRESS, GROUP_BY_PORT, GROUP_BY_PROTOCOL};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_defaults_to_an_unbounded_scope() {
        let request = FlowRequest::new("captures/a.pcap");
        assert_eq!(request.capture_id, "captures/a.pcap");
        assert_eq!(request.display_filter, None);
        assert_eq!(request.time_range, TimeRange::default());
        assert_eq!(request.endpoint, None);
        assert_eq!(request.top_n, None);
    }

    #[test]
    fn builders_keep_optionality_explicit() {
        let page = PacketPageRequest::new("a.pcap")
            .with_filter(Some("tcp".into()))
            .with_time_range(TimeRange::new("2026-11-20T08:00:00Z", None))
            .with_endpoint("192.0.2.10:443")
            .with_page(PageRequest::new(0, 100));
        assert_eq!(
            page.time_range.start.as_deref(),
            Some("2026-11-20T08:00:00Z")
        );
        assert_eq!(page.time_range.end, None);
        assert_eq!(
            page.endpoint.map(|endpoint| endpoint.into_raw()),
            Some("192.0.2.10:443".to_owned())
        );
        assert_eq!(page.limit, 100);
        assert_eq!(page.offset, 0);
        let task = TaskRequest::new("task-0001");
        assert_eq!(task.task_id, "task-0001");
        assert_eq!(PacketDetailRequest::new("a.pcap", 7).frame_number, 7);
        assert_eq!(CaptureRequest::new("a.pcap").capture_id, "a.pcap");
        assert_eq!(SessionRequest::new("a.pcap").display_filter, None);
    }

    #[test]
    fn group_by_names_are_the_documented_enums() {
        assert_eq!(GROUP_BY_PROTOCOL, "protocol");
        assert_eq!(GROUP_BY_ADDRESS, "ip");
        assert_eq!(GROUP_BY_PORT, "port");
        assert_eq!(GROUP_BY_FIVE_TUPLE, "five_tuple");
    }
}
