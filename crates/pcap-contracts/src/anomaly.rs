//! Protocol anomaly detection and evidence requests (PCAP-REQ-003 §4.1, §4.4).
//!
//! The names a client may send are kept raw here: a protocol is a lowercase
//! string, an anomaly type is the domain's own label as text. Turning them into
//! typed values and rejecting what does not parse belongs to the application
//! layer, which is where every other request is validated too.
use crate::common::{EndpointSelector, TimeRange};

/// One detection run over one scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalyRequest {
    pub capture_id: String,
    /// The scope object's narrowing parts, as every other analysis names them.
    pub display_filter: Option<String>,
    pub endpoint: Option<EndpointSelector>,
    pub time_range: TimeRange,
    /// Protocol families to judge: `tcp`, `dns`, `tls`, `http`, `capture`.
    /// Empty judges all of them.
    pub protocols: Vec<String>,
    /// Anomaly types to judge, by their domain label. Empty judges all of them.
    pub anomaly_types: Vec<String>,
    /// The detection profile named by the client, when it names one. A profile
    /// selects thresholds; it never selects which rules exist (§12.1).
    pub profile: Option<String>,
    pub record_limit: Option<u64>,
    /// Anomalies to list at most, most severe first.
    pub top_n: Option<u64>,
}

impl AnomalyRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            display_filter: None,
            endpoint: None,
            time_range: TimeRange::default(),
            protocols: Vec::new(),
            anomaly_types: Vec::new(),
            profile: None,
            record_limit: None,
            top_n: None,
        }
    }

    pub fn with_filter(mut self, display_filter: Option<String>) -> Self {
        self.display_filter = display_filter;
        self
    }

    pub fn with_endpoint(mut self, endpoint: Option<EndpointSelector>) -> Self {
        self.endpoint = endpoint;
        self
    }

    pub fn with_time_range(mut self, time_range: TimeRange) -> Self {
        self.time_range = time_range;
        self
    }

    pub fn with_protocols(mut self, protocols: Vec<String>) -> Self {
        self.protocols = protocols;
        self
    }

    pub fn with_anomaly_types(mut self, anomaly_types: Vec<String>) -> Self {
        self.anomaly_types = anomaly_types;
        self
    }

    pub fn with_profile(mut self, profile: Option<String>) -> Self {
        self.profile = profile;
        self
    }

    pub fn with_record_limit(mut self, record_limit: Option<u64>) -> Self {
        self.record_limit = record_limit;
        self
    }

    pub fn with_top_n(mut self, top_n: Option<u64>) -> Self {
        self.top_n = top_n;
        self
    }
}

/// One piece of evidence a previous conclusion cited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRequest {
    pub evidence_id: String,
    /// Whether to re-read the frame's detail layers, which costs a second
    /// engine call and so is opt-in (§4.4).
    pub include_packet_details: bool,
    pub include_protocol_fields: bool,
    /// Whether to list the other conclusions that cite the same frame.
    pub include_related_events: bool,
}

impl EvidenceRequest {
    pub fn new(evidence_id: impl Into<String>) -> Self {
        Self {
            evidence_id: evidence_id.into(),
            include_packet_details: false,
            include_protocol_fields: false,
            include_related_events: false,
        }
    }

    pub fn with_packet_details(mut self, include: bool) -> Self {
        self.include_packet_details = include;
        self
    }

    pub fn with_protocol_fields(mut self, include: bool) -> Self {
        self.include_protocol_fields = include;
        self
    }

    pub fn with_related_events(mut self, include: bool) -> Self {
        self.include_related_events = include;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detection_request_without_filters_judges_everything() {
        let request = AnomalyRequest::new("a.pcap");
        assert!(request.protocols.is_empty());
        assert!(request.anomaly_types.is_empty());
        assert_eq!(request.profile, None);
        assert!(request.time_range.is_empty());
    }

    #[test]
    fn builders_keep_the_narrowing_parts_explicit() {
        let request = AnomalyRequest::new("a.pcap")
            .with_protocols(vec!["dns".into(), "tls".into()])
            .with_anomaly_types(vec!["dns_timeout".into()])
            .with_profile(Some("strict".into()))
            .with_endpoint(Some(EndpointSelector::new("192.0.2.10:53")))
            .with_time_range(TimeRange::new("2026-11-20T08:00:00Z", None))
            .with_record_limit(Some(1_000))
            .with_top_n(Some(20));
        assert_eq!(request.protocols, vec!["dns", "tls"]);
        assert_eq!(request.anomaly_types, vec!["dns_timeout"]);
        assert_eq!(request.profile.as_deref(), Some("strict"));
        assert_eq!(request.record_limit, Some(1_000));
        assert_eq!(request.top_n, Some(20));
        assert_eq!(
            request.endpoint.map(|selector| selector.into_raw()),
            Some("192.0.2.10:53".to_owned())
        );
    }

    #[test]
    fn an_evidence_request_reads_the_reference_only_by_default() {
        let request = EvidenceRequest::new("evd-00001");
        assert!(!request.include_packet_details);
        assert!(!request.include_protocol_fields);
        assert!(!request.include_related_events);
        let expanded = request
            .with_packet_details(true)
            .with_protocol_fields(true)
            .with_related_events(true);
        assert!(expanded.include_packet_details);
        assert!(expanded.include_protocol_fields);
        assert!(expanded.include_related_events);
    }
}
