//! Use cases, one module per question a client asks.
//!
//! The helpers in this module turn raw request text into the constraints the
//! engine is handed. Nothing a client wrote reaches a filter expression
//! unchecked: addresses are parsed, timestamps are parsed and re-rendered, and
//! the composed expression is measured against the same budget as any other.
pub mod capture;
pub mod evidence;
pub mod flow;
pub mod packet;
pub mod session;
pub mod statistics;
pub mod task;

use futures::stream::BoxStream;
use pcap_contracts::{EndpointSelector, TimeRange};
use pcap_domain::{AnalysisScope, CaptureSource, Endpoint, PacketRecord, Timestamp};
use pcap_ports::{
    AnalysisError, ObservationEvent, PacketAnalyzer, PacketObservationAnalyzer, PacketStreamQuery,
};
use std::net::IpAddr;
use std::str::FromStr;
use tokio_util::sync::CancellationToken;

/// Longest display filter accepted, mirroring the use-case bound.
pub const MAX_FILTER_BYTES: usize = 2048;
/// Deepest offset a client may page to.
pub const MAX_OFFSET: u64 = 100_000;
/// Records between the start of a capture and the end of the deepest page.
pub const MAX_PAGE_WINDOW: u64 = 101_000;
/// Records read before an aggregation reports a record limit.
pub const DEFAULT_RECORD_BUDGET: u64 = 10_000;

/// Raw scope shared by the aggregating use cases.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestScope {
    pub source: String,
    pub filter: Option<String>,
    pub time_range: TimeRange,
    pub endpoint: Option<EndpointSelector>,
}

impl RequestScope {
    /// Collects the four narrowing parts of a request.
    pub fn from_parts(
        capture_id: impl Into<String>,
        display_filter: Option<String>,
        time_range: TimeRange,
        endpoint: Option<EndpointSelector>,
    ) -> Self {
        Self {
            source: capture_id.into(),
            filter: display_filter,
            time_range,
            endpoint,
        }
    }

    /// Rejects a scope that could not be asked for in the first place.
    pub fn validate(&self) -> Result<(), AnalysisError> {
        if self.source.trim().is_empty() {
            return Err(AnalysisError::InvalidArgument(
                "capture_id must not be empty".into(),
            ));
        }
        validate_filter(self.filter.as_deref())?;
        if let Some(endpoint) = &self.endpoint {
            parse_endpoint(endpoint)?;
        }
        parse_time_range(&self.time_range)?;
        Ok(())
    }

    /// Builds the expression the engine is asked to apply, or `None` for the
    /// whole capture.
    pub fn engine_filter(&self, required: Option<&str>) -> Result<Option<String>, AnalysisError> {
        self.validate()?;
        let mut parts: Vec<String> = Vec::new();
        if let Some(filter) = required.filter(|value| !value.trim().is_empty()) {
            parts.push(filter.to_owned());
        }
        if let Some(filter) = self
            .filter
            .as_ref()
            .filter(|value| !value.trim().is_empty())
        {
            parts.push(filter.clone());
        }
        if let Some(endpoint) = &self.endpoint {
            parts.push(endpoint_filter(&parse_endpoint(endpoint)?));
        }
        if let Some(window) = parse_time_range(&self.time_range)? {
            parts.push(window.filter());
        }
        compose(parts)
    }

    /// Records to read for this scope, recorded in the result so reported
    /// numbers can be re-read later.
    pub fn scope(&self, filter: Option<&str>, record_limit: Option<u64>) -> AnalysisScope {
        let window = parse_time_range(&self.time_range)
            .ok()
            .flatten()
            .and_then(|window| window.bounds());
        let scope = AnalysisScope::new(self.source.clone())
            .with_filter(filter.map(str::to_owned))
            .with_record_limit(record_limit);
        match window {
            Some((start, end)) => scope.with_time_range(start, end),
            None => scope,
        }
    }
}

/// Half-open window `[start, end)` of parsed timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeWindow {
    pub start: Option<Timestamp>,
    pub end: Option<Timestamp>,
}

impl TimeWindow {
    /// Engine expression for the window, built from parsed values only.
    pub fn filter(&self) -> String {
        let mut parts = Vec::new();
        if let Some(text) = self.start.and_then(Timestamp::to_epoch_seconds) {
            parts.push(format!("frame.time_epoch >= {text}"));
        }
        if let Some(text) = self.end.and_then(Timestamp::to_epoch_seconds) {
            parts.push(format!("frame.time_epoch < {text}"));
        }
        parts.join(" && ")
    }

    /// Microsecond bounds for the result scope, when both are known.
    pub fn bounds(&self) -> Option<(i64, i64)> {
        Some((self.start?.as_micros()?, self.end?.as_micros()?))
    }

    pub const fn is_empty(&self) -> bool {
        self.start.is_none() && self.end.is_none()
    }
}

/// Parses `2026-11-20T08:00:00Z` or epoch-second text into a typed window.
pub fn parse_time_range(range: &TimeRange) -> Result<Option<TimeWindow>, AnalysisError> {
    let start = range
        .start
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map(parse_timestamp)
        .transpose()?;
    let end = range
        .end
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map(parse_timestamp)
        .transpose()?;
    if let (Some(start), Some(end)) = (start, end) {
        if end <= start {
            return Err(AnalysisError::InvalidArgument(
                "time_range.end must be later than time_range.start".into(),
            ));
        }
    }
    let window = TimeWindow { start, end };
    Ok(if window.is_empty() {
        None
    } else {
        Some(window)
    })
}

/// Accepts RFC 3339 date-times and epoch seconds, and nothing else.
pub fn parse_timestamp(value: &str) -> Result<Timestamp, AnalysisError> {
    let text = value.trim();
    if text.is_empty() {
        return Err(AnalysisError::InvalidArgument("timestamp is empty".into()));
    }
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(text) {
        return Ok(Timestamp::micros(parsed.timestamp_micros()));
    }
    Timestamp::from_epoch_seconds(text).map_err(|error| {
        AnalysisError::InvalidArgument(format!(
            "{value:?} is not a timestamp: {error}; use RFC 3339 or epoch seconds"
        ))
    })
}

/// Parses `address`, `address:port` or `[address]:port` into a typed endpoint.
pub fn parse_endpoint(selector: &EndpointSelector) -> Result<Endpoint, AnalysisError> {
    let text = selector.as_str().trim();
    let invalid = || {
        AnalysisError::InvalidArgument(format!(
            "endpoint {text:?} must be an IP address with an optional port"
        ))
    };
    if text.is_empty() {
        return Err(invalid());
    }
    // Bracketed form: an IPv6 address followed by an optional port.
    let (host, port_text) = match text.strip_prefix('[') {
        Some(rest) => {
            let Some((host, tail)) = rest.split_once(']') else {
                return Err(invalid());
            };
            let port = match tail {
                "" => None,
                other => Some(
                    other
                        .strip_prefix(':')
                        .filter(|value| !value.is_empty())
                        .ok_or_else(invalid)?,
                ),
            };
            (host, port)
        }
        // A bare address carries a port only when it holds a single colon;
        // more than one means an IPv6 address with no port at all.
        None => {
            let parts: Vec<&str> = text.splitn(2, ':').collect();
            if parts.len() == 2 && !parts[1].contains(':') {
                (parts[0], Some(parts[1]))
            } else {
                (text, None)
            }
        }
    };
    let address = IpAddr::from_str(host).map_err(|_| invalid())?;
    let port = port_text
        .map(|value| {
            let port: u16 = value.parse().map_err(|_| invalid())?;
            if port == 0 {
                return Err(invalid());
            }
            Ok(port)
        })
        .transpose()?;
    Ok(Endpoint::network(address.to_string(), port))
}

/// Engine expression that selects one partner, in either direction.
pub fn endpoint_filter(endpoint: &Endpoint) -> String {
    let family = if endpoint.address.contains(':') {
        "ip6"
    } else {
        "ip"
    };
    let address = format!("{family}.addr == {}", endpoint.address);
    match endpoint.port {
        Some(port) => format!("{address} && (tcp.port == {port} || udp.port == {port})"),
        None => address,
    }
}

/// Rejects filter text that is too long or carries characters the engine would
/// misread. The text is never edited to fit: it is refused.
pub fn validate_filter(filter: Option<&str>) -> Result<(), AnalysisError> {
    let Some(filter) = filter.filter(|value| !value.trim().is_empty()) else {
        return Ok(());
    };
    if filter.len() > MAX_FILTER_BYTES {
        return Err(AnalysisError::InvalidArgument(format!(
            "display filter exceeds {MAX_FILTER_BYTES} characters"
        )));
    }
    if filter
        .chars()
        .any(|c| c == '\0' || (c.is_control() && c != '\n'))
    {
        return Err(AnalysisError::InvalidArgument(
            "display filter contains control characters".into(),
        ));
    }
    Ok(())
}

/// Joins server-built expressions, parenthesising anything already compound.
///
/// A composed scope that no longer fits the filter budget is refused instead of
/// being quietly dropped, because dropping it would widen the request.
pub fn compose(parts: Vec<String>) -> Result<Option<String>, AnalysisError> {
    let joined = parts
        .into_iter()
        .filter(|part| !part.trim().is_empty())
        .map(|part| {
            if part.contains("&&") || part.contains("||") {
                format!("({part})")
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join(" && ");
    if joined.is_empty() {
        return Ok(None);
    }
    validate_filter(Some(&joined))?;
    Ok(Some(joined))
}

/// Asks the engine for exactly the scope one use case measured.
///
/// `record_limit` is the number of records the engine may emit; the streaming
/// use cases pass one record above what they intend to absorb so that reaching
/// the limit becomes a measured fact instead of an assumption.
pub fn record_stream<'a>(
    analyzer: &'a dyn PacketAnalyzer,
    source: &str,
    filter: Option<String>,
    record_limit: Option<u64>,
    cancel: CancellationToken,
) -> BoxStream<'a, Result<PacketRecord, AnalysisError>> {
    analyzer.summarize_stream(
        PacketStreamQuery::new(CaptureSource::new(source))
            .with_record_limit(record_limit)
            .with_filter(filter),
        cancel,
    )
}

/// Asks the engine for the same scope the record stream read, but with the
/// observation-shape decoding attached (PCAP-PLAN-001 §4-A1.11).
///
/// A use case runs the transport analysis alongside the record scan on the
/// same authorization boundary: the engine is queried twice but sees the same
/// filter, budget and cancellation, so the two reports describe the same scope
/// and the transport facts can be attached without inventing a second path.
pub fn observation_stream<'a>(
    analyzer: &'a dyn PacketObservationAnalyzer,
    source: &str,
    filter: Option<String>,
    record_limit: Option<u64>,
    cancel: CancellationToken,
) -> BoxStream<'a, Result<ObservationEvent, AnalysisError>> {
    analyzer.observe_stream(
        PacketStreamQuery::new(CaptureSource::new(source))
            .with_record_limit(record_limit)
            .with_filter(filter),
        cancel,
    )
}

/// Bounds shared by the aggregating and paging use cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggregateLimits {
    /// Records one aggregation absorbs before it reports a record limit.
    pub max_records: u64,
    /// Largest page a client may request.
    pub max_page_size: u64,
    /// Deepest offset a client may page to.
    pub max_offset: u64,
    /// Ranked flows reported by `flow_analyze`.
    pub max_top_flows: usize,
    /// Ranked categories reported by `traffic_get_statistics`.
    pub max_top_categories: usize,
    /// Distinct flows an aggregation tracks before it starts counting overflow.
    pub max_tracked_flows: usize,
    /// Sessions tracked by `session_analyze`.
    pub max_sessions: usize,
}

impl Default for AggregateLimits {
    fn default() -> Self {
        Self {
            max_records: DEFAULT_RECORD_BUDGET,
            max_page_size: 100,
            max_offset: MAX_OFFSET,
            max_top_flows: 50,
            max_top_categories: 20,
            max_tracked_flows: 5_000,
            max_sessions: 5_000,
        }
    }
}

impl AggregateLimits {
    /// Caps a client's `top_n` at the server's own budget.
    pub fn top_n(&self, requested: Option<u64>, ceiling: usize) -> usize {
        requested
            .map(|value| usize::try_from(value.min(ceiling as u64)).unwrap_or(ceiling))
            .unwrap_or(ceiling)
            .max(1)
    }

    /// Records one aggregation may absorb, capped by the server budget.
    pub fn record_budget(&self, requested: Option<u64>) -> u64 {
        requested
            .unwrap_or(self.max_records)
            .clamp(1, self.max_records)
    }

    /// Records one page makes the engine read: the skipped records, the page
    /// itself and one more so that `has_more` is measured instead of guessed.
    ///
    /// A page outside the configured bounds is refused rather than narrowed, so
    /// a client never receives fewer records than it asked for without knowing.
    pub fn page_window(&self, offset: u64, limit: u64) -> Result<u64, AnalysisError> {
        if limit == 0 || limit > self.max_page_size {
            return Err(AnalysisError::InvalidArgument(format!(
                "limit must be between 1 and {}",
                self.max_page_size
            )));
        }
        if offset > self.max_offset {
            return Err(AnalysisError::InvalidArgument(format!(
                "offset must be at most {}",
                self.max_offset
            )));
        }
        let reach = offset.saturating_add(limit);
        if reach > MAX_PAGE_WINDOW {
            return Err(AnalysisError::InvalidArgument(format!(
                "offset plus limit must be at most {MAX_PAGE_WINDOW}"
            )));
        }
        Ok(reach.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_contracts::PageRequest;

    fn a_scope(source: &str) -> RequestScope {
        RequestScope {
            source: source.into(),
            ..RequestScope::default()
        }
    }

    #[test]
    fn an_empty_capture_identifier_is_refused_before_any_io() {
        let error = a_scope("   ").validate().expect_err("blank path");
        assert_eq!(
            error,
            AnalysisError::InvalidArgument("capture_id must not be empty".into())
        );
    }

    #[test]
    fn filters_are_measured_not_trimmed() {
        assert!(validate_filter(None).is_ok());
        assert!(validate_filter(Some("   ")).is_ok());
        assert!(validate_filter(Some(&"f".repeat(MAX_FILTER_BYTES + 1))).is_err());
        let error = validate_filter(Some("tcp\0")).expect_err("control character");
        assert_eq!(
            error,
            AnalysisError::InvalidArgument("display filter contains control characters".into())
        );
    }

    #[test]
    fn a_window_is_built_from_parsed_values_only() {
        let range = TimeRange::new("2026-11-20T08:00:00Z", Some("2026-11-20T08:10:00Z".into()));
        let window = parse_time_range(&range).expect("valid").expect("a window");
        assert_eq!(
            window.filter(),
            "frame.time_epoch >= 1795161600 && frame.time_epoch < 1795162200"
        );
        assert_eq!(
            window.bounds(),
            Some((1_795_161_600_000_000, 1_795_162_200_000_000))
        );
        let open_start = TimeRange::new("", Some("1795162200".into()));
        let window = parse_time_range(&open_start)
            .expect("valid")
            .expect("a window");
        assert_eq!(window.filter(), "frame.time_epoch < 1795162200");
        assert_eq!(window.bounds(), None, "an open start has no pair of bounds");
        assert!(parse_time_range(&TimeRange::default())
            .expect("valid")
            .is_none());
    }

    #[test]
    fn an_inverted_window_is_refused() {
        let range = TimeRange::new("1795162200", Some("1795161600".into()));
        let error = parse_time_range(&range).expect_err("end before start");
        assert_eq!(
            error,
            AnalysisError::InvalidArgument(
                "time_range.end must be later than time_range.start".into()
            )
        );
    }

    #[test]
    fn timestamps_accept_rfc3339_and_epoch_seconds() {
        assert_eq!(
            parse_timestamp("1700000000.123456").expect("epoch"),
            Timestamp::micros(1_700_000_000_123_456)
        );
        assert_eq!(
            parse_timestamp("2026-11-20T08:00:00Z").expect("rfc3339"),
            Timestamp::micros(1_795_161_600_000_000)
        );
        assert_eq!(
            parse_timestamp("2026-11-20T09:00:00+01:00").expect("offset"),
            Timestamp::micros(1_795_161_600_000_000)
        );
        for raw in ["", "  ", "yesterday", "1.2.3"] {
            assert!(parse_timestamp(raw).is_err(), "{raw:?} is not a timestamp");
        }
    }

    #[test]
    fn endpoints_are_parsed_into_typed_values() {
        for (raw, expected) in [
            ("192.0.2.10", Endpoint::network("192.0.2.10", None)),
            ("192.0.2.10:443", Endpoint::network("192.0.2.10", Some(443))),
            (
                "[2001:db8::1]:80",
                Endpoint::network("2001:db8::1", Some(80)),
            ),
            ("2001:db8::1", Endpoint::network("2001:db8::1", None)),
        ] {
            let parsed = parse_endpoint(&EndpointSelector::new(raw)).expect(raw);
            assert_eq!(parsed, expected, "{raw}");
        }
        for raw in [
            "",
            "example.com",
            "192.0.2.10:0",
            "192.0.2.10:70000",
            "192.0.2.10:443:80",
            "10.0.0.1; rm -rf /",
            "[2001:db8::1",
            "192.0.2.10:",
            "2001:db8::1]",
        ] {
            assert!(
                parse_endpoint(&EndpointSelector::new(raw)).is_err(),
                "{raw:?} must be refused"
            );
        }
    }

    #[test]
    fn endpoint_expressions_select_both_directions() {
        assert_eq!(
            endpoint_filter(&Endpoint::network("192.0.2.10", None)),
            "ip.addr == 192.0.2.10"
        );
        assert_eq!(
            endpoint_filter(&Endpoint::network("192.0.2.10", Some(443))),
            "ip.addr == 192.0.2.10 && (tcp.port == 443 || udp.port == 443)"
        );
        assert_eq!(
            endpoint_filter(&Endpoint::network("2001:db8::1", None)),
            "ip6.addr == 2001:db8::1"
        );
    }

    #[test]
    fn parts_are_composed_by_the_server() {
        assert_eq!(compose(vec![]).expect("nothing"), None);
        assert_eq!(
            compose(vec![
                "tcp".into(),
                String::new(),
                "frame.time_epoch >= 1 && frame.time_epoch < 2".into(),
            ])
            .expect("composed"),
            Some("tcp && (frame.time_epoch >= 1 && frame.time_epoch < 2)".into())
        );
        let oversized = compose(vec!["a".repeat(MAX_FILTER_BYTES), "b".into()]);
        assert!(
            matches!(oversized, Err(AnalysisError::InvalidArgument(_))),
            "an over-budget scope is refused, never dropped"
        );
    }

    #[test]
    fn a_scope_narrows_the_engine_in_every_stated_way() {
        let scope = RequestScope::from_parts(
            "a.pcap",
            Some("http".into()),
            TimeRange::new("1795161600", Some("1795162200".into())),
            Some(EndpointSelector::new("192.0.2.10:443")),
        );
        assert_eq!(
            scope.engine_filter(Some("tcp")).expect("composed"),
            Some(
                "tcp && http && (ip.addr == 192.0.2.10 && (tcp.port == 443 || udp.port == 443)) \
                 && (frame.time_epoch >= 1795161600 && frame.time_epoch < 1795162200)"
                    .into()
            )
        );
        assert_eq!(
            scope.engine_filter(None).expect("composed").unwrap(),
            "http && (ip.addr == 192.0.2.10 && (tcp.port == 443 || udp.port == 443)) \
             && (frame.time_epoch >= 1795161600 && frame.time_epoch < 1795162200)"
        );
        let plain = a_scope("a.pcap");
        assert_eq!(plain.engine_filter(None).expect("unbounded"), None);
    }

    #[test]
    fn invalid_scopes_are_refused_when_composed() {
        let scope = RequestScope {
            filter: Some("ip.addr == \"10.0.0.1".into()),
            ..a_scope("a.pcap")
        };
        scope.engine_filter(None).expect("the engine validates");
        let broken_time = RequestScope {
            time_range: TimeRange::new("nope", None),
            ..a_scope("a.pcap")
        };
        assert!(broken_time.engine_filter(None).is_err());
        let broken_endpoint = RequestScope {
            endpoint: Some(EndpointSelector::new("not-an-address")),
            ..a_scope("a.pcap")
        };
        assert!(broken_endpoint.engine_filter(None).is_err());
    }

    #[test]
    fn the_result_scope_records_what_was_asked_for() {
        let scope = RequestScope::from_parts(
            "a.pcap",
            Some("tcp".into()),
            TimeRange::new("1795161600", Some("1795162200".into())),
            None,
        );
        let filter = scope.engine_filter(None).expect("composed");
        let result_scope = scope.scope(filter.as_deref(), Some(1_002));
        assert_eq!(result_scope.capture_id, "a.pcap");
        assert_eq!(result_scope.record_limit, Some(1_002));
        assert_eq!(
            result_scope.time_range,
            Some((1_795_161_600_000_000, 1_795_162_200_000_000))
        );
        assert!(result_scope.filter.expect("filter").starts_with("tcp &&"));
    }

    #[test]
    fn client_budgets_are_capped_by_the_server() {
        let limits = AggregateLimits::default();
        assert_eq!(limits.record_budget(None), DEFAULT_RECORD_BUDGET);
        assert_eq!(limits.record_budget(Some(u64::MAX)), DEFAULT_RECORD_BUDGET);
        assert_eq!(limits.record_budget(Some(0)), 1);
        assert_eq!(limits.record_budget(Some(10)), 10);
        assert_eq!(limits.top_n(Some(500), 50), 50);
        assert_eq!(limits.top_n(Some(0), 50), 1);
        assert_eq!(limits.top_n(None, 20), 20);
        assert_eq!(limits.page_window(0, 100).expect("first page"), 101);
        assert_eq!(
            limits.page_window(100_000, 100).expect("deepest page"),
            100_101
        );
        for (offset, limit) in [(0, 0), (0, 101), (100_001, 10), (101_000, 100)] {
            assert!(
                matches!(
                    limits.page_window(offset, limit),
                    Err(AnalysisError::InvalidArgument(_))
                ),
                "offset {offset} limit {limit} is out of bounds"
            );
        }
        assert_eq!(
            AggregateLimits::default(),
            AggregateLimits {
                max_records: DEFAULT_RECORD_BUDGET,
                max_page_size: 100,
                max_offset: MAX_OFFSET,
                max_top_flows: 50,
                max_top_categories: 20,
                max_tracked_flows: 5_000,
                max_sessions: 5_000,
            }
        );
        assert_eq!(PageRequest::new(0, 100).limit, 100);
    }
}
