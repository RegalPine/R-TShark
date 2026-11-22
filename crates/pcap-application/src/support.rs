//! In-memory ports and record fixtures.
//!
//! Every use case is exercised without an engine: the fakes replay exactly the
//! records a test names, honour the cancellation token they are handed and
//! record what the service asked for, so a test can assert on the request as
//! well as on the result.
use futures::StreamExt;
use pcap_domain::{
    ByteCount, CaptureFormat, CaptureSource, Completeness, DissectionStatus, Endpoint, PacketCount,
    PacketDetail, PacketNumber, PacketRecord, ProtocolLayer, Timestamp,
};
use pcap_ports::{
    AnalysisError, CaptureInfo, CaptureInfoPort, CaptureMetadata, CaptureMetadataReader,
    PacketAnalyzer, PacketDetailAnalyzer, PacketStreamQuery,
};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

/// Engine output that cannot be decoded, as a test fixture message.
pub const NON_UTF8: &str = "frame 12: output is not valid UTF-8";

/// Reference timestamp used by the fixtures: 2023-11-14T22:13:20Z.
const BASE_MICROS: i64 = 1_700_000_000_000_000;

/// The built-in rule table as default configuration resolves it, so a use-case
/// test wires the detector the composition root does and coverage rows are real.
pub fn rule_set() -> Arc<pcap_infrastructure::RuleSet> {
    Arc::new(
        pcap_infrastructure::RuleRegistry::builtin()
            .resolve(&pcap_infrastructure::DetectionConfig::default())
            .expect("the built-in table resolves"),
    )
}

/// A record with the default pair, 60 captured bytes and a distinct timestamp.
pub fn record_with(number: u64) -> PacketRecord {
    record_at(
        number,
        BASE_MICROS.saturating_add(i64::try_from(number).unwrap_or_default()),
    )
}

/// A record of the default pair at an explicit timestamp.
pub fn record_at(number: u64, micros: i64) -> PacketRecord {
    record_between(
        number,
        Endpoint::network("10.0.0.1", Some(1234)),
        Endpoint::network("10.0.0.2", Some(443)),
        "frame:eth:ip:tcp",
        60,
        micros,
    )
}

/// A fully populated TCP record between two typed endpoints.
pub fn record_between(
    number: u64,
    source: Endpoint,
    destination: Endpoint,
    protocols: &str,
    bytes: u64,
    micros: i64,
) -> PacketRecord {
    PacketRecord {
        number: PacketNumber::new(number).expect("fixture frame number"),
        timestamp: Timestamp::micros(micros),
        source,
        destination,
        protocols: Some(protocols.to_owned()),
        captured_length: ByteCount(bytes),
        original_length: ByteCount(bytes),
        tcp_flags: None,
        retransmission: false,
        out_of_order: false,
        dissection: DissectionStatus::Dissected,
        info: Some("10.0.0.1:1234 <-> 10.0.0.2:443".to_owned()),
    }
}

/// A record whose endpoints the engine never resolved.
pub fn unknown_endpoint_record(number: u64) -> PacketRecord {
    PacketRecord {
        source: Endpoint::unknown(),
        destination: Endpoint::unknown(),
        ..record_with(number)
    }
}

/// A record addressed to itself, which belongs to no flow.
pub fn loopback_record(number: u64) -> PacketRecord {
    let endpoint = Endpoint::network("10.0.0.1", Some(1234));
    PacketRecord {
        source: endpoint.clone(),
        destination: endpoint,
        ..record_with(number)
    }
}

/// `count` readable records, numbered from one.
pub fn records_of(count: u64) -> Vec<Result<PacketRecord, AnalysisError>> {
    (1..=count).map(|number| Ok(record_with(number))).collect()
}

/// A finished stream of `items`, optionally ended by one trailing failure.
pub fn stream_of(
    items: Vec<Result<PacketRecord, AnalysisError>>,
    tail: Option<AnalysisError>,
) -> futures::stream::BoxStream<'static, Result<PacketRecord, AnalysisError>> {
    let mut items = items;
    if let Some(error) = tail {
        items.push(Err(error));
    }
    futures::stream::iter(items).boxed()
}

/// One streamed failure, written inline where a test lists its items.
pub fn stream_failure(error: AnalysisError) -> Result<PacketRecord, AnalysisError> {
    Err(error)
}

/// What the fakes learned from the services under test.
#[derive(Clone, Default)]
pub struct Recording(Arc<Mutex<Observed>>);

#[derive(Default)]
struct Observed {
    engine_calls: usize,
    inspections: usize,
    queries: Vec<PacketStreamQuery>,
    tokens: Vec<CancellationToken>,
}

impl Recording {
    /// Notes one stream request against the packet port.
    pub fn record_query(&self, query: &PacketStreamQuery, cancel: &CancellationToken) {
        if let Ok(mut observed) = self.0.lock() {
            observed.engine_calls = observed.engine_calls.saturating_add(1);
            observed.queries.push(query.clone());
            observed.tokens.push(cancel.clone());
        }
    }

    /// Notes one call against the engine-facing capture port.
    pub fn record_engine_call(&self, cancel: &CancellationToken) {
        if let Ok(mut observed) = self.0.lock() {
            observed.engine_calls = observed.engine_calls.saturating_add(1);
            observed.tokens.push(cancel.clone());
        }
    }

    /// Notes one read against the filesystem-facing port.
    pub fn record_inspection(&self) {
        if let Ok(mut observed) = self.0.lock() {
            observed.inspections = observed.inspections.saturating_add(1);
        }
    }

    pub fn engine_calls(&self) -> usize {
        self.snapshot().engine_calls
    }

    pub fn inspections(&self) -> usize {
        self.snapshot().inspections
    }

    /// Requests the services made, in arrival order.
    pub fn queries(&self) -> Vec<PacketStreamQuery> {
        self.snapshot().queries
    }

    /// Tokens the services were handed, in arrival order.
    pub fn tokens(&self) -> Vec<CancellationToken> {
        self.snapshot().tokens
    }

    fn snapshot(&self) -> Observed {
        self.0
            .lock()
            .map(|observed| Observed {
                engine_calls: observed.engine_calls,
                inspections: observed.inspections,
                queries: observed.queries.clone(),
                tokens: observed.tokens.clone(),
            })
            .unwrap_or_default()
    }
}

/// Where the fake packet port gets its records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    /// Yields the listed items and ends.
    Replay,
    /// Yields the listed items, then waits to be cancelled and reports the stop.
    WaitForCancel,
}

/// In-memory packet port that replays a fixed script.
#[derive(Clone)]
pub struct FakeAnalyzer {
    items: Arc<Vec<Result<PacketRecord, AnalysisError>>>,
    behaviour: Behaviour,
    recording: Recording,
}

impl FakeAnalyzer {
    /// Replays readable records.
    pub fn records(records: Vec<PacketRecord>) -> Self {
        Self::replaying(records.into_iter().map(Ok).collect())
    }

    /// Replays a script that may interleave readable and undecodable items.
    pub fn replaying(items: Vec<Result<PacketRecord, AnalysisError>>) -> Self {
        Self {
            items: Arc::new(items),
            behaviour: Behaviour::Replay,
            recording: Recording::default(),
        }
    }

    /// Refuses the request outright, as an unavailable engine does.
    pub fn failing(error: AnalysisError) -> Self {
        Self::replaying(vec![Err(error)])
    }

    /// Emits its items and then stops only when the caller cancels it.
    pub fn waiting_for_cancel(items: Vec<Result<PacketRecord, AnalysisError>>) -> Self {
        Self {
            items: Arc::new(items),
            behaviour: Behaviour::WaitForCancel,
            recording: Recording::default(),
        }
    }

    /// Reports what the service asked for.
    pub fn with_recording(mut self, recording: Recording) -> Self {
        self.recording = recording;
        self
    }
}

impl PacketAnalyzer for FakeAnalyzer {
    fn summarize_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> futures::stream::BoxStream<'_, Result<PacketRecord, AnalysisError>> {
        self.recording.record_query(&query, &cancel);
        let items = Arc::clone(&self.items);
        match self.behaviour {
            Behaviour::Replay => futures::stream::iter((*items).clone()).boxed(),
            Behaviour::WaitForCancel => {
                futures::stream::unfold(Wait::Items(0), move |state| {
                    let items = Arc::clone(&items);
                    let cancel = cancel.clone();
                    async move {
                        match state {
                            Wait::Items(index) => {
                                if let Some(item) = items.get(index as usize).cloned() {
                                    Some((item, Wait::Items(index + 1)))
                                } else {
                                    // The engine keeps producing until the caller
                                    // stops it, then reports the stop itself.
                                    cancel.cancelled().await;
                                    Some((Err(AnalysisError::Cancelled), Wait::Done))
                                }
                            }
                            Wait::Done => None,
                        }
                    }
                })
                .boxed()
            }
        }
    }
}

/// Position of the waiting fake inside its script.
enum Wait {
    Items(u64),
    Done,
}

/// In-memory dissection port with a one-layer tree.
pub struct FakeDetail {
    /// Layers returned for any frame.
    pub layers: Vec<ProtocolLayer>,
    pub completeness: Completeness,
}

impl FakeDetail {
    pub fn one_layer() -> Self {
        Self {
            layers: vec![ProtocolLayer::new("frame")
                .with_show_name("Frame")
                .add_field("frame.number", "1")
                .add_child(ProtocolLayer::new("tcp").add_field("tcp.flags", "0x0012"))],
            completeness: Completeness::Complete,
        }
    }
}

#[async_trait::async_trait]
impl PacketDetailAnalyzer for FakeDetail {
    async fn detail(
        &self,
        _source: &CaptureSource,
        frame_number: u64,
        _cancel: CancellationToken,
    ) -> Result<PacketDetail, AnalysisError> {
        Ok(PacketDetail {
            frame_number: PacketNumber::new(frame_number)
                .map_err(|_| AnalysisError::InvalidArgument("frame number".into()))?,
            layers: self.layers.clone(),
            completeness: self.completeness,
        })
    }
}

/// Dissection port that always refuses, carrying the given error.
pub struct FailedDetail(pub AnalysisError);

#[async_trait::async_trait]
impl PacketDetailAnalyzer for FailedDetail {
    async fn detail(
        &self,
        _source: &CaptureSource,
        _frame_number: u64,
        _cancel: CancellationToken,
    ) -> Result<PacketDetail, AnalysisError> {
        Err(self.0.clone())
    }
}

/// Filesystem port that describes every capture the same way.
pub struct FakeReader {
    recording: Recording,
    error: Option<AnalysisError>,
}

impl FakeReader {
    pub fn new(recording: Recording) -> Self {
        Self {
            recording,
            error: None,
        }
    }

    /// A port that reports the file as unreachable, as an authorization does.
    pub fn denied() -> Self {
        Self {
            recording: Recording::default(),
            error: Some(AnalysisError::AccessDenied(
                "outside the authorized roots".into(),
            )),
        }
    }
}

impl CaptureMetadataReader for FakeReader {
    fn inspect(&self, capture_path: &str) -> Result<CaptureMetadata, AnalysisError> {
        self.recording.record_inspection();
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let file_name = capture_path
            .rsplit(['/', '\\'])
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or(capture_path)
            .to_owned();
        Ok(CaptureMetadata {
            file_name,
            file_size: ByteCount(4_096),
            format: CaptureFormat::PcapNg,
            content_hash: None,
        })
    }
}

/// Engine-facing capture port with a scripted answer.
pub struct FakeInfoPort {
    recording: Recording,
    info: Option<CaptureInfo>,
    error: Option<AnalysisError>,
}

impl FakeInfoPort {
    /// A capture whose bounds the engine could measure.
    pub fn measured() -> Self {
        Self {
            recording: Recording::default(),
            info: Some(CaptureInfo {
                packet_count: Some(PacketCount(42)),
                first_timestamp: Timestamp::micros(10),
                last_timestamp: Timestamp::micros(20),
                completeness: Completeness::Complete,
            }),
            error: None,
        }
    }

    /// A capture the engine refuses to measure.
    pub fn failing(error: AnalysisError) -> Self {
        Self {
            recording: Recording::default(),
            info: None,
            error: Some(error),
        }
    }

    pub fn with_recording(mut self, recording: Recording) -> Self {
        self.recording = recording;
        self
    }
}

#[async_trait::async_trait]
impl CaptureInfoPort for FakeInfoPort {
    async fn capture_info(
        &self,
        _source: &CaptureSource,
        cancel: CancellationToken,
    ) -> Result<CaptureInfo, AnalysisError> {
        self.recording.record_engine_call(&cancel);
        // A stopped request is never reported as a measurement.
        if cancel.is_cancelled() {
            return Err(AnalysisError::Cancelled);
        }
        match (&self.info, &self.error) {
            (Some(info), _) => Ok(info.clone()),
            (None, Some(error)) => Err(error.clone()),
            (None, None) => Ok(CaptureInfo::unknown()),
        }
    }
}

/// A finished flow analysis with nothing measured, for lifecycle tests.
pub fn empty_flows() -> crate::execution::registry::TaskResult {
    crate::execution::registry::TaskResult::Flows(Arc::new(
        crate::services::flow::FlowAnalysis::empty(),
    ))
}

/// A finished session analysis with nothing measured, for lifecycle tests.
pub fn empty_sessions() -> crate::execution::registry::TaskResult {
    crate::execution::registry::TaskResult::Sessions(Arc::new(
        crate::services::session::SessionAnalysis::empty(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    #[tokio::test]
    async fn the_replay_fake_ends_after_its_script() {
        let recording = Recording::default();
        let analyzer = FakeAnalyzer::records(vec![record_with(1), record_with(2)])
            .with_recording(recording.clone());
        let items = analyzer
            .summarize_stream(
                PacketStreamQuery::new(CaptureSource::new("a.pcap")),
                CancellationToken::new(),
            )
            .collect::<Vec<_>>()
            .await;
        assert_eq!(items.len(), 2);
        assert_eq!(recording.engine_calls(), 1, "one stream was opened");
        assert_eq!(recording.queries()[0].record_limit, None);
    }

    #[tokio::test]
    async fn the_waiting_fake_stops_only_when_it_is_cancelled() {
        let recording = Recording::default();
        let analyzer =
            FakeAnalyzer::waiting_for_cancel(records_of(2)).with_recording(recording.clone());
        let cancel = CancellationToken::new();
        let mut stream = analyzer.summarize_stream(
            PacketStreamQuery::new(CaptureSource::new("a.pcap")),
            cancel.clone(),
        );
        assert!(stream.next().await.expect("record").is_ok());
        assert!(stream.next().await.expect("record").is_ok());
        cancel.cancel();
        let error = stream.next().await.expect("stop").expect_err("cancelled");
        assert!(matches!(error, AnalysisError::Cancelled));
        assert!(stream.next().await.is_none(), "the stream then ends");
        assert_eq!(recording.engine_calls(), 1);
        assert!(recording.tokens()[0].is_cancelled());
    }

    #[test]
    fn fixtures_describe_a_pair_and_its_absences() {
        let record = record_with(3);
        assert_eq!(record.number.get(), 3);
        assert_eq!(record.captured_length, ByteCount(60));
        assert_eq!(record.transport(), Some("tcp"));
        assert!(!record.is_truncated());
        assert!(unknown_endpoint_record(1).source.is_unknown());
        assert_eq!(
            loopback_record(1).source,
            loopback_record(1).destination,
            "a self-addressed pair is not a flow"
        );
        assert_eq!(records_of(4).len(), 4);
    }
}
