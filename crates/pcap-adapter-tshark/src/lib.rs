//! TShark process adapter.
//!
//! The crate is split by concern: [`command`] builds and validates the argument
//! vector, [`decode`] turns engine output into typed records, [`process`]
//! supervises the child process and streams its output under back pressure, and
//! [`capability`] records what the installed engine can actually do. This module
//! wires those pieces onto the port traits, so nothing outside the adapter has to
//! know that TShark exists.
mod capability;
mod command;
mod decode;
mod mapping;
mod process;

pub use capability::TsharkCapability;
pub use command::{OutputFormat, TsharkCommandSpec};
pub use process::{last_cancellation_latency_micros, ProcessLimits, MAX_STDERR_BYTES};

use crate::capability::{probe, probe_fields, FieldCapabilities};
use crate::decode::RecordDecoder;
use futures::{stream::BoxStream, StreamExt};
use pcap_domain::{CaptureSource, PacketDetail, PacketRecord, Timestamp};
use pcap_ports::{
    AnalysisError, CaptureInfo, CaptureInfoPort, ObservationEvent, PacketAnalyzer,
    PacketDetailAnalyzer, PacketObservationAnalyzer, PacketStreamQuery,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Record ceiling applied when the caller asks for an unbounded scan.
pub const DEFAULT_MAX_PACKET_LIMIT: u64 = 10_000;
/// Concurrency and channel defaults, overridden by configuration.
const DEFAULT_CHANNEL_CAPACITY: usize = 256;
const DEFAULT_PROCESS_SLOTS: usize = 4;
const DEFAULT_MAX_RECORD_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// What the installed engine reported, plus the format chosen for record scans.
#[derive(Clone, Debug)]
struct EngineProfile {
    capability: Option<TsharkCapability>,
    /// Resolved output format for summary scans.
    summary: OutputFormat,
    /// Format used when a scan is expected to walk a whole capture.
    traversal: OutputFormat,
    /// Protocol groups the engine's own field table describes, once probed.
    fields: Option<FieldCapabilities>,
}

/// Runs TShark as a supervised child process and streams typed records.
#[derive(Clone, Debug)]
pub struct TsharkAdapter {
    executable: PathBuf,
    limits: ProcessLimits,
    slots: Arc<Semaphore>,
    /// Format requested through configuration before capability is known.
    preferred: OutputFormat,
    max_packet_limit: u64,
    profile: Arc<Mutex<EngineProfile>>,
}

impl TsharkAdapter {
    fn new(executable: PathBuf, timeout: Duration) -> Self {
        Self {
            executable,
            limits: ProcessLimits::new(
                timeout,
                DEFAULT_MAX_RECORD_BYTES,
                DEFAULT_MAX_OUTPUT_BYTES,
                DEFAULT_CHANNEL_CAPACITY,
            ),
            slots: Arc::new(Semaphore::new(DEFAULT_PROCESS_SLOTS)),
            preferred: OutputFormat::Fields,
            max_packet_limit: DEFAULT_MAX_PACKET_LIMIT,
            profile: Arc::new(Mutex::new(EngineProfile {
                capability: None,
                summary: OutputFormat::Fields,
                traversal: OutputFormat::Fields,
                fields: None,
            })),
        }
    }

    /// Uses `TSHARK_PATH` when set, otherwise the `tshark` found on `PATH`.
    pub fn discover(timeout: Duration) -> Result<Self, AnalysisError> {
        let executable = std::env::var_os("TSHARK_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("tshark"));
        Ok(Self::with_executable(executable, timeout))
    }

    pub fn with_executable(executable: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self::new(executable.into(), timeout)
    }

    pub fn with_limits(mut self, max_record_bytes: usize, max_output_bytes: usize) -> Self {
        self.limits.max_record_bytes = max_record_bytes.clamp(1, 16 * 1024 * 1024);
        self.limits.max_output_bytes = max_output_bytes.clamp(1, 64 * 1024 * 1024);
        self
    }

    /// Size of the bounded channel that applies back pressure to the engine.
    pub fn with_channel_capacity(mut self, channel_capacity: usize) -> Self {
        self.limits.channel_capacity = channel_capacity.clamp(1, 4096);
        self
    }

    pub fn with_max_concurrent_processes(mut self, max: usize) -> Self {
        self.slots = Arc::new(Semaphore::new(max.clamp(1, 64)));
        self
    }

    /// Ceiling on the stderr kept for one invocation's diagnostics
    /// (PCAP-SD-013 section 9.3). Configuration may tighten the documented
    /// default, never widen it.
    pub fn with_max_stderr_bytes(mut self, max_stderr_bytes: usize) -> Self {
        self.limits.max_stderr_bytes = max_stderr_bytes.clamp(1024, MAX_STDERR_BYTES);
        self
    }

    /// Preferred record format for summary scans. `json` is only meaningful for
    /// a single frame, so it is treated as the cheap columnar default.
    pub fn with_output_format(mut self, format: OutputFormat) -> Self {
        self.preferred = format;
        self.reconcile_profile();
        self
    }

    pub fn with_output_format_str(self, format: &str) -> Result<Self, AnalysisError> {
        let parsed = OutputFormat::parse(format)?;
        Ok(self.with_output_format(parsed))
    }

    /// Ceiling for scans the caller leaves unbounded.
    pub fn with_max_packet_limit(mut self, max_packet_limit: u64) -> Self {
        self.max_packet_limit = max_packet_limit.max(1);
        self
    }

    pub fn timeout(&self) -> Duration {
        self.limits.timeout
    }

    pub fn max_packet_limit(&self) -> u64 {
        self.max_packet_limit
    }

    /// Formats currently in use, after any capability-driven fallback.
    pub fn output_formats(&self) -> (OutputFormat, OutputFormat) {
        let profile = self.locked();
        (profile.summary, profile.traversal)
    }

    fn locked(&self) -> EngineProfile {
        self.profile
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Applies the preferred format until the engine says otherwise.
    fn reconcile_profile(&mut self) {
        let capability = self.locked().capability;
        let profile = match capability {
            Some(capability) => {
                EngineProfile::blank(self.preferred).resolved(self.preferred, &capability)
            }
            // Without a probed engine the request is kept, except that a record
            // stream can never be JSON: that format describes one frame only.
            None => EngineProfile::blank(self.preferred),
        };
        self.profile = Arc::new(Mutex::new(profile));
    }

    /// Reads the engine's version banner once and settles on supported formats.
    /// The field table is consulted in the same breath because the observation
    /// pipeline needs it before it can decide which columns to request; an
    /// engine that will not print a table keeps the full request rather than an
    /// empty one.
    pub async fn verify(&self) -> Result<TsharkCapability, AnalysisError> {
        if let Some(capability) = self.locked().capability {
            return Ok(capability);
        }
        let capability = probe(&self.executable, self.limits.timeout).await?;
        let fields = probe_fields(&self.executable, self.limits.timeout)
            .await
            .ok();
        let mut profile =
            EngineProfile::blank(self.preferred).resolved(self.preferred, &capability);
        profile.fields = fields;
        *self
            .profile
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = profile;
        Ok(capability)
    }

    /// Protocol groups the probed engine does not describe (§4.4). Empty while
    /// no engine has been consulted, because an unknown engine is assumed
    /// capable; batch A1 keeps the report inside the adapter.
    pub fn missing_field_groups(&self) -> Vec<&'static str> {
        self.locked()
            .fields
            .map_or(Vec::new(), FieldCapabilities::missing_groups)
    }

    /// Records which groups the engine's field table describes, without running
    /// an engine, so the capability path stays testable on machines that have
    /// no TShark installed.
    #[cfg(test)]
    fn set_field_capabilities(&self, fields: FieldCapabilities) {
        let mut guard = self
            .profile
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.fields = Some(fields);
    }

    /// Record cap handed to `-c`: the caller's own bound wins, otherwise the
    /// configured ceiling keeps an open-ended scan finite.
    fn record_budget(&self, requested: Option<u64>) -> Option<u64> {
        match requested {
            Some(limit) if limit > 0 => Some(limit),
            Some(_) => None,
            None => Some(self.max_packet_limit.max(1)),
        }
    }
}

impl EngineProfile {
    /// A profile that has not consulted an engine yet.
    const fn blank(preferred: OutputFormat) -> Self {
        let record_format = match preferred {
            OutputFormat::Json => OutputFormat::Fields,
            other => other,
        };
        Self {
            capability: None,
            summary: record_format,
            traversal: record_format,
            fields: None,
        }
    }

    /// Chooses the formats an engine of this capability can produce. Summary scans
    /// use the cheap columnar output; a whole-capture traversal keeps the
    /// self-describing EK stream when the engine supports it.
    fn resolved(mut self, preferred: OutputFormat, capability: &TsharkCapability) -> Self {
        self.capability = Some(capability.clone());
        let preferred = match preferred {
            OutputFormat::Json => OutputFormat::Fields,
            other => other,
        };
        let (summary, _) = capability.resolve(preferred);
        let (traversal, _) = capability.resolve(if capability.supports(OutputFormat::Ek) {
            OutputFormat::Ek
        } else {
            summary
        });
        self.summary = summary;
        self.traversal = traversal;
        self
    }
}

impl PacketAnalyzer for TsharkAdapter {
    fn summarize_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> BoxStream<'_, Result<PacketRecord, AnalysisError>> {
        let profile = self.locked();
        let bounded = query.record_limit.is_some();
        let output = if bounded {
            profile.summary
        } else {
            profile.traversal
        };
        let spec = TsharkCommandSpec::summary(
            &query.source.path,
            output,
            self.record_budget(query.record_limit),
            query.filter,
        );
        let args = match spec.build() {
            Ok(args) => args,
            Err(error) => return futures::stream::once(async move { Err(error) }).boxed(),
        };
        let decoder = match output {
            OutputFormat::Fields => RecordDecoder::Fields {
                specs: command::SUMMARY_FIELDS,
            },
            other => RecordDecoder::for_output(other),
        };
        process::stream_records(
            self.executable.clone().into_os_string(),
            args,
            self.limits,
            self.slots.clone(),
            cancel,
            decoder,
        ) as BoxStream<'_, Result<PacketRecord, AnalysisError>>
    }
}

impl PacketObservationAnalyzer for TsharkAdapter {
    /// Streams standardized observations, reusing the supervised process, the
    /// bounded channel and the cancellation semantics of the record stream and
    /// replacing only the decoding step.
    ///
    /// The scan is always columnar: EK describes a packet block rather than one
    /// row per requested field, so the standardized layers could not be keyed
    /// on it. Single record failures surface as [`ObservationEvent::Issue`]
    /// items; the stream itself still ends with a trailing `Err` only when the
    /// engine is broken (PCAP-SD-002 §9.3).
    fn observe_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> BoxStream<'_, Result<ObservationEvent, AnalysisError>> {
        let profile = self.locked();
        let capability = profile
            .fields
            .unwrap_or_else(FieldCapabilities::assume_supported);
        if capability.blocks_analysis() {
            // Every observation is keyed on the frame number, so an engine
            // without it cannot standardize anything (§4.4).
            return futures::stream::once(async move {
                Err(AnalysisError::Internal(
                    "the engine does not describe frame.number, so records cannot be standardized"
                        .into(),
                ))
            })
            .boxed();
        }
        let specs: Vec<command::FieldSpec> = command::SUMMARY_FIELDS
            .iter()
            .copied()
            .filter(|spec| capability.supports(spec.name))
            .collect();
        let spec = TsharkCommandSpec::observation(
            &query.source.path,
            self.record_budget(query.record_limit),
            query.filter,
            specs.clone(),
        );
        let args = match spec.build() {
            Ok(args) => args,
            Err(error) => return futures::stream::once(async move { Err(error) }).boxed(),
        };
        // One line can carry both the standardized record and the reasons it is
        // incomplete, so the handler hands back a whole list which is then
        // flattened into the event stream the caller sees.
        let handler: process::LineHandler<Vec<ObservationEvent>> =
            Box::new(move |line, _| Ok(Some(mapping::observation_from_fields(line, &specs))));
        process::stream_items(
            self.executable.clone().into_os_string(),
            args,
            self.limits,
            self.slots.clone(),
            cancel,
            handler,
        )
        .flat_map(
            |outcome| -> BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
                match outcome {
                    Ok(events) => futures::stream::iter(events.into_iter().map(Ok)).boxed(),
                    // An engine level problem still ends the stream with one
                    // trailing error, exactly like the record stream (§9.3).
                    Err(error) => futures::stream::once(async move { Err(error) }).boxed(),
                }
            },
        )
        .boxed()
    }
}

#[async_trait::async_trait]
impl PacketDetailAnalyzer for TsharkAdapter {
    async fn detail(
        &self,
        source: &CaptureSource,
        frame_number: u64,
        cancel: CancellationToken,
    ) -> Result<PacketDetail, AnalysisError> {
        if frame_number == 0 {
            return Err(AnalysisError::InvalidArgument(
                "frame number must be at least one".into(),
            ));
        }
        let args = TsharkCommandSpec::detail(&source.path, frame_number).build()?;
        let json = process::collect_output(
            self.executable.clone().into_os_string(),
            args,
            self.limits,
            self.slots.clone(),
            cancel,
        )
        .await?;
        decode::json_tree::decode_detail(&json, frame_number)
    }
}

#[async_trait::async_trait]
impl CaptureInfoPort for TsharkAdapter {
    /// Counts records and measures time bounds from the two cheapest columns.
    /// A capped or interrupted scan reports partial completeness rather than a
    /// guessed total.
    async fn capture_info(
        &self,
        source: &CaptureSource,
        cancel: CancellationToken,
    ) -> Result<CaptureInfo, AnalysisError> {
        let budget = self.max_packet_limit;
        let args = TsharkCommandSpec::info(&source.path, Some(budget)).build()?;
        let decoder = RecordDecoder::Fields {
            specs: command::INFO_FIELDS,
        };
        let mut stream = std::pin::pin!(process::stream_records(
            self.executable.clone().into_os_string(),
            args,
            self.limits,
            self.slots.clone(),
            cancel,
            decoder,
        ));
        let mut counted = 0u64;
        let mut failed = 0u64;
        let mut first = None;
        let mut last = None;
        let mut complete = true;
        while let Some(item) = stream.next().await {
            match item {
                Ok(record) => {
                    counted = counted.saturating_add(1);
                    if record.timestamp.is_known() {
                        first = Some(Timestamp::earliest(first, record.timestamp));
                        last = Some(Timestamp::latest(last, record.timestamp));
                    }
                }
                // One unreadable record does not invalidate the rest of the count.
                Err(AnalysisError::ParseFailed(_)) => failed = failed.saturating_add(1),
                Err(AnalysisError::Timeout) | Err(AnalysisError::Cancelled) => {
                    complete = false;
                    break;
                }
                Err(AnalysisError::ResourceLimit(_)) => {
                    complete = false;
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        let capped = counted >= budget;
        Ok(CaptureInfo {
            packet_count: (!capped || complete).then_some(pcap_domain::PacketCount(counted)),
            first_timestamp: first.unwrap_or_default(),
            last_timestamp: last.unwrap_or_default(),
            completeness: if complete && !capped && failed == 0 {
                pcap_domain::Completeness::Complete
            } else {
                pcap_domain::Completeness::Partial
            },
        })
    }
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;
    use crate::process::terminate_and_reap;
    use futures::TryStreamExt;
    use pcap_domain::{PacketNumber, PacketQuality};
    use pcap_ports::{AnalysisErrorKind, IssueKind};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Instant;
    use tokio::process::Command;

    /// A stand-in engine that ignores its arguments and outlives any test timeout.
    fn slow_stub(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create stub directory");
        let script = dir.join("slow-tshark");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").expect("write stub");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make stub executable");
        script
    }

    /// An engine that streams records forever, so a consumer can stop mid-scan.
    fn chatty_stub(dir: &Path, record_delay_ms: u64) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create stub directory");
        let script = dir.join("chatty-tshark");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nwhile :; do printf '1\\t1700000000.000000\\t60\\t60\\teth:ip:tcp\\t10.0.0.1\\t\\t\\t10.0.0.2\\t\\t\\t1234\\t\\t443\\t\\t0x00000012\\t\\t\\n'; sleep 0.{}; done\n",
                record_delay_ms as f64 / 1000.0
            ),
        )
        .expect("write stub");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make stub executable");
        script
    }

    fn work_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("r-tshark-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn process_alive(pid: u32) -> bool {
        std::process::Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn adapter(executable: impl Into<PathBuf>, timeout: Duration) -> TsharkAdapter {
        TsharkAdapter::with_executable(executable, timeout)
            .with_output_format(OutputFormat::Fields)
            .with_channel_capacity(2)
    }

    fn source(dir: &Path) -> CaptureSource {
        CaptureSource::new(dir.join("capture.pcap"))
    }

    /// Reads the whole stream, mirroring what the application layer does.
    async fn drain(
        adapter: &TsharkAdapter,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> Result<Vec<PacketRecord>, AnalysisError> {
        adapter.summarize_stream(query, cancel).try_collect().await
    }

    #[tokio::test]
    async fn terminate_and_reap_kills_and_reaps_the_child() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = child.id().expect("a running child has a pid");
        let started = Instant::now();
        terminate_and_reap(&mut child).await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "reaping waited for the process to exit on its own"
        );
        assert!(
            child.id().is_none(),
            "the exit status was never collected, so wait() did not run"
        );
        assert!(
            !process_alive(pid),
            "process {pid} was killed but never reaped"
        );
    }

    #[tokio::test]
    async fn cancellation_stops_the_engine_and_reports_cancelled() {
        let dir = work_dir("cancel-summarize");
        let engine = slow_stub(&dir);
        let adapter = adapter(engine, Duration::from_secs(60));
        let token = CancellationToken::new();
        let canceller = token.clone();
        let watcher = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            canceller.cancel();
        });
        let started = Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            drain(
                &adapter,
                PacketStreamQuery::new(source(&dir)).with_record_limit(Some(10)),
                token,
            ),
        )
        .await
        .expect("cancellation must return promptly instead of waiting for the engine")
        .expect_err("a cancelled analysis must fail");
        assert_eq!(error.kind(), AnalysisErrorKind::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            last_cancellation_latency_micros() > 0,
            "the cancellation latency is measurable"
        );
        watcher.await.expect("canceller task panicked");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn timeout_stops_the_engine_and_reports_timeout() {
        let dir = work_dir("timeout-summarize");
        let adapter = adapter(slow_stub(&dir), Duration::from_millis(500));
        let started = Instant::now();
        let error = drain(
            &adapter,
            PacketStreamQuery::new(source(&dir)).with_record_limit(Some(10)),
            CancellationToken::new(),
        )
        .await
        .expect_err("a stalled engine must time out");
        assert_eq!(error.kind(), AnalysisErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the timeout path kept waiting for the engine"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn records_produced_before_a_stop_survive_the_stream() {
        let dir = work_dir("partial-summarize");
        let adapter = adapter(chatty_stub(&dir, 5), Duration::from_secs(30));
        let token = CancellationToken::new();
        let canceller = token.clone();
        let mut stream = std::pin::pin!(adapter.summarize_stream(
            PacketStreamQuery::new(source(&dir)).with_record_limit(Some(1_000_000)),
            token,
        ));
        let mut records = Vec::new();
        let mut trailing = None;
        let mut stopped = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(record) => {
                    records.push(record);
                    if !stopped {
                        // Stop as soon as one record is in hand: the records read
                        // before the stop must still be the ones delivered.
                        stopped = true;
                        canceller.cancel();
                    }
                }
                Err(error) => trailing = Some(error),
            }
        }
        assert!(
            !records.is_empty(),
            "records read before the stop must reach the consumer"
        );
        assert_eq!(
            trailing
                .expect("a cancelled scan reports why it stopped")
                .kind(),
            AnalysisErrorKind::Cancelled
        );
        assert_eq!(records[0].number, PacketNumber::new(1).expect("frame 1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dropping_the_stream_stops_the_engine_promptly() {
        let dir = work_dir("drop-summarize");
        let adapter =
            adapter(chatty_stub(&dir, 10), Duration::from_secs(60)).with_channel_capacity(1);
        let slots = adapter.slots.clone();
        let started = Instant::now();
        {
            let mut stream = std::pin::pin!(adapter.summarize_stream(
                PacketStreamQuery::new(source(&dir)).with_record_limit(Some(1_000_000)),
                CancellationToken::new(),
            ));
            let _ = stream.next().await.expect("first record").expect("ok");
        }
        for _ in 0..100 {
            if slots.available_permits() == DEFAULT_PROCESS_SLOTS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            slots.available_permits(),
            DEFAULT_PROCESS_SLOTS,
            "the engine outlived its consumer"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn detail_cancellation_stops_the_engine_and_reports_cancelled() {
        let dir = work_dir("cancel-detail");
        let adapter = adapter(slow_stub(&dir), Duration::from_secs(60));
        let token = CancellationToken::new();
        let canceller = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            canceller.cancel();
        });
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            adapter.detail(&source(&dir), 1, token),
        )
        .await
        .expect("detail cancellation must return promptly")
        .expect_err("a cancelled detail lookup must fail");
        assert_eq!(error.kind(), AnalysisErrorKind::Cancelled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_invalid_filter_is_reported_without_starting_a_process() {
        let dir = work_dir("bad-filter");
        let adapter = adapter(slow_stub(&dir), Duration::from_secs(5));
        let started = Instant::now();
        let error = drain(
            &adapter,
            PacketStreamQuery::new(source(&dir))
                .with_filter(Some(format!("f{}", "g".repeat(3000)))),
            CancellationToken::new(),
        )
        .await
        .expect_err("an oversized filter must be refused");
        assert_eq!(error.kind(), AnalysisErrorKind::InvalidArgument);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a refused command must not wait on an engine that was never started"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn capture_info_counts_records_and_measures_bounds() {
        let dir = work_dir("capture-info");
        let adapter = adapter(
            script(
                &dir,
                "two-rows",
                "#!/bin/sh\nprintf '1\\t1700000000.100000\\n2\\t1700000000.900000\\n'\n",
            ),
            Duration::from_secs(10),
        );
        let info = adapter
            .capture_info(&source(&dir), CancellationToken::new())
            .await
            .expect("measured info");
        assert_eq!(info.packet_count.map(|count| count.get()), Some(2));
        assert_eq!(
            info.first_timestamp,
            Timestamp::from_epoch_seconds("1700000000.100000").expect("valid")
        );
        assert_eq!(
            info.last_timestamp,
            Timestamp::from_epoch_seconds("1700000000.900000").expect("valid")
        );
        assert_eq!(info.completeness, pcap_domain::Completeness::Complete);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_unbounded_scan_is_capped_by_the_configured_budget() {
        let dir = work_dir("budget");
        let adapter = adapter(slow_stub(&dir), Duration::from_secs(1)).with_max_packet_limit(25);
        let args = TsharkCommandSpec::summary(
            &source(&dir).path,
            OutputFormat::Ek,
            adapter.record_budget(None),
            None,
        )
        .build()
        .expect("valid command");
        assert!(args.iter().any(|arg| arg.to_string_lossy() == "25"));
        assert_eq!(
            adapter
                .record_budget(Some(900_000))
                .expect("caller bound honoured"),
            900_000,
            "a caller-supplied bound is never clamped downwards"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_preferred_json_format_degrades_onto_columns() {
        let adapter = TsharkAdapter::with_executable("tshark", Duration::from_secs(1))
            .with_output_format(OutputFormat::Json);
        assert_eq!(
            adapter.output_formats(),
            (OutputFormat::Fields, OutputFormat::Fields),
            "a record stream is never JSON, probed engine or not"
        );
        let capability = TsharkCapability::parse("TShark (Wireshark) 4.2.6", "/usr/bin/tshark");
        let profile =
            EngineProfile::blank(OutputFormat::Json).resolved(OutputFormat::Json, &capability);
        assert_eq!(profile.summary, OutputFormat::Fields);
        assert_eq!(
            profile.traversal,
            OutputFormat::Ek,
            "a whole-capture traversal uses the self-describing stream"
        );
        let ancient = TsharkCapability::parse("TShark (Wireshark) 2.2.7", "/usr/bin/tshark");
        let profile = EngineProfile::blank(OutputFormat::Ek).resolved(OutputFormat::Ek, &ancient);
        assert_eq!(
            (profile.summary, profile.traversal),
            (OutputFormat::Fields, OutputFormat::Fields),
            "an engine without EK stays on columns"
        );
    }

    /// Builds one `-T fields` row in the order of the adapter's field table.
    fn engine_row(values: &[(&str, &str)]) -> String {
        engine_row_in(command::SUMMARY_FIELDS, values)
    }

    /// Builds a row for a narrowed column list, which is what an engine that
    /// lacks a protocol group actually prints.
    fn engine_row_in(specs: &[command::FieldSpec], values: &[(&str, &str)]) -> String {
        let mut cells = vec![String::new(); specs.len()];
        for (name, value) in values {
            let index = specs
                .iter()
                .position(|spec| spec.name == *name)
                .expect("a column the adapter requests");
            cells[index] = (*value).to_owned();
        }
        cells.join("\t")
    }

    /// A complete TCP record, so a test can break exactly one column of it.
    fn tcp_values(number: &str) -> Vec<(&'static str, String)> {
        let defaults = [
            ("frame.time_epoch", "1700000000.100000"),
            ("frame.len", "66"),
            ("frame.cap_len", "66"),
            ("frame.protocols", "eth:ip:tcp"),
            ("ip.src", "10.0.0.1"),
            ("ip.dst", "10.0.0.2"),
            ("eth.src", "aa:bb:cc:dd:ee:ff"),
            ("eth.dst", "00:11:22:33:44:55"),
            ("tcp.srcport", "1234"),
            ("tcp.dstport", "443"),
            ("tcp.flags", "0x00000018"),
            ("ip.proto", "0x0006"),
            ("ip.ttl", "64"),
            ("tcp.seq_raw", "0x00000064"),
            ("tcp.ack_raw", "0x00000001"),
            ("tcp.len", "0"),
            ("tcp.window_size_value", "64240"),
        ];
        let mut values = vec![("frame.number", number.to_owned())];
        values.extend(defaults.map(|(name, value)| (name, value.to_owned())));
        values
    }

    fn row(values: &[(&'static str, String)]) -> String {
        let borrowed: Vec<(&str, &str)> = values
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        engine_row(&borrowed)
    }

    /// An engine that records the columns it was asked for, then prints rows.
    fn recording_stub(dir: &Path, argv_log: &Path, rows: &[String]) -> PathBuf {
        let mut body = format!(
            "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> '{}'; done\n",
            argv_log.display()
        );
        for row in rows {
            body.push_str(&format!("printf '%s\\n' '{row}'\n"));
        }
        script(dir, "recording-tshark", &body)
    }

    async fn observe(
        adapter: &TsharkAdapter,
        dir: &Path,
        cancel: CancellationToken,
    ) -> Result<
        (
            Vec<pcap_domain::PacketObservation>,
            Vec<pcap_ports::PacketIssue>,
        ),
        AnalysisError,
    > {
        let query = PacketStreamQuery::new(source(dir)).with_record_limit(Some(100));
        pcap_ports::collect_observations(adapter.observe_stream(query, cancel)).await
    }

    #[tokio::test]
    async fn observations_travel_with_their_isolated_quality_events() {
        let dir = work_dir("observe-events");
        let argv_log = dir.join("argv");
        let _ = std::fs::remove_file(&argv_log);
        std::fs::create_dir_all(&dir).expect("create stub directory");
        let mut incomplete = tcp_values("3");
        incomplete.retain(|(name, _)| *name != "tcp.window_size_value");
        let mut unnumbered = tcp_values("2");
        unnumbered.retain(|(name, _)| *name != "frame.number");
        let engine = recording_stub(
            &dir,
            &argv_log,
            &[row(&tcp_values("1")), row(&unnumbered), row(&incomplete)],
        );
        let adapter = adapter(engine, Duration::from_secs(20));
        let (packets, issues) = observe(&adapter, &dir, CancellationToken::new())
            .await
            .expect("a broken record never ends the stream");
        assert_eq!(
            packets
                .iter()
                .map(|item| item.packet_number)
                .collect::<Vec<_>>(),
            vec![1, 3],
            "the record without an identity is dropped, the rest keeps flowing"
        );
        assert_eq!(packets[0].packet_number, 1);
        assert_eq!(
            packets[0]
                .transport
                .as_ref()
                .and_then(|transport| transport.ports()),
            Some((1234, 443))
        );
        assert_eq!(issues.len(), 2, "{issues:?}");
        assert_eq!(
            issues[0].kind,
            IssueKind::Validation,
            "a missing frame number is a validation failure"
        );
        assert_eq!(issues[0].packet_number, None);
        assert_eq!(issues[0].quality, PacketQuality::Malformed);
        // A partial record is both a record and a report of what it lacks.
        assert_eq!(
            issues[1].packet_number,
            Some(3),
            "the partial record keeps its identity in the report"
        );
        assert_eq!(issues[1].quality, PacketQuality::Partial);
        assert!(issues[1].detail.contains("tcp header fields incomplete"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_observation_request_drops_the_groups_the_engine_lacks() {
        let dir = work_dir("observe-capability");
        let argv_log = dir.join("argv");
        std::fs::create_dir_all(&dir).expect("create stub directory");
        let capability = FieldCapabilities {
            ipv6: false,
            dns: false,
            tls: false,
            http: false,
            ..FieldCapabilities::assume_supported()
        };
        // The stub has to print exactly the columns such an engine is asked for.
        let specs: Vec<command::FieldSpec> = command::SUMMARY_FIELDS
            .iter()
            .copied()
            .filter(|spec| capability.supports(spec.name))
            .collect();
        let values = tcp_values("1");
        let borrowed: Vec<(&str, &str)> = values
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let engine = recording_stub(&dir, &argv_log, &[engine_row_in(&specs, &borrowed)]);
        let adapter = adapter(engine, Duration::from_secs(20));
        adapter.set_field_capabilities(capability);
        let (packets, issues) = observe(&adapter, &dir, CancellationToken::new())
            .await
            .expect("a narrowed request still decodes");
        assert_eq!(packets.len(), 1);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(
            adapter.missing_field_groups(),
            vec!["ipv6", "dns", "tls", "http"],
            "the downgrade is reportable"
        );
        let requested = std::fs::read_to_string(&argv_log).expect("argv log");
        for dropped in [
            "ipv6.nxt",
            "dns.id",
            "tls.handshake.type",
            "http.response.code",
        ] {
            assert!(
                !requested.contains(dropped),
                "{dropped} was requested although the engine lacks it"
            );
        }
        assert!(requested.contains("tcp.seq_raw"));
        assert!(requested.contains("_ws.col.Info"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_engine_without_frame_number_blocks_the_observation_stream() {
        let dir = work_dir("observe-blocked");
        let adapter = adapter(slow_stub(&dir), Duration::from_secs(5));
        adapter.set_field_capabilities(FieldCapabilities {
            frame: false,
            ..FieldCapabilities::assume_supported()
        });
        let error = observe(&adapter, &dir, CancellationToken::new())
            .await
            .expect_err("no record can be keyed without frame.number");
        assert_eq!(error.kind(), AnalysisErrorKind::Internal);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancellation_stops_the_observation_stream() {
        let dir = work_dir("observe-cancel");
        let adapter = adapter(slow_stub(&dir), Duration::from_secs(60));
        let token = CancellationToken::new();
        let canceller = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            canceller.cancel();
        });
        let started = Instant::now();
        let error = tokio::time::timeout(Duration::from_secs(10), observe(&adapter, &dir, token))
            .await
            .expect("cancellation must return promptly")
            .expect_err("a cancelled observation scan must fail");
        assert_eq!(error.kind(), AnalysisErrorKind::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create directory");
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("make executable");
        path
    }
}
