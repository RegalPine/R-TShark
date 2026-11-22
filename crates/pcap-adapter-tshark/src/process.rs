//! Process supervision: bounded pipes, back-pressured streaming, guaranteed reaping.
//!
//! A single task reads stdout line by line, decodes it and hands records to a
//! bounded channel, so a slow consumer applies back pressure to the engine
//! instead of buffering a capture. Every exit path kills and reaps the child and
//! joins the stderr reader, leaving no orphan process or dangling task.
use crate::decode::RecordDecoder;
use futures::stream::{unfold, BoxStream};
use futures::{StreamExt, TryStreamExt};
use pcap_domain::PacketRecord;
use pcap_ports::{AnalysisError, AnalysisErrorKind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    ffi::{OsStr, OsString},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader},
    process::{Child, ChildStderr},
    sync::{mpsc, Semaphore},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

/// How long a terminated process is given to let its pipe reader finish.
const REAP_GRACE: Duration = Duration::from_secs(1);
/// Stderr is diagnostic text, so it is kept far smaller than stdout. The
/// bound is the documented default (PCAP-SD-013 section 9.3/section 15.1);
/// configuration may tighten it per deployment, never widen it.
pub const MAX_STDERR_BYTES: usize = 64 * 1024;

/// The wall time the most recent cancelled engine took from the cancellation
/// being noticed to the child being terminated and reaped (PCAP-SD-009
/// §6.1 steps 7-8), in microseconds; zero until one has settled. A5.6's
/// cancellation-latency metric reads this counter (DR-024: zero-dependency).
static LAST_CANCELLATION_LATENCY_MICROS: AtomicU64 = AtomicU64::new(0);

/// Reads the last measured cancellation latency in microseconds.
pub fn last_cancellation_latency_micros() -> u64 {
    LAST_CANCELLATION_LATENCY_MICROS.load(Ordering::Relaxed)
}

/// Resource bounds applied to one engine invocation.
#[derive(Clone, Copy, Debug)]
pub struct ProcessLimits {
    pub timeout: Duration,
    pub max_record_bytes: usize,
    pub max_output_bytes: usize,
    /// Largest stderr kept for one invocation's diagnostics.
    pub max_stderr_bytes: usize,
    pub channel_capacity: usize,
}

impl ProcessLimits {
    pub const fn new(
        timeout: Duration,
        max_record_bytes: usize,
        max_output_bytes: usize,
        channel_capacity: usize,
    ) -> Self {
        Self {
            timeout,
            max_record_bytes,
            max_output_bytes,
            max_stderr_bytes: MAX_STDERR_BYTES,
            channel_capacity,
        }
    }
}

/// Turns one stdout record into zero or one decoded item.
pub type LineHandler<T> = Box<dyn FnMut(&[u8], u64) -> Result<Option<T>, AnalysisError> + Send>;

/// A running engine process with both pipes already handed out.
struct Running {
    child: Child,
    reader: BufReader<tokio::process::ChildStdout>,
    stderr: JoinHandle<Vec<u8>>,
}

/// Kills the process and always reaps it, so no zombie survives an abort path.
pub(crate) async fn terminate_and_reap(child: &mut Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Waits for a pipe reader to settle after its process is gone, aborting stalls.
async fn settle(task: &mut JoinHandle<Vec<u8>>) -> Vec<u8> {
    match tokio::time::timeout(REAP_GRACE, &mut *task).await {
        Ok(Ok(stderr)) => stderr,
        _ => {
            task.abort();
            Vec::new()
        }
    }
}

/// Reads at most `max` bytes of stderr so a chatty engine cannot grow the heap.
async fn collect_stderr(mut stderr: ChildStderr, max: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let keep = max.saturating_sub(kept.len()).min(read);
                kept.extend_from_slice(&chunk[..keep]);
            }
        }
    }
    kept
}

/// Reads one record without ever buffering more than `max` bytes of it.
pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(max.min(8192));
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        let available = buffer
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|position| position + 1)
            .unwrap_or(buffer.len());
        let remaining = max.saturating_add(1).saturating_sub(line.len());
        let take = available.min(remaining);
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if line.len() > max || take < available {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "record exceeds configured limit",
            ));
        }
        if line.last() == Some(&b'\n') {
            return Ok(Some(line));
        }
    }
}

/// Section 6.2's execution environment: the child inherits nothing but the
/// lookup path, so a secret the server process holds (tokens, API keys,
/// credentials in the environment) cannot leak into an engine process or
/// anything a plugin of it can read.
pub(crate) fn minimal_environment() -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(name, _)| name.eq_ignore_ascii_case("PATH"))
        .collect()
}

async fn spawn_running(
    executable: &OsStr,
    args: &[OsString],
    max_stderr_bytes: usize,
) -> Result<Running, AnalysisError> {
    let mut child = tokio::process::Command::new(executable)
        .args(args)
        .env_clear()
        .envs(minimal_environment())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| AnalysisError::TsharkUnavailable(format!("failed to start: {error}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AnalysisError::TsharkUnavailable("stdout pipe unavailable".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AnalysisError::TsharkUnavailable("stderr pipe unavailable".into()))?;
    let stderr = tokio::spawn(collect_stderr(stderr, max_stderr_bytes));
    Ok(Running {
        child,
        reader: BufReader::new(stdout),
        stderr,
    })
}

/// Where a `select!` between reading, stopping and the caller leaving landed.
enum Step {
    Line(Option<Vec<u8>>),
    RecordTooLarge,
    ReadFailed(String),
    TimedOut,
    Cancelled,
}

/// What happened while handing a decoded item to the consumer.
enum Emit {
    Delivered,
    TimedOut,
    Cancelled,
    Closed,
}

/// Hands one message to the consumer, racing cancellation and the deadline.
/// `mpsc::Sender::send` is cancel safe, so losing the race loses nothing.
async fn emit_message<T>(
    sender: &mpsc::Sender<Result<T, AnalysisError>>,
    message: Result<T, AnalysisError>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Emit {
    tokio::select! {
        biased;
        result = sender.send(message) => match result {
            Ok(()) => Emit::Delivered,
            Err(_) => Emit::Closed,
        },
        _ = cancel.cancelled() => Emit::Cancelled,
        _ = tokio::time::sleep_until(deadline) => Emit::TimedOut,
    }
}

async fn emit<T>(
    sender: &mpsc::Sender<Result<T, AnalysisError>>,
    item: T,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Emit {
    emit_message(sender, Ok(item), deadline, cancel).await
}

/// Reads engine output under supervision, emitting decoded items until the
/// process ends, a limit is reached, or the caller stops caring.
async fn supervise<T: Send>(
    sender: &mpsc::Sender<Result<T, AnalysisError>>,
    executable: &OsStr,
    args: &[OsString],
    limits: ProcessLimits,
    slots: &Semaphore,
    cancel: &CancellationToken,
    mut handler: LineHandler<T>,
) -> Option<AnalysisError> {
    let permit = match tokio::time::timeout(limits.timeout, slots.acquire()).await {
        Err(_) => return Some(AnalysisError::Timeout),
        Ok(Err(_)) => {
            return Some(AnalysisError::Internal(
                "TShark process semaphore closed".into(),
            ))
        }
        Ok(Ok(permit)) => permit,
    };
    let mut running = match spawn_running(executable, args, limits.max_stderr_bytes).await {
        Ok(running) => running,
        Err(error) => return Some(error),
    };
    // Only the executable's own name is ever logged: a full path is deployment
    // information, and a log line is not where it belongs.
    let process_id = running.child.id().unwrap_or_default();
    tracing::debug!(
        process_id,
        engine = %engine_name(executable),
        "tshark.process.spawned"
    );
    let started = Instant::now();
    let deadline = started + limits.timeout;
    let mut sequence: u64 = 0;
    let mut output_bytes: usize = 0;
    let mut outcome: Option<AnalysisError> = None;
    let mut stopped = false;
    // When the cancellation was noticed, so the kill-and-reap time the
    // latency metric reads is measured from that moment (§6.1 steps 7-8).
    let mut cancelled_at: Option<Instant> = None;

    loop {
        let step = tokio::select! {
            biased;
            _ = cancel.cancelled() => Step::Cancelled,
            result = read_bounded_line(&mut running.reader, limits.max_record_bytes) => match result {
                Ok(line) => Step::Line(line),
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => Step::RecordTooLarge,
                Err(error) => Step::ReadFailed(error.to_string()),
            },
            _ = tokio::time::sleep_until(deadline) => Step::TimedOut,
        };
        match step {
            Step::Line(None) => break,
            Step::Line(Some(line)) => {
                sequence = sequence.saturating_add(1);
                output_bytes = output_bytes.saturating_add(line.len());
                if output_bytes > limits.max_output_bytes {
                    tracing::warn!(
                        process_id,
                        output_bytes = output_bytes as u64,
                        limit_bytes = limits.max_output_bytes as u64,
                        limit = "output_bytes",
                        "tshark.output.limit_reached"
                    );
                    outcome = Some(AnalysisError::ResourceLimit(
                        "TShark total output exceeds configured limit".into(),
                    ));
                    stopped = true;
                    break;
                }
                match handler(&line, sequence) {
                    // One undecodable record is reported and the scan carries on;
                    // any other failure is a reason to stop the engine.
                    Err(AnalysisError::ParseFailed(reason)) => {
                        tracing::warn!(
                            process_id,
                            frame = sequence,
                            reason = %reason,
                            "tshark.output.decode_failed"
                        );
                        let error = AnalysisError::ParseFailed(reason);
                        match emit_message(sender, Err(error), deadline, cancel).await {
                            Emit::Delivered => continue,
                            Emit::TimedOut => {
                                outcome = Some(AnalysisError::Timeout);
                                stopped = true;
                                break;
                            }
                            Emit::Cancelled => {
                                outcome = Some(AnalysisError::Cancelled);
                                cancelled_at = Some(Instant::now());
                                stopped = true;
                                break;
                            }
                            Emit::Closed => {
                                stopped = true;
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        outcome = Some(error);
                        stopped = true;
                        break;
                    }
                    Ok(None) => continue,
                    Ok(Some(item)) => match emit(sender, item, deadline, cancel).await {
                        Emit::Delivered => continue,
                        Emit::TimedOut => {
                            outcome = Some(AnalysisError::Timeout);
                            stopped = true;
                            break;
                        }
                        Emit::Cancelled => {
                            outcome = Some(AnalysisError::Cancelled);
                            stopped = true;
                            break;
                        }
                        // The consumer left: stop the engine, report nothing.
                        Emit::Closed => {
                            stopped = true;
                            break;
                        }
                    },
                }
            }
            Step::RecordTooLarge => {
                tracing::warn!(
                    process_id,
                    frame = sequence,
                    limit_bytes = limits.max_record_bytes as u64,
                    limit = "record_bytes",
                    "tshark.output.limit_reached"
                );
                outcome = Some(AnalysisError::ParseFailed(
                    "TShark emitted a record above the configured limit".into(),
                ));
                stopped = true;
                break;
            }
            Step::ReadFailed(reason) => {
                outcome = Some(AnalysisError::ParseFailed(format!(
                    "failed reading TShark output: {reason}"
                )));
                stopped = true;
                break;
            }
            Step::TimedOut => {
                outcome = Some(AnalysisError::Timeout);
                stopped = true;
                break;
            }
            Step::Cancelled => {
                outcome = Some(AnalysisError::Cancelled);
                cancelled_at = Some(Instant::now());
                stopped = true;
                break;
            }
        }
    }

    if stopped {
        tracing::info!(
            process_id,
            reason = stop_reason(outcome.as_ref()),
            records_read = sequence,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "tshark.process.terminated"
        );
        terminate_and_reap(&mut running.child).await;
        let _ = settle(&mut running.stderr).await;
        if let Some(noticed_at) = cancelled_at {
            let latency = noticed_at.elapsed();
            LAST_CANCELLATION_LATENCY_MICROS.store(latency.as_micros() as u64, Ordering::Relaxed);
            // The worst stop is the number a capacity plan reads (DR-024):
            // the same measurement lands in the process-wide counters.
            pcap_infrastructure::observability::metrics::record_cancellation_latency(
                latency.as_micros() as u64,
            );
            tracing::info!(
                process_id,
                cancellation_latency_ms = latency.as_millis() as u64,
                "tshark.process.cancellation_settled"
            );
        }
        drop(permit);
        return outcome;
    }
    let status = match running.child.wait().await {
        Ok(status) => status,
        Err(error) => {
            let _ = settle(&mut running.stderr).await;
            return Some(AnalysisError::Internal(format!(
                "failed waiting for TShark: {error}"
            )));
        }
    };
    let stderr = settle(&mut running.stderr).await;
    drop(permit);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if !status.success() {
        tracing::warn!(
            process_id,
            exit_code = status.code().unwrap_or(-1),
            records_read = sequence,
            elapsed_ms,
            "tshark.process.exited"
        );
        return Some(AnalysisError::Internal(format!(
            "TShark exited with {}: {}",
            status,
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    tracing::debug!(
        process_id,
        exit_code = status.code().unwrap_or(0),
        records_read = sequence,
        elapsed_ms,
        "tshark.process.exited"
    );
    outcome
}

/// The engine's own file name, which is all a log line may carry.
fn engine_name(executable: &OsStr) -> String {
    std::path::Path::new(executable)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tshark".to_owned())
}

/// Why the engine was terminated, as a stable vocabulary word.
fn stop_reason(error: Option<&AnalysisError>) -> &'static str {
    match error.map(AnalysisError::kind) {
        Some(AnalysisErrorKind::Timeout) => "timeout",
        Some(AnalysisErrorKind::Cancelled) => "cancelled",
        Some(AnalysisErrorKind::ResourceLimit) => "output_limit",
        Some(AnalysisErrorKind::ParseFailed) => "decode",
        Some(kind) => kind.as_str(),
        None => "consumer_left",
    }
}

/// Streams engine output as decoded items over a bounded channel. Dropping the
/// returned stream cancels the engine, so a consumer that walks away never
/// leaves a process running behind a full channel.
pub fn stream_items<T: Send + 'static>(
    executable: OsString,
    args: Vec<OsString>,
    limits: ProcessLimits,
    slots: Arc<Semaphore>,
    cancel: CancellationToken,
    handler: LineHandler<T>,
) -> BoxStream<'static, Result<T, AnalysisError>> {
    let (sender, receiver) = mpsc::channel(limits.channel_capacity.max(1));
    // A child token lets this run be stopped by its consumer while still
    // honouring the caller's own cancellation.
    let engine_cancel = cancel.child_token();
    let stopping = engine_cancel.clone();
    tokio::spawn(async move {
        if let Some(error) = supervise(
            &sender,
            &executable,
            &args,
            limits,
            &slots,
            &engine_cancel,
            handler,
        )
        .await
        {
            // The consumer may already have left; a lost report is not fatal.
            let _ = sender.send(Err(error)).await;
        }
    });
    let records = unfold(receiver, |mut receiver| async move {
        let item = receiver.recv().await?;
        Some((item, receiver))
    });
    CancelOnDrop {
        inner: records.boxed(),
        stopping,
    }
    .boxed()
}

/// Cancels the supervised engine as soon as its consumer drops the stream.
struct CancelOnDrop<S> {
    inner: S,
    stopping: CancellationToken,
}

impl<S: futures::Stream + Unpin> futures::Stream for CancelOnDrop<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut self.inner).poll_next(context)
    }
}

impl<S> Drop for CancelOnDrop<S> {
    fn drop(&mut self) {
        self.stopping.cancel();
    }
}

/// Streams decoded packet records for one summary scan.
pub fn stream_records(
    executable: OsString,
    args: Vec<OsString>,
    limits: ProcessLimits,
    slots: Arc<Semaphore>,
    cancel: CancellationToken,
    decoder: RecordDecoder,
) -> BoxStream<'static, Result<PacketRecord, AnalysisError>> {
    stream_items(
        executable,
        args,
        limits,
        slots,
        cancel,
        Box::new(move |line, sequence| decoder.decode(line, sequence)),
    )
}

/// Collects the whole stdout of one short-lived invocation, still supervised.
pub async fn collect_output(
    executable: OsString,
    args: Vec<OsString>,
    limits: ProcessLimits,
    slots: Arc<Semaphore>,
    cancel: CancellationToken,
) -> Result<Vec<u8>, AnalysisError> {
    stream_items(
        executable,
        args,
        limits,
        slots,
        cancel,
        Box::new(|line, _| Ok(Some(line.to_vec()))),
    )
    .try_fold(Vec::new(), |mut collected, chunk| async move {
        collected.extend_from_slice(&chunk);
        collected.push(b'\n');
        Ok(collected)
    })
    .await
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;
    use futures::StreamExt;
    use std::path::Path;
    use tokio_util::sync::CancellationToken;

    fn limits(timeout: Duration) -> ProcessLimits {
        ProcessLimits::new(timeout, 1024 * 1024, 8 * 1024 * 1024, 4)
    }

    fn script(dir: &Path, name: &str, body: &str) -> OsString {
        std::fs::create_dir_all(dir).expect("create directory");
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write script");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("make executable");
        }
        path.as_os_str().to_os_string()
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("r-tshark-proc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn echo_lines(count: usize) -> String {
        let mut body = String::from("#!/bin/sh\n");
        for index in 1..=count {
            body.push_str(&format!("printf 'record {index}\\n'\n"));
        }
        body
    }

    #[tokio::test]
    async fn every_line_reaches_the_consumer_in_order() {
        let dir = temp_dir("ordered");
        let executable = script(&dir, "echo-out", &echo_lines(3));
        let slots = Arc::new(Semaphore::new(1));
        let stream = stream_items(
            executable,
            Vec::new(),
            limits(Duration::from_secs(10)),
            slots,
            CancellationToken::new(),
            Box::new(|line, sequence| {
                Ok(Some((
                    String::from_utf8_lossy(line).trim_end().to_owned(),
                    sequence,
                )))
            }),
        );
        let items = stream
            .try_collect::<Vec<_>>()
            .await
            .expect("stream succeeds");
        assert_eq!(
            items,
            vec![
                ("record 1".to_string(), 1),
                ("record 2".to_string(), 2),
                ("record 3".to_string(), 3)
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dropping_the_consumer_terminates_the_engine() {
        let dir = temp_dir("drop");
        // `exec` replaces the shell, so the supervised process is the one holding
        // the pipes and killing it closes them immediately.
        let executable = script(
            &dir,
            "slow",
            "#!/bin/sh\nprintf 'first\\n'\nexec sleep 30\n",
        );
        let slots = Arc::new(Semaphore::new(1));
        let started = std::time::Instant::now();
        // A boxed stream is Unpin, so leaving the scope drops the stream itself:
        // its channel closes and the supervised engine is cancelled.
        let first = {
            let mut stream = stream_items(
                executable,
                Vec::new(),
                limits(Duration::from_secs(60)),
                slots.clone(),
                CancellationToken::new(),
                Box::new(|line, _| Ok(Some(line.to_vec()))),
            );
            stream.next().await.expect("first item").expect("ok")
        };
        assert_eq!(first, b"first\n".to_vec(), "records keep their break");
        // The supervision task notices the closed channel and reaps the child.
        for _ in 0..100 {
            if slots.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(slots.available_permits(), 1, "the permit came back");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the engine outlived its consumer"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_oversized_record_is_reported_instead_of_buffered() {
        let dir = temp_dir("oversize");
        let executable = script(
            &dir,
            "big",
            "#!/bin/sh\nprintf 'x%.0s' $(seq 1 4096)\nprintf '\\n'\n",
        );
        let slots = Arc::new(Semaphore::new(1));
        let stream = stream_items(
            executable,
            Vec::new(),
            ProcessLimits::new(Duration::from_secs(10), 64, 8 * 1024, 4),
            slots,
            CancellationToken::new(),
            Box::new(|line, _| Ok(Some(line.to_vec()))),
        );
        let error = stream
            .try_collect::<Vec<Vec<u8>>>()
            .await
            .expect_err("an oversized record must fail");
        assert!(matches!(error, AnalysisError::ParseFailed(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_minimal_environment_keeps_only_the_lookup_path() {
        let names: Vec<String> = minimal_environment()
            .into_iter()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|name| name.eq_ignore_ascii_case("path")),
            "only the lookup path may travel to the engine: {names:?}"
        );
    }

    #[tokio::test]
    async fn a_chatty_stderr_is_bounded_by_the_configured_limit() {
        let dir = temp_dir("stderr-bound");
        let executable = script(
            &dir,
            "chatty",
            "#!/bin/sh\nprintf 'x%.0s' $(seq 1 4096) >&2\nexit 3\n",
        );
        let slots = Arc::new(Semaphore::new(1));
        let mut bounds = limits(Duration::from_secs(10));
        bounds.max_stderr_bytes = 128;
        let stream = stream_items(
            executable,
            Vec::new(),
            bounds,
            slots,
            CancellationToken::new(),
            Box::new(|line, _| Ok(Some(line.to_vec()))),
        );
        let error = stream
            .try_collect::<Vec<Vec<u8>>>()
            .await
            .expect_err("a failing engine is an error");
        let message = error.to_string();
        // The failure reports what stderr carried, within the configured
        // bound: the 4 KiB the child wrote cannot reach the message whole.
        let carried = message.rsplit(": ").next().unwrap_or("");
        assert!(
            carried.len() <= 128,
            "stderr beyond the bound cannot reach the message: {message}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
