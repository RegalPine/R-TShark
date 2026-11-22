//! Stopping the process: notice, drain, close, and never past the promise.
//!
//! A stdio server is stopped by a signal or by its client going away, never by
//! a request. The order is fixed: first the analyses are asked to stop, because
//! each of them owns an engine process that must be terminated and reaped; only
//! then is the transport closed. Both steps are bounded by the configured grace,
//! so a wedged child delays the exit but never prevents it.
use pcap_application::TaskService;
use rmcp::service::{QuitReason, RunningServiceCancellationToken};
use std::time::Duration;
use tokio::task::JoinHandle;

/// Which stop was requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    Interrupt,
    Terminate,
}

impl Signal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }
}

/// What told the server that it is time to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// An operator sent a signal.
    Signal(Signal),
    /// The client closed the stdio transport, so there is nobody left to serve.
    ///
    /// A server that stayed up in that case would hold its capture root and any
    /// engine child it started for a reader that no longer exists.
    TransportClosed,
}

impl Notice {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Signal(signal) => signal.as_str(),
            Self::TransportClosed => "TRANSPORT_CLOSED",
        }
    }
}

/// What a graceful shutdown actually achieved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Tasks that were running when the stop was requested.
    pub requested: usize,
    /// Tasks that reached a terminal state inside the promised grace.
    pub drained: usize,
    /// Whether the transport closed inside the promised time.
    pub closed: bool,
}

/// The stop notices the process listens for.
///
/// The handlers are installed when the watcher is created, before anything is
/// served: an operator who interrupts a server that is still waiting for its
/// client's handshake is answered just like one that is busy.
pub struct Watcher {
    #[cfg(unix)]
    signals: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
}

impl Watcher {
    /// Registers SIGINT and SIGTERM, or remembers that the platform refused one
    /// of them so that `wait` knows which notice it can still receive.
    #[cfg(unix)]
    pub fn new() -> Self {
        use tokio::signal::unix::{signal, SignalKind};
        let signals = match (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
        ) {
            (Ok(interrupt), Ok(terminate)) => Some((interrupt, terminate)),
            _ => None,
        };
        Self { signals }
    }

    /// A platform without the unix signals has only Ctrl-C, which is waited for
    /// when asked rather than armed in advance.
    #[cfg(not(unix))]
    pub fn new() -> Self {
        Self {}
    }

    /// Resolves with the first stop notice this process can receive.
    pub async fn wait(&mut self) -> Signal {
        #[cfg(unix)]
        if let Some((interrupt, terminate)) = &mut self.signals {
            return tokio::select! {
                _ = interrupt.recv() => Signal::Interrupt,
                _ = terminate.recv() => Signal::Terminate,
            };
        }
        // A handler the platform refused must not look like a received stop, so
        // a Ctrl-C that cannot be registered leaves the server waiting instead
        // of shutting down for no reason.
        if tokio::signal::ctrl_c().await.is_ok() {
            Signal::Interrupt
        } else {
            std::future::pending::<Signal>().await
        }
    }
}

/// Asks every running task to stop, bounded by the promised grace.
///
/// Reports how many tasks were in flight and how many reached a terminal
/// state. A task that will not stop is left to its own kill-on-drop guard: the
/// process still exits, and the log says which half was not graceful.
pub async fn drain(tasks: &TaskService, grace: Duration) -> Summary {
    let requested = tasks.registry().active_len().unwrap_or_default();
    let outcome = tokio::time::timeout(grace, tasks.shutdown(grace)).await;
    let drained = match outcome {
        Ok(Ok(drained)) => drained,
        Ok(Err(failure)) => {
            tracing::warn!(
                task_id = "none",
                error_code = %pcap_mcp::mapper::error::classify(&failure).code,
                "analysis.task.shutdown_failed"
            );
            0
        }
        Err(_elapsed) => {
            tracing::warn!(
                grace_ms = grace.as_millis() as u64,
                "analysis.task.shutdown_stalled"
            );
            0
        }
    };
    Summary {
        requested,
        drained,
        closed: false,
    }
}

/// Runs the stop sequence once the server has been told to stop, either by an
/// operator's signal or by the transport ending.
///
/// `ended` is the already-spawned service loop: awaiting it is the only way to
/// notice that the client closed its side, and it is the same handle the close
/// has to be bounded by.
pub async fn run(
    transport: RunningServiceCancellationToken,
    mut ended: JoinHandle<Result<QuitReason, tokio::task::JoinError>>,
    stopping: &mut Watcher,
    tasks: &TaskService,
    grace: Duration,
) -> Summary {
    let mut settled = None;
    let notice = tokio::select! {
        signal = stopping.wait() => Notice::Signal(signal),
        // The loop finished on its own: the input stream ended, or it quit
        // with an error. Either way there is no client left to wait for.
        outcome = &mut ended => {
            settled = Some(outcome);
            Notice::TransportClosed
        }
    };
    tracing::info!(trigger = notice.as_str(), "server.shutdown.started");
    let mut summary = drain(tasks, grace).await;
    transport.cancel();
    // A completed JoinHandle must not be polled a second time, so the outcome
    // the notice already revealed is reused instead of awaited again.
    let quit = match settled {
        Some(outcome) => outcome.ok().and_then(|inner| inner.ok()),
        None => tokio::time::timeout(grace, &mut ended)
            .await
            .ok()
            .and_then(|outcome| outcome.ok().and_then(|inner| inner.ok())),
    };
    summary.closed = match quit {
        Some(_reason) => true,
        // The loop refused to quit, panicked on the way out, or the promise
        // expired: all three mean it did not stop inside the promised time.
        None => {
            tracing::warn!(
                grace_ms = grace.as_millis() as u64,
                "server.shutdown.stalled"
            );
            false
        }
    };
    tracing::info!(
        requested_tasks = summary.requested,
        drained_tasks = summary.drained,
        transport_closed = summary.closed,
        "server.shutdown.completed"
    );
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;
    use pcap_application::{
        AggregateLimits, ExchangeConfig, ReportLimits, StageWiring, TaskRegistry, TaskResult,
        TaskService,
    };
    use pcap_domain::{
        ByteCount, CaptureFormat, DissectionStatus, Endpoint, PacketNumber, PacketRecord, Timestamp,
    };
    use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
    use pcap_ports::{
        AnalysisError, CaptureMetadata, CaptureMetadataReader, DiagnosticLimits, PacketAnalyzer,
        PacketStreamQuery,
    };
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    /// An engine that produces records until it is told to stop, then ends the
    /// stream exactly as the real adapter does: one trailing cancellation.
    struct Endless;

    impl PacketAnalyzer for Endless {
        fn summarize_stream(
            &self,
            _: PacketStreamQuery,
            cancel: CancellationToken,
        ) -> futures::stream::BoxStream<'_, Result<PacketRecord, AnalysisError>> {
            // State is the next frame number and whether the stop was already
            // reported, so the stream ends exactly as the port contract says:
            // one trailing cancellation, then nothing.
            Box::pin(stream::unfold((1u64, false), move |(frame, reported)| {
                let cancel = cancel.clone();
                async move {
                    if cancel.is_cancelled() {
                        return (!reported)
                            .then_some((Err(AnalysisError::Cancelled), (frame, true)));
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Some((Ok(record(frame)), (frame + 1, reported)))
                }
            }))
        }
    }

    fn record(number: u64) -> PacketRecord {
        PacketRecord {
            number: PacketNumber::new(number).expect("fixture frame"),
            timestamp: Timestamp::micros(
                1_700_000_000_000_000 + i64::try_from(number).unwrap_or(0),
            ),
            source: Endpoint::network("10.0.0.1", Some(1234)),
            destination: Endpoint::network("10.0.0.2", Some(443)),
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(100),
            original_length: ByteCount(100),
            tcp_flags: None,
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: None,
        }
    }

    /// Capture facts for the fixture, so the run's first stage validates and
    /// the record stage is what the drain actually has to stop.
    struct FixtureMetadata;

    impl CaptureMetadataReader for FixtureMetadata {
        fn inspect(&self, capture_path: &str) -> Result<CaptureMetadata, AnalysisError> {
            let file_name = capture_path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(capture_path);
            Ok(CaptureMetadata {
                file_name: file_name.to_owned(),
                file_size: ByteCount(4_096),
                format: CaptureFormat::PcapNg,
                content_hash: None,
            })
        }
    }

    fn tasks() -> Arc<TaskService> {
        let wiring = StageWiring {
            metadata: Arc::new(FixtureMetadata) as Arc<dyn CaptureMetadataReader>,
            analyzer: Arc::new(Endless),
            observation: None,
            rules: crate::composition::builtin_rules(),
            exchanges: ExchangeConfig::default(),
            diagnosis_rules: Arc::new(BuiltinHypothesisRules),
            diagnosis_policy: Arc::new(WeightedScoringPolicy::with_spec_limits()),
            limits: AggregateLimits::default(),
            evidence: None,
            report_limits: ReportLimits {
                max_timeline_events: 1_000,
                max_observations: 100,
                max_anomalies: 100,
                max_findings: 100,
                max_evidence_references: 100,
            },
            timeline_limits: DiagnosticLimits::spec(),
            // The specification default width (PCAP-SD-012 §14's per-task
            // stage cap is what composition names).
            stage_width: 4,
        };
        Arc::new(TaskService::new(
            Arc::new(TaskRegistry::new()),
            Arc::new(wiring.pipeline().expect("the assembly validates")),
        ))
    }

    async fn running(service: &TaskService) -> String {
        let accepted = service
            .start_flows(pcap_contracts::FlowRequest::new("captures/a.pcap"))
            .expect("accepted");
        for _ in 0..50 {
            if service
                .status(&accepted.task_id)
                .await
                .expect("report")
                .is_active()
            {
                return accepted.task_id;
            }
            tokio::task::yield_now().await;
        }
        panic!("the task never started");
    }

    #[test]
    fn a_stop_names_the_signal_it_answered() {
        assert_eq!(Signal::Interrupt.as_str(), "SIGINT");
        assert_eq!(Signal::Terminate.as_str(), "SIGTERM");
    }

    #[tokio::test]
    async fn draining_stops_a_running_analysis() {
        let service = tasks();
        let task_id = running(&service).await;
        let summary = drain(&service, Duration::from_secs(5)).await;
        assert_eq!(summary.requested, 1, "one task was in flight");
        assert_eq!(summary.drained, 1, "and it was stopped");
        let report = service.status(&task_id).await.expect("report");
        assert!(!report.is_active(), "the task reached a terminal state");
        assert_eq!(report.status, pcap_domain::TaskStatus::Cancelled);
        assert!(
            matches!(report.result, Some(TaskResult::Flows(_))),
            "the records it did read survive"
        );
        assert_eq!(
            drain(&service, Duration::from_millis(100)).await.drained,
            0,
            "a drained registry has nothing left to stop"
        );
    }

    #[tokio::test]
    async fn a_stalled_drain_is_cut_off_at_the_promise() {
        let service = tasks();
        let task_id = running(&service).await;
        let started = std::time::Instant::now();
        // A grace far shorter than the engine's own stop time still returns.
        let summary = drain(&service, Duration::from_millis(1)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stop is bounded by the promise"
        );
        assert_eq!(summary.requested, 1);
        // Whether the registry finished inside the outer bound or the task was
        // aborted, the task is no longer running by the time the grace passed.
        for _ in 0..50 {
            if !service.status(&task_id).await.expect("report").is_active() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the task outlived its cancellation");
    }

    #[tokio::test]
    async fn an_empty_registry_drains_without_stopping_anything() {
        let service = tasks();
        let summary = drain(&service, Duration::from_millis(50)).await;
        assert_eq!(
            summary,
            Summary {
                requested: 0,
                drained: 0,
                closed: false
            }
        );
    }
}
