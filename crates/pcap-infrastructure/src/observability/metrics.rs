//! The resource counters one deployment reads (PCAP-SD-012 section 12,
//! PCAP-SD-002 section 13, A5.13; DR-024: zero dependency).
//!
//! Every counter is an atomic integer the stages and the supervisor bump in
//! place, so monitoring adds no lock the analysis path must contend with and
//! no third-party metrics crate. A snapshot is a plain JSON value: structured
//! events travel through `tracing`, whose subscriber writes stderr, so the
//! stdout stream the protocol owns is never touched.
//!
//! Counters only grow while the process runs (§12.2: monitoring data must not
//! grow without bound across runs); a restart is the reset.
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

/// Records one stage finished and what it moved, keyed by stage name.
macro_rules! counters {
    ($($field:ident),* $(,)?) => {
        /// The counters one process accumulates since startup.
        #[derive(Debug, Default)]
        pub struct Metrics {
            $($field: AtomicU64,)*
        }

        impl Metrics {
            $(
                /// Adds `records` to this stage's processed counter.
                pub fn $field(&self, records: u64) {
                    self.$field.fetch_add(records, Ordering::Relaxed);
                }
            )*

            /// The snapshot a monitoring reader consumes: plain names to
            /// totals, no labels that grow with packet identities (§12.2).
            pub fn snapshot(&self) -> Value {
                json!({
                    $(stringify!($field): self.$field.load(Ordering::Relaxed),)*
                })
            }
        }
    };
}

// The counters §15.2 measures: parse and normalization throughput (the two
// observations of the single read the packet stage absorbed), flow, session
// and detection throughput, stage attempts (§12.1's stage_duration row is
// covered by the per-stage history a task already reports), cancelled runs
// (§13: what a stop cost), the peak single-run artifact footprint (§12.1's
// memory proxy on the Memory path, DR-021) and the worst measured
// cancellation latency (§15.2).
counters!(
    parse_records,
    normalized_records,
    flow_records,
    session_records,
    detection_records,
    stage_attempts,
    cancelled_runs,
    peak_run_artifact_bytes,
    cancellation_latency_micros,
);

/// The process-wide counters.
pub static METRICS: Metrics = Metrics {
    parse_records: AtomicU64::new(0),
    normalized_records: AtomicU64::new(0),
    flow_records: AtomicU64::new(0),
    session_records: AtomicU64::new(0),
    detection_records: AtomicU64::new(0),
    stage_attempts: AtomicU64::new(0),
    cancelled_runs: AtomicU64::new(0),
    peak_run_artifact_bytes: AtomicU64::new(0),
    cancellation_latency_micros: AtomicU64::new(0),
};

/// Records the throughput counters one run's artifacts imply, keyed by which
/// stage produced them. Parse and normalization share the one reading the
/// single-read pipeline absorbed, so both counters move at the packet stage.
pub fn record_stage(kind: pcap_domain::StageKind, records: u64, artifact_bytes: u64) {
    use pcap_domain::StageKind;
    match kind {
        StageKind::PacketAnalysis => {
            METRICS.parse_records(records);
            METRICS.normalized_records(records);
        }
        StageKind::FlowReconstruction => METRICS.flow_records(records),
        StageKind::SessionReconstruction => METRICS.session_records(records),
        StageKind::AnomalyDetection => METRICS.detection_records(records),
        _ => {}
    }
    if artifact_bytes > 0 {
        METRICS
            .peak_run_artifact_bytes
            .fetch_max(artifact_bytes, Ordering::Relaxed);
    }
}

/// Counts one stage attempt that ran to an answer (§12.1's stage_attempts
/// row); the executor calls it for every completed attempt, so the counter
/// covers every kind, not only the ones that move records.
pub fn record_stage_attempt() {
    METRICS.stage_attempts(1);
}

/// Records the cancellation latency one stop measured, keeping the maximum
/// seen: the worst stop is the number a capacity plan reads.
pub fn record_cancellation_latency(micros: u64) {
    METRICS
        .cancellation_latency_micros
        .fetch_max(micros, Ordering::Relaxed);
}

/// Records that one run answered to a cancellation.
pub fn record_cancelled_run() {
    METRICS.cancelled_runs(1);
}

/// Emits the snapshot as one structured event on the tracing subscriber,
/// which writes stderr; the stdout stream stays protocol-pure.
pub fn log_snapshot() {
    tracing::info!(metrics = %METRICS.snapshot(), "observability.metrics.snapshot");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_snapshot_carries_every_counter_and_only_grows_with_records() {
        let metrics = Metrics::default();
        let before = metrics.snapshot();
        assert_eq!(before["parse_records"], 0);
        metrics.parse_records(7);
        metrics.flow_records(3);
        assert_eq!(metrics.snapshot()["parse_records"], 7);
        assert_eq!(metrics.snapshot()["flow_records"], 3);
    }

    #[test]
    fn a_peak_keeps_the_largest_observation() {
        let metrics = Metrics::default();
        metrics
            .peak_run_artifact_bytes
            .fetch_max(100, Ordering::Relaxed);
        metrics
            .peak_run_artifact_bytes
            .fetch_max(40, Ordering::Relaxed);
        metrics
            .peak_run_artifact_bytes
            .fetch_max(900, Ordering::Relaxed);
        assert_eq!(metrics.snapshot()["peak_run_artifact_bytes"], 900);
    }

    #[test]
    fn the_stage_router_counts_only_the_stages_that_move_records() {
        record_stage(pcap_domain::StageKind::PacketAnalysis, 5, 100);
        record_stage(pcap_domain::StageKind::TimelineBuilding, 0, 0);
        assert_eq!(METRICS.snapshot()["parse_records"], 5);
        assert_eq!(METRICS.snapshot()["normalized_records"], 5);
        assert_eq!(METRICS.snapshot()["flow_records"], 0);
        assert_eq!(METRICS.snapshot()["peak_run_artifact_bytes"], 100);
        record_stage_attempt();
        assert_eq!(METRICS.snapshot()["stage_attempts"], 1);
    }
}
