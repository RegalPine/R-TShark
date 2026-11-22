//! Observability: the counters a deployment reads (A5.13, PCAP-SD-012 §12,
//! DR-024: zero dependency). Events travel through `tracing`, whose
//! subscriber writes stderr, so the stdout stream stays protocol-pure.
pub mod metrics;

pub use metrics::{
    log_snapshot, record_cancellation_latency, record_cancelled_run, record_stage,
    record_stage_attempt, METRICS,
};
