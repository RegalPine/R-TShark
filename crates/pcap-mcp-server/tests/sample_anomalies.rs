//! Sample-to-anomaly expectations target for the workspace test run.
//!
//! The chain lives in `tests/integration/sample_anomalies.rs`, next to the
//! samples and manifests it reads; this file makes it a test target of a package
//! so `cargo test` collects it. The synth module is included because the target
//! decodes the very bytes that generator writes.

#[path = "../../../tests/integration/sample_anomalies.rs"]
mod sample_anomalies;
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
