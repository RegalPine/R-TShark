//! Protocol-anomaly expectations target for the workspace test run.
//!
//! The scenarios live in `tests/integration/anomaly_expected.rs`, next to the
//! samples they describe; this file makes them a test target of a package so
//! `cargo test` collects them. The tshark-conditional end-to-end assertions
//! read the samples the same way the shipped binary does, so the synth module
//! is included alongside.

#[path = "../../../tests/integration/anomaly_expected.rs"]
mod anomaly_expected;
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
