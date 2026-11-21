//! Transport-behaviour expectations target for the workspace test run.
//!
//! The scenarios live in `tests/integration/transport_expected.rs`, next to
//! the samples they describe; this file makes them a test target of a package
//! so `cargo test` collects them. The tshark-conditional end-to-end assertion
//! reads the samples the same way the shipped binary does, so the synth
//! module is included alongside.

#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
#[path = "../../../tests/integration/transport_expected.rs"]
mod transport_expected;
