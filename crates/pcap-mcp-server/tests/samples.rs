//! Sample-integrity target for the workspace test run.
//!
//! The scenarios live in `tests/integration/samples.rs` so that every crate that
//! needs them reads the same samples; this file only makes them a test target of
//! a package, which is what `cargo test` collects.
#[path = "../../../tests/integration/samples.rs"]
mod samples;
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
