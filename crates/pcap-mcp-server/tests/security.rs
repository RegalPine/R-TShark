//! Security-scenario target for the workspace test run.
//!
//! The scenarios live in `tests/integration/security.rs`, next to the samples
//! they read, so the workspace keeps one copy of each test; this file only turns
//! them into a test target of a package, which is what `cargo test` collects.
#[path = "../../../tests/fixtures/harness.rs"]
mod harness;
#[path = "../../../tests/integration/security.rs"]
mod security;
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
