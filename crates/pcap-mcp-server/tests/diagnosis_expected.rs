//! Expected-diagnosis outcomes target for the workspace test run.
//!
//! The scenarios live in `tests/integration/diagnosis_expected.rs`, next to
//! the samples they describe; this file makes them a test target of a package
//! so `cargo test` collects them. The scenarios judge the finished detection's
//! facts directly (no sample bytes are read), so no synth module is needed.

#[path = "../../../tests/integration/diagnosis_expected.rs"]
mod diagnosis_expected;
