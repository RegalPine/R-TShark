//! Test-data target for the workspace test run.
//!
//! The scenarios live in `tests/integration/test_data.rs` so that every crate
//! that needs them reads the same manifests; this file only makes them a test
//! target of a package, which is what `cargo test` collects.
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
#[path = "../../../tests/integration/test_data.rs"]
mod test_data;
