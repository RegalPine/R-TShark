//! Exchange-behaviour expectations target for the workspace test run.
//!
//! The scenarios live in `tests/integration/exchange_expected.rs`, next to
//! the samples they describe; this file makes them a test target of a package
//! so `cargo test` collects them.

#[path = "../../../tests/integration/exchange_expected.rs"]
mod exchange_expected;
