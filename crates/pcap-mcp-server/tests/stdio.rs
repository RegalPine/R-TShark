//! MCP protocol smoke target for the workspace test run.
//!
//! The exchanges live in `tests/mcp/stdio.rs`; this file makes them a test
//! target of a package, which is what `cargo test` collects, and the only package
//! that can start the server binary the smoke talks to.
#[path = "../../../tests/fixtures/harness.rs"]
mod harness;
#[path = "../../../tests/mcp/stdio.rs"]
mod stdio;
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
