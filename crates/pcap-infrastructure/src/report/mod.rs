//! Report presentation (PCAP-SD-007 §10~§12): the Markdown renderer, the
//! JSON renderer, and the §10.1 validation over the filled document. The
//! renderers consume domain documents only — no application types cross this
//! boundary (§14.3's crate responsibilities).
pub mod json;
pub mod markdown;
pub mod validation;

pub use json::JsonRenderer;
pub use markdown::MarkdownRenderer;
pub use validation::validate_report;
