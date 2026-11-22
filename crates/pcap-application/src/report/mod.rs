//! Report composition (PCAP-SD-007 §9, §14.2): the builder walks §9.2's
//! steps over what the detection and diagnosis runs produced and fills the
//! domain's [`pcap_domain::TroubleshootingReport`]; rendering and validation
//! stay in the infrastructure (§14.3).
pub mod builder;

pub use builder::{ReportBuilder, ReportInputs, ReportLimits};
