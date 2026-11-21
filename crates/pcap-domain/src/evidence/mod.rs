//! Evidence identity and the typed references evidence points at.
//! Evidence cites its source instead of copying a whole packet
//! (PCAP-SD-011 §2.3, §3); the repository arrives with PCAP-PLAN-001 A3.11.
pub mod reference;

pub use reference::{EvidenceId, EvidenceQuality, EvidenceRef, EvidenceSourceRef, EvidenceType};
