//! Transport-layer behaviour facts: TCP sequence space, connection lifecycle,
//! retransmission, acknowledgements, receive windows and round-trip estimates.
//!
//! The behaviour itself is computed while observations are reconstructed, not
//! here (PCAP-PLAN-001 A1.6~A1.9, PCAP-SD-003 §8~§11). This module is the
//! reserved home for the typed facts those steps emit so that later phases do
//! not have to invent a place for them, and it states the one rule the compute
//! must obey: it reports observed behaviour, never an anomaly conclusion
//! (PCAP-SD-003 §2, PCAP-SD-005 §2).
