//! The threshold snapshot a rule predicate reads (PCAP-SD-005 §12). This is
//! pure data: the infrastructure registry fills it from the `[detection]`
//! section, and a rule reads only the knobs it names in PCAP-PLAN-001 §5.2.
//! Keeping the resolved numbers in one domain type is what lets the same
//! values drive configuration, rule evaluation and the report's "effective
//! settings" section, so a re-run with the same file and the same rule set
//! version produces the same findings (§12.6, SD-047).
//!
//! Every knob is optional. PCAP-REQ-005 §11 states its numbers as initial
//! examples, not as tuned defaults, so a value nobody chose stays `None` and a
//! rule that needs it reports insufficient data rather than inventing one
//! (§5.5, §18.2). Whether a threshold is *needed* is decided by the rule, not
//! by this type.
use crate::anomaly::rule::RuleId;
use crate::anomaly::severity::Severity;
use crate::anomaly::timeout::TimeoutKind;
use std::collections::BTreeMap;

/// TCP group thresholds (PCAP-SD-005 §12.2).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TcpThresholds {
    /// How many retransmission events make a retransmission claim reportable.
    pub minimum_retransmission_samples: Option<u32>,
    /// Retransmission ratio above which PERF-001 fires.
    pub retransmission_rate_threshold: Option<f64>,
    /// Duplicate ACKs that constitute a fast-retransmit signal.
    pub duplicate_ack_threshold: Option<u32>,
    /// The TCP-group RTT knob; `performance.high_rtt_threshold_ms` wins when
    /// both are set (PCAP-PLAN-001 §11.5(d), resolved by A3.2).
    pub high_rtt_threshold_ms: Option<u64>,
    /// How long a zero window must persist for PERF-005; stated under TCP in
    /// §12.2 and consumed by PERF-005 (§11.5).
    pub zero_window_persistence_ms: Option<u64>,
}

/// DNS group thresholds (PCAP-SD-005 §12.3).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DnsThresholds {
    pub udp_timeout_ms: Option<u64>,
    pub tcp_timeout_ms: Option<u64>,
    pub slow_response_threshold_ms: Option<u64>,
    /// Whether repeated identical queries become retry findings (DNS-005).
    pub enable_retry_detection: bool,
}

/// TLS group thresholds (PCAP-SD-005 §12.4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TlsThresholds {
    pub handshake_timeout_ms: Option<u64>,
    /// Whether TLS alerts become findings (TLS-003).
    pub enable_alert_detection: bool,
}

/// HTTP group thresholds (PCAP-SD-005 §12.5).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HttpThresholds {
    pub response_timeout_ms: Option<u64>,
    pub slow_response_threshold_ms: Option<u64>,
    /// Whether 4xx responses become findings (HTTP-004).
    pub report_4xx: bool,
    /// Whether 5xx responses become findings (HTTP-005).
    pub report_5xx: bool,
}

/// Performance group thresholds (PCAP-SD-005 §12.6).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerformanceThresholds {
    pub minimum_rtt_samples: Option<u32>,
    pub high_rtt_threshold_ms: Option<u64>,
    pub low_throughput_threshold_bps: Option<u64>,
    pub minimum_payload_bytes: Option<u64>,
}

/// One rule's `[detection.rules.PCAP-RULE-*]` override block (PCAP-SD-001
/// §8.4). `None` means the block said nothing about that knob, so the rule's
/// own default definition stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleTuningSnapshot {
    pub enabled: Option<bool>,
    pub severity: Option<Severity>,
    pub timeout_ms: Option<u64>,
    pub threshold_ms: Option<u64>,
    pub min_occurrences: Option<u64>,
}

/// Every threshold the resolved rule set runs with, keyed the way the
/// specification groups them (§12.1) plus the per-rule overrides. An unset
/// group is the shipped state: the rules that need a number there report that
/// the threshold was never configured rather than inventing one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DetectionThresholds {
    pub tcp: TcpThresholds,
    pub dns: DnsThresholds,
    pub tls: TlsThresholds,
    pub http: HttpThresholds,
    pub performance: PerformanceThresholds,
    /// A `BTreeMap` keyed by the parsed rule identity, so the
    /// effective-settings rendering is deterministic and a malformed id can
    /// never smuggle in a rule (PCAP-PLAN-001 §11.6 D-04).
    pub per_rule: BTreeMap<RuleId, RuleTuningSnapshot>,
}

impl DetectionThresholds {
    pub fn new() -> Self {
        Self::default()
    }

    /// One rule's override block, if configuration named it.
    pub fn tuning(&self, rule_id: &RuleId) -> Option<RuleTuningSnapshot> {
        self.per_rule.get(rule_id).copied()
    }

    /// The severity a rule reports, the override winning over its own default
    /// (PCAP-SD-001 §8.4).
    pub fn severity_for(&self, rule_id: &RuleId, base: Severity) -> Severity {
        self.tuning(rule_id)
            .and_then(|tuning| tuning.severity)
            .unwrap_or(base)
    }

    /// The minimum occurrences a rule demands before it reports: the per-rule
    /// knob, since §12 has no group-level equivalent (PCAP-PLAN-001 §5.2,
    /// TCP-006 among others).
    pub fn min_occurrences_for(&self, rule_id: &RuleId) -> Option<u64> {
        self.tuning(rule_id)
            .and_then(|tuning| tuning.min_occurrences)
    }

    /// The RTT budget PERF-002 judges against. `performance.high_rtt_threshold_ms`
    /// is authoritative because PERF-002 is a performance rule; the TCP-group
    /// knob of the same name is the fallback when only that one is set
    /// (PCAP-SD-005 §12.2 and §12.6 name it twice, PCAP-PLAN-001 §11.5(d)).
    pub fn high_rtt_threshold_ms(&self) -> Option<u64> {
        self.performance
            .high_rtt_threshold_ms
            .or(self.tcp.high_rtt_threshold_ms)
    }

    /// The timeout budget for one pending interaction: the per-rule
    /// `timeout_ms` overrides the group knob, so an operator can retune a
    /// single rule without moving its whole protocol group (§12.6, SD-001 §8.4).
    ///
    /// DNS over TCP reads `dns.tcp_timeout_ms`; the UDP figure is the default
    /// because that is where almost all queries travel. A TCP connect attempt
    /// has no group-level knob in §12, so only `rules.<ID>.timeout_ms` can
    /// bound it.
    pub fn timeout_ms_for(&self, kind: TimeoutKind, rule_id: &RuleId) -> Option<u64> {
        let group = match kind {
            TimeoutKind::Dns => self.dns.udp_timeout_ms,
            TimeoutKind::Tls => self.tls.handshake_timeout_ms,
            TimeoutKind::Http => self.http.response_timeout_ms,
            TimeoutKind::TcpConnect => None,
        };
        self.tuning(rule_id)
            .and_then(|tuning| tuning.timeout_ms)
            .or(group)
    }

    /// Same resolution as [`Self::timeout_ms_for`], reported in the
    /// microseconds the detectors compare in. A `None` budget is not a zero
    /// budget: the caller must treat it as insufficient data.
    pub fn timeout_micros_for(&self, kind: TimeoutKind, rule_id: &RuleId) -> Option<i64> {
        self.timeout_ms_for(kind, rule_id)
            .map(|millis| millis as i64 * 1_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::rule::RuleGroup;

    fn rule(group: RuleGroup, number: u32) -> RuleId {
        RuleId::new(group, number).expect("valid rule id")
    }

    fn tuned(id: RuleId, tuning: RuleTuningSnapshot) -> DetectionThresholds {
        let mut thresholds = DetectionThresholds::new();
        thresholds.per_rule.insert(id, tuning);
        thresholds
    }

    #[test]
    fn an_unconfigured_snapshot_holds_no_invented_threshold() {
        let thresholds = DetectionThresholds::default();
        assert_eq!(thresholds.tcp.duplicate_ack_threshold, None);
        assert_eq!(thresholds.dns.udp_timeout_ms, None);
        assert_eq!(thresholds.high_rtt_threshold_ms(), None);
        assert_eq!(
            thresholds.min_occurrences_for(&rule(RuleGroup::Tcp, 6)),
            None
        );
        // A missing budget is a missing budget, never a zero one.
        assert_eq!(
            thresholds.timeout_micros_for(TimeoutKind::Dns, &rule(RuleGroup::Dns, 1)),
            None
        );
    }

    #[test]
    fn a_group_timeout_applies_when_no_rule_override_exists() {
        let mut thresholds = DetectionThresholds::new();
        thresholds.dns.udp_timeout_ms = Some(3_000);
        thresholds.tls.handshake_timeout_ms = Some(5_000);
        thresholds.http.response_timeout_ms = Some(5_000);
        let dns = rule(RuleGroup::Dns, 1);
        assert_eq!(
            thresholds.timeout_ms_for(TimeoutKind::Dns, &dns),
            Some(3_000)
        );
        assert_eq!(
            thresholds.timeout_micros_for(TimeoutKind::Dns, &dns),
            Some(3_000_000)
        );
        assert_eq!(
            thresholds.timeout_ms_for(TimeoutKind::Tls, &rule(RuleGroup::Tls, 2)),
            Some(5_000)
        );
        assert_eq!(
            thresholds.timeout_ms_for(TimeoutKind::Http, &rule(RuleGroup::Http, 1)),
            Some(5_000)
        );
    }

    #[test]
    fn a_rule_override_beats_its_group_knob() {
        let id = rule(RuleGroup::Dns, 1);
        let thresholds = tuned(
            id.clone(),
            RuleTuningSnapshot {
                timeout_ms: Some(750),
                ..RuleTuningSnapshot::default()
            },
        );
        let mut with_group = thresholds.clone();
        with_group.dns.udp_timeout_ms = Some(3_000);
        assert_eq!(with_group.timeout_ms_for(TimeoutKind::Dns, &id), Some(750));
    }

    #[test]
    fn a_connect_timeout_needs_a_rule_override() {
        let thresholds = DetectionThresholds::new();
        let id = rule(RuleGroup::Tcp, 2);
        assert_eq!(
            thresholds.timeout_ms_for(TimeoutKind::TcpConnect, &id),
            None
        );
        let tuned = tuned(
            id.clone(),
            RuleTuningSnapshot {
                timeout_ms: Some(10_000),
                ..RuleTuningSnapshot::default()
            },
        );
        assert_eq!(
            tuned.timeout_ms_for(TimeoutKind::TcpConnect, &id),
            Some(10_000)
        );
    }

    #[test]
    fn performance_rtt_knob_wins_over_the_tcp_alias() {
        let mut thresholds = DetectionThresholds::new();
        thresholds.tcp.high_rtt_threshold_ms = Some(200);
        assert_eq!(
            thresholds.high_rtt_threshold_ms(),
            Some(200),
            "fallback works"
        );
        thresholds.performance.high_rtt_threshold_ms = Some(300);
        assert_eq!(
            thresholds.high_rtt_threshold_ms(),
            Some(300),
            "the performance group owns PERF-002"
        );
    }

    #[test]
    fn a_severity_override_replaces_the_rule_default_only_for_that_rule() {
        let id = rule(RuleGroup::Http, 5);
        let thresholds = tuned(
            id.clone(),
            RuleTuningSnapshot {
                severity: Some(Severity::High),
                ..RuleTuningSnapshot::default()
            },
        );
        assert_eq!(
            thresholds.severity_for(&id, Severity::Medium),
            Severity::High
        );
        assert_eq!(
            thresholds.severity_for(&rule(RuleGroup::Http, 4), Severity::Low),
            Severity::Low,
            "an untouched rule keeps its own policy"
        );
    }

    #[test]
    fn tuning_blocks_are_addressed_by_their_canonical_rule_id() {
        let id = rule(RuleGroup::Tcp, 1);
        let thresholds = tuned(
            id.clone(),
            RuleTuningSnapshot {
                enabled: Some(false),
                min_occurrences: Some(2),
                ..RuleTuningSnapshot::default()
            },
        );
        let tuning = thresholds.tuning(&id).expect("keyed by rule id");
        assert_eq!(tuning.enabled, Some(false));
        assert_eq!(thresholds.min_occurrences_for(&id), Some(2));
        assert!(thresholds.tuning(&rule(RuleGroup::Tcp, 2)).is_none());
    }
}
