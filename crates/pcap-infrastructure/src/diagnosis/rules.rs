//! The built-in hypothesis rules: the ten templates of PCAP-SD-006 §6.3,
//! armed on the anomaly facts (PCAP-PLAN-001 A4.3, DR-020).
//!
//! A candidate is one template plus every anomaly whose type matches the
//! template's trigger column. A template nothing triggered stays out; a
//! template triggered repeatedly keeps its triggering anomalies together on
//! one candidate, because the competition (§8) judges hypotheses, not
//! observations.
use pcap_domain::{AnomalyId, AnomalyType, HypothesisTemplate, TemplateTrigger};
use pcap_ports::{HypothesisCandidate, HypothesisFacts, HypothesisRuleProvider};

/// The anomaly types each template trigger arms on (§6.3's trigger column,
/// carried into [`AnomalyType`] by the detection vocabulary).
///
/// One caveat the mapping states out loud: a capture-quality anomaly is not
/// itself a communication fault, but it is exactly what arms HYP-CAP-001 —
/// the template whose hypothesis *questions* whether the evidence suffices
/// at all (R-08's forced INDETERMINATE path runs through it).
const fn trigger_types(trigger: TemplateTrigger) -> &'static [AnomalyType] {
    match trigger {
        TemplateTrigger::SynRetransmissionWithoutSynAck => &[AnomalyType::TcpHandshakeIncomplete],
        TemplateTrigger::MultipleDataRetransmissions => &[
            AnomalyType::TcpRetransmission,
            AnomalyType::TcpFastRetransmission,
        ],
        TemplateTrigger::PersistentZeroWindow => {
            &[AnomalyType::TcpZeroWindow, AnomalyType::TcpWindowFull]
        }
        TemplateTrigger::ResetAfterEstablished => &[AnomalyType::TcpReset],
        TemplateTrigger::DnsRequestWithoutResponse => {
            &[AnomalyType::DnsTimeout, AnomalyType::DnsUnmatchedResponse]
        }
        TemplateTrigger::DnsServfail => &[AnomalyType::DnsServFail, AnomalyType::DnsRefused],
        TemplateTrigger::TlsHandshakeIncomplete => &[
            AnomalyType::TlsHandshakeIncomplete,
            AnomalyType::TlsHandshakeTimeout,
            AnomalyType::TlsNegotiationFailure,
            AnomalyType::TlsAlert,
        ],
        TemplateTrigger::HttpRequestWithoutResponse => &[
            AnomalyType::HttpRequestTimeout,
            AnomalyType::HttpResponseIncomplete,
            AnomalyType::HttpUnmatchedResponse,
        ],
        TemplateTrigger::HttpServerError => &[AnomalyType::HttpServerError],
        TemplateTrigger::OneWayCapture => &[
            AnomalyType::CaptureIncomplete,
            AnomalyType::ObservationAmbiguous,
            AnomalyType::ProtocolMalformed,
        ],
    }
}

/// The specification's own ten templates (§6.3), armed as registered.
///
/// Version note (§16.3): the templates are static domain knowledge; a change
/// to this trigger mapping is a version bump of [`provider_version`].
pub struct BuiltinHypothesisRules;

impl HypothesisRuleProvider for BuiltinHypothesisRules {
    fn provider_version(&self) -> &str {
        "builtin-hypothesis-rules/1.0.0"
    }

    fn candidates(&self, facts: &HypothesisFacts) -> Vec<HypothesisCandidate> {
        HypothesisTemplate::ALL
            .iter()
            .filter_map(|template| {
                let anomalies: Vec<AnomalyId> = facts
                    .anomalies
                    .iter()
                    .filter(|anomaly| {
                        trigger_types(template.trigger).contains(&anomaly.anomaly_type)
                    })
                    .map(|anomaly| anomaly.anomaly_id)
                    .collect();
                (!anomalies.is_empty()).then_some(HypothesisCandidate {
                    template,
                    anomalies,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{Anomaly, AnomalyEntityReference, Confidence, PacketTimestamp, Severity};

    fn anomaly(number: u64, anomaly_type: AnomalyType) -> Anomaly {
        Anomaly::new(
            AnomalyId::new(number).expect("valid id"),
            anomaly_type,
            Severity::Medium,
            Confidence::new(0.6, Vec::new()),
            Some(PacketTimestamp {
                seconds: 1,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        )
    }

    fn facts(anomalies: Vec<Anomaly>) -> HypothesisFacts {
        HypothesisFacts {
            anomalies,
            findings: Vec::new(),
            relations: Vec::new(),
            coverage: pcap_domain::DiagnosticCoverage::default(),
            capture_quality: None,
        }
    }

    #[test]
    fn the_ten_templates_are_registered_and_versioned() {
        let rules = BuiltinHypothesisRules;
        assert_eq!(HypothesisTemplate::ALL.len(), 10);
        assert_eq!(rules.provider_version(), "builtin-hypothesis-rules/1.0.0");
    }

    #[test]
    fn a_template_nothing_triggers_stays_out() {
        let rules = BuiltinHypothesisRules;
        assert!(rules.candidates(&facts(Vec::new())).is_empty());
    }

    #[test]
    fn retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001() {
        let rules = BuiltinHypothesisRules;
        let run = facts(vec![anomaly(1, AnomalyType::TcpRetransmission)]);
        let candidates = rules.candidates(&run);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].template.rule_id, "HYP-TCP-002");
        assert_eq!(
            candidates[0].anomalies,
            vec![AnomalyId::new(1).expect("id")]
        );
    }

    #[test]
    fn one_way_capture_quality_arms_hyp_cap_001() {
        let rules = BuiltinHypothesisRules;
        let run = facts(vec![anomaly(1, AnomalyType::CaptureIncomplete)]);
        let candidates = rules.candidates(&run);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].template.rule_id, "HYP-CAP-001");
        assert_eq!(
            candidates[0].template.fault_domain,
            pcap_domain::FaultDomain::CaptureQuality
        );
    }

    #[test]
    fn triggers_of_the_same_template_keep_one_candidate() {
        let rules = BuiltinHypothesisRules;
        let run = facts(vec![
            anomaly(1, AnomalyType::TcpRetransmission),
            anomaly(2, AnomalyType::TcpFastRetransmission),
            anomaly(3, AnomalyType::TcpReset),
        ]);
        let candidates = rules.candidates(&run);
        // HYP-TCP-002 armed on anomalies 1 and 2; HYP-TCP-004 armed on 3.
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].template.rule_id, "HYP-TCP-002");
        assert_eq!(candidates[0].anomalies.len(), 2);
        assert_eq!(candidates[1].template.rule_id, "HYP-TCP-004");
        assert_eq!(candidates[1].anomalies.len(), 1);
    }
}
