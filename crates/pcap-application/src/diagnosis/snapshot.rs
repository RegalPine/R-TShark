//! The snapshot providers (PCAP-SD-006 §14.3, PCAP-PLAN-001 A4.11).
//!
//! One finished detection run and the session/exchange facts it carried are
//! handed to the diagnosis as the synchronous snapshot the ports speak: a
//! diagnosis judges what detection already produced, it never re-reads the
//! capture (§3.2). One struct backs all four supply-side traits, so a run
//! hands the pipeline four views of one immutable snapshot — exactly how the
//! composition root shares the authorized engine across its ports.
use crate::detection::coverage::CoverageReport;
use crate::detection::service::DetectionOutcome;
use crate::execution::exchange::ExchangeAnalysisOutcome;
use pcap_domain::{
    Anomaly, AnomalyFinding, AnomalyRelation, CaptureQualityAssessment, DiagnosticCoverage,
    DnsExchange, EvidenceId, EvidenceRef, HttpExchange, TcpSessionObservation, TlsExchange,
};
use pcap_ports::{
    AnomalyFindingProvider, EvidenceProvider, HypothesisFacts, ProtocolExchangeProvider,
    SessionProvider,
};

/// One run's finished facts: four read-only views over one immutable struct.
pub struct SnapshotFacts {
    anomalies: Vec<Anomaly>,
    findings: Vec<AnomalyFinding>,
    relations: Vec<AnomalyRelation>,
    coverage: DiagnosticCoverage,
    capture_quality: Option<CaptureQualityAssessment>,
    citations: Vec<(EvidenceId, EvidenceRef)>,
    run_limitations: Vec<String>,
    sessions: Vec<TcpSessionObservation>,
    dns: Vec<DnsExchange>,
    tls: Vec<TlsExchange>,
    http: Vec<HttpExchange>,
}

impl SnapshotFacts {
    /// Takes the finished detection run as the anomaly and evidence snapshot.
    pub fn from_detection(detection: &DetectionOutcome) -> Self {
        Self {
            anomalies: detection.anomalies.clone(),
            findings: detection.findings.clone(),
            relations: detection.relations.clone(),
            coverage: coverage_of(&detection.coverage, &detection.settings.settings),
            capture_quality: None,
            citations: detection
                .citations
                .iter()
                .map(|citation| (citation.evidence_id.clone(), citation.reference.clone()))
                .collect(),
            run_limitations: detection.limitations.clone(),
            sessions: Vec::new(),
            dns: Vec::new(),
            tls: Vec::new(),
            http: Vec::new(),
        }
    }

    /// Adds the session facts the diagnosis correlates on (A4.2's session
    /// dimension). Absent facts simply leave that dimension blind.
    pub fn with_sessions(mut self, sessions: &[TcpSessionObservation]) -> Self {
        self.sessions = sessions.to_vec();
        self
    }

    /// Adds the reconstructed protocol exchanges (A4.2's exchange dimension).
    pub fn with_exchanges(mut self, exchanges: Option<&ExchangeAnalysisOutcome>) -> Self {
        if let Some(exchanges) = exchanges {
            self.dns = exchanges.dns.clone();
            self.tls = exchanges.tls.clone();
            self.http = exchanges.http.clone();
        }
        self
    }

    /// States the capture-level quality the diagnosis inherits (§5.1). The
    /// detection layer measures it; the diagnosis never re-derives it.
    pub fn with_capture_quality(mut self, quality: Option<CaptureQualityAssessment>) -> Self {
        self.capture_quality = quality;
        self
    }
}

impl AnomalyFindingProvider for SnapshotFacts {
    fn findings(&self) -> Vec<AnomalyFinding> {
        self.findings.clone()
    }

    fn anomalies(&self) -> Vec<Anomaly> {
        self.anomalies.clone()
    }

    fn relations(&self) -> Vec<AnomalyRelation> {
        self.relations.clone()
    }

    fn detection_coverage(&self) -> DiagnosticCoverage {
        self.coverage
    }
}

impl EvidenceProvider for SnapshotFacts {
    fn citations(&self) -> Vec<(EvidenceId, EvidenceRef)> {
        self.citations.clone()
    }

    fn capture_quality(&self) -> Option<CaptureQualityAssessment> {
        self.capture_quality.clone()
    }

    fn run_limitations(&self) -> Vec<String> {
        self.run_limitations.clone()
    }
}

impl SessionProvider for SnapshotFacts {
    fn sessions(&self) -> Vec<TcpSessionObservation> {
        self.sessions.clone()
    }
}

impl ProtocolExchangeProvider for SnapshotFacts {
    fn dns_exchanges(&self) -> Vec<DnsExchange> {
        self.dns.clone()
    }

    fn tls_exchanges(&self) -> Vec<TlsExchange> {
        self.tls.clone()
    }

    fn http_exchanges(&self) -> Vec<HttpExchange> {
        self.http.clone()
    }
}

impl SnapshotFacts {
    /// The whole snapshot as the §5.1 context builder consumes it.
    pub fn hypothesis_facts(&self) -> HypothesisFacts {
        HypothesisFacts {
            anomalies: self.anomalies.clone(),
            findings: self.findings.clone(),
            relations: self.relations.clone(),
            coverage: self.coverage,
            capture_quality: self.capture_quality.clone(),
        }
    }
}

/// Maps the detection run's coverage into the domain's five-number summary.
/// Rules that reported or partially judged count as reported; rules that
/// never ran count as skipped; rules whose inputs were missing count as
/// insufficient (§18.1's vocabulary).
fn coverage_of(
    coverage: &CoverageReport,
    settings: &[pcap_infrastructure::EffectiveSetting],
) -> DiagnosticCoverage {
    let total = coverage.rules.len().max(1);
    let enabled = settings
        .iter()
        .filter(|setting| setting.enabled)
        .count()
        .min(total);
    let reported = coverage
        .rules
        .iter()
        .filter(|row| {
            matches!(
                row.status,
                crate::detection::coverage::RuleStatus::Detected { .. }
                    | crate::detection::coverage::RuleStatus::PartiallyJudged { .. }
            )
        })
        .count()
        .min(total);
    let skipped = coverage
        .rules
        .iter()
        .filter(|row| {
            matches!(
                row.status,
                crate::detection::coverage::RuleStatus::NotExecuted(_)
            )
        })
        .count()
        .min(total);
    let insufficient = coverage
        .rules
        .iter()
        .filter(|row| {
            matches!(
                row.status,
                crate::detection::coverage::RuleStatus::InsufficientData { .. }
            )
        })
        .count()
        .min(total);
    DiagnosticCoverage::new(total, enabled, reported, skipped, insufficient)
        .unwrap_or_else(|_| DiagnosticCoverage::new(1, 0, 0, 0, 0).expect("minimal coverage"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::aggregation::EvidenceCitation;
    use crate::detection::coverage::{CoverageReport, RuleCoverage, RuleStatus};
    use crate::detection::service::{ConfigurationSnapshot, DetectionSummary};
    use pcap_domain::{
        AnalysisResult, AnalysisScope, AnomalyId, AnomalyType, PacketCount, Severity,
        TerminationReason,
    };
    use pcap_infrastructure::EffectiveSetting;

    fn detection() -> DetectionOutcome {
        let mut anomaly = Anomaly::new(
            AnomalyId::new(1).expect("valid id"),
            AnomalyType::TcpRetransmission,
            Severity::Medium,
            pcap_domain::Confidence::new(0.7, Vec::new()),
            None,
            pcap_domain::AnomalyEntityReference::Packet {
                capture_id: "a.pcap".to_owned(),
                packet_number: 9,
            },
        );
        anomaly.evidence = vec![EvidenceId::new("evd-00001").expect("valid id")];
        DetectionOutcome {
            result: AnalysisResult::new(
                AnalysisScope::new("a.pcap"),
                PacketCount(10),
                PacketCount(0),
                TerminationReason::Exhausted,
            ),
            anomalies: vec![anomaly],
            findings: Vec::new(),
            relations: Vec::new(),
            citations: vec![EvidenceCitation {
                evidence_id: EvidenceId::new("evd-00001").expect("valid id"),
                reference: EvidenceRef::new("a.pcap", 9).expect("citable"),
            }],
            coverage: CoverageReport {
                rules: vec![RuleCoverage {
                    rule_id: pcap_domain::RuleId::parse("PCAP-RULE-TCP-001").expect("valid id"),
                    name: "TCP 重传".to_owned(),
                    version: pcap_domain::RuleVersion::INITIAL,
                    anomaly_type: AnomalyType::TcpRetransmission,
                    status: RuleStatus::Detected { findings: 1 },
                }],
                candidates: 1,
                findings: 1,
                duplicates: 0,
            },
            summary: DetectionSummary::default(),
            limitations: vec!["部分规则未执行".to_owned()],
            rule_versions: Vec::new(),
            settings: ConfigurationSnapshot {
                rule_set_version: "test/1.0.0".to_owned(),
                settings: vec![EffectiveSetting {
                    rule_id: "PCAP-RULE-TCP-001".to_owned(),
                    enabled: true,
                    severity: String::new(),
                    version: "1.0.0".to_owned(),
                }],
                resource: pcap_domain::DetectionResourcePolicy::default(),
            },
        }
    }

    #[test]
    fn the_snapshot_serves_four_views_of_one_run() {
        let detection = detection();
        let snapshot = SnapshotFacts::from_detection(&detection);
        // 四个端口视图同源（composition 共享同一授权引擎的模式）。
        let finding: &dyn AnomalyFindingProvider = &snapshot;
        let evidence: &dyn EvidenceProvider = &snapshot;
        let session: &dyn SessionProvider = &snapshot;
        let exchange: &dyn ProtocolExchangeProvider = &snapshot;
        assert_eq!(finding.anomalies().len(), 1);
        assert_eq!(finding.detection_coverage().rules_total, 1);
        assert_eq!(evidence.citations().len(), 1);
        assert_eq!(evidence.citations()[0].1.packet_number(), 9);
        assert_eq!(evidence.run_limitations().len(), 1);
        assert!(session.sessions().is_empty());
        assert!(exchange.dns_exchanges().is_empty());
    }

    #[test]
    fn the_coverage_maps_into_the_domain_summary() {
        let detection = detection();
        let snapshot = SnapshotFacts::from_detection(&detection);
        let coverage = snapshot.hypothesis_facts().coverage;
        assert_eq!(coverage.rules_total, 1);
        assert_eq!(coverage.rules_enabled, 1);
        assert_eq!(coverage.rules_reported, 1);
        assert_eq!(coverage.rules_skipped, 0);
        assert_eq!(coverage.rules_insufficient, 0);
    }
}
