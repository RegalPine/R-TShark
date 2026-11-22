//! The diagnostic context: the self-contained fact base one diagnosis runs
//! on (PCAP-SD-006 §5.1). Every diagnosis creates its own context so two
//! runs never share state.
use super::finding::DiagnosticLimitation;
use crate::capture::quality::CaptureQualityAssessment;
use crate::exchange::model::ExchangeId;
use crate::flow::model::FlowKey;
use crate::packet::observation::PacketObservation;
use crate::result::model::{AnalysisResult, AnalysisScope};
use crate::session::model::TcpSessionKey;
use crate::shared::value_objects::{Completeness, TerminationReason};
use crate::{AnomalyFinding, DomainError};
use std::fmt;

/// Identifier of one diagnosis run.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DiagnosticId(String);

impl DiagnosticId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("diagnostic id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DiagnosticId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The detection-side coverage a diagnosis inherits, kept as plain counts so
/// the domain never depends on the application's coverage report type
/// (PCAP-SD-006 §5.1 `detection_coverage`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticCoverage {
    /// Rules the detection layer knows.
    pub rules_total: usize,
    /// Rules enabled for the run.
    pub rules_enabled: usize,
    /// Rules that produced an outcome in the run.
    pub rules_reported: usize,
    /// Rules skipped and why they were skip-counted.
    pub rules_skipped: usize,
    /// Rules that could not decide for lack of budget or samples.
    pub rules_insufficient: usize,
}

impl DiagnosticCoverage {
    pub fn new(
        rules_total: usize,
        rules_enabled: usize,
        rules_reported: usize,
        rules_skipped: usize,
        rules_insufficient: usize,
    ) -> Result<Self, DomainError> {
        if rules_total == 0 {
            return Err(DomainError::field_out_of_range("rule total", 1));
        }
        if rules_reported + rules_skipped + rules_insufficient > rules_total {
            return Err(DomainError::invalid_value(
                "coverage counts",
                "reported + skipped + insufficient exceeds the rule total".to_owned(),
            ));
        }
        Ok(Self {
            rules_total,
            rules_enabled,
            rules_reported,
            rules_skipped,
            rules_insufficient,
        })
    }
}

/// The capture facts a diagnosis carries (PCAP-SD-006 §5.1
/// `capture_metadata`), sourced from the analysis result of reading the
/// capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureMetadata {
    pub records_total: u64,
    pub records_failed: u64,
    pub completeness: Completeness,
    pub termination_reason: TerminationReason,
}

impl CaptureMetadata {
    pub fn from_analysis(analysis: &AnalysisResult) -> Self {
        Self {
            records_total: analysis.records_processed.get(),
            records_failed: analysis.records_failed.get(),
            completeness: analysis.completeness,
            termination_reason: analysis.termination_reason,
        }
    }
}

/// The thirteen items every diagnosis must carry (PCAP-SD-006 §5.1).
#[derive(Clone, Debug, PartialEq)]
pub struct DiagnosticContext {
    pub diagnostic_id: DiagnosticId,
    pub capture_reference: String,
    pub capture_metadata: CaptureMetadata,
    pub analysis_scope: AnalysisScope,
    pub packet_observations: Vec<PacketObservation>,
    pub flow_references: Vec<FlowKey>,
    pub transport_sessions: Vec<TcpSessionKey>,
    /// Application session references; UDP pseudo-sessions ride their flow
    /// key in `flow_references`.
    pub application_sessions: Vec<String>,
    pub protocol_exchanges: Vec<ExchangeId>,
    pub anomaly_findings: Vec<AnomalyFinding>,
    pub detection_coverage: DiagnosticCoverage,
    pub capture_quality: Option<CaptureQualityAssessment>,
    pub diagnostic_limitations: Vec<DiagnosticLimitation>,
}

impl DiagnosticContext {
    /// Builds a context. The capture reference must be named; the rest of the
    /// fact base may be as empty as the evidence honestly is.
    pub fn new(
        diagnostic_id: DiagnosticId,
        capture_reference: impl Into<String>,
        capture_metadata: CaptureMetadata,
        analysis_scope: AnalysisScope,
    ) -> Result<Self, DomainError> {
        let capture_reference = capture_reference.into();
        if capture_reference.trim().is_empty() {
            return Err(DomainError::empty("diagnostic capture reference"));
        }
        Ok(Self {
            diagnostic_id,
            capture_reference,
            capture_metadata,
            analysis_scope,
            packet_observations: Vec::new(),
            flow_references: Vec::new(),
            transport_sessions: Vec::new(),
            application_sessions: Vec::new(),
            protocol_exchanges: Vec::new(),
            anomaly_findings: Vec::new(),
            detection_coverage: DiagnosticCoverage::default(),
            capture_quality: None,
            diagnostic_limitations: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::finding::DiagnosticLimitationKind;
    use super::*;
    use crate::result::model::AnalysisResult;
    use crate::{PacketCount, TerminationReason};
    fn analysis() -> AnalysisResult {
        AnalysisResult::new(
            AnalysisScope::new("captures/a.pcap"),
            PacketCount(120),
            PacketCount(0),
            TerminationReason::Exhausted,
        )
    }

    #[test]
    fn the_context_carries_the_thirteen_context_items() {
        let scope = AnalysisScope::new("captures/a.pcap");
        let mut context = DiagnosticContext::new(
            DiagnosticId::new("diag-0001").expect("valid id"),
            "captures/a.pcap",
            CaptureMetadata::from_analysis(&analysis()),
            scope.clone(),
        )
        .expect("valid context");
        // Count the thirteen items: identity, capture reference, metadata,
        // scope, packets, flows, transport sessions, application sessions,
        // exchanges, anomaly findings, coverage, quality, limitations.
        context.detection_coverage =
            DiagnosticCoverage::new(31, 31, 28, 2, 1).expect("valid coverage");
        context.diagnostic_limitations = vec![DiagnosticLimitation::new(
            DiagnosticLimitationKind::UnidirectionalOnly,
            "捕获仅覆盖单方向流量",
        )
        .expect("valid limitation")];
        assert_eq!(context.diagnostic_id.to_string(), "diag-0001");
        assert_eq!(context.capture_metadata.records_total, 120);
        assert_eq!(context.analysis_scope.capture_id, scope.capture_id);
        assert_eq!(context.detection_coverage.rules_total, 31);
        assert_eq!(context.diagnostic_limitations.len(), 1);
        assert_eq!(context.capture_quality, None);
    }

    #[test]
    fn blank_references_are_rejected() {
        let scope = AnalysisScope::new("captures/a.pcap");
        assert!(matches!(
            DiagnosticContext::new(
                DiagnosticId::new("diag-0002").expect("valid id"),
                "  ",
                CaptureMetadata::from_analysis(&analysis()),
                scope,
            ),
            Err(DomainError::Empty { .. })
        ));
        assert!(matches!(
            DiagnosticId::new(""),
            Err(DomainError::Empty { .. })
        ));
    }

    #[test]
    fn coverage_counts_may_not_exceed_the_rule_total() {
        assert!(matches!(
            DiagnosticCoverage::new(31, 31, 32, 0, 0),
            Err(DomainError::InvalidValue { .. })
        ));
        assert!(matches!(
            DiagnosticCoverage::new(0, 0, 0, 0, 0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
    }
}
