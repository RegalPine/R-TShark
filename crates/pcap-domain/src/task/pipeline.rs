//! Stage and artifact vocabulary of the analysis pipeline.
//!
//! A stage is the smallest schedulable analysis unit and stages hand results
//! to each other through artifact references rather than copied datasets
//! (PCAP-SD-008 §5.3, §10). Only the naming and ordering contract is fixed
//! here; the plan builder, scheduler and executor arrive with
//! PCAP-PLAN-001 A5.1~A5.3, and phases A3 and A4 register one stage at a time
//! against this same vocabulary so no second execution path appears on the way.
use std::fmt;

/// The MVP stages of PCAP-SD-008 §6.1, in dependency order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StageKind {
    /// STG-001: validates the capture file itself.
    #[default]
    CaptureValidation,
    /// STG-002: dissects and normalizes records.
    PacketAnalysis,
    /// STG-003: groups records into bidirectional flows.
    FlowReconstruction,
    /// STG-004: reconstructs transport and application sessions.
    SessionReconstruction,
    /// STG-005: correlates protocol requests and responses.
    ProtocolExchange,
    /// STG-006: runs the detection rules.
    AnomalyDetection,
    /// STG-007: correlates anomalies, weighs evidence, forms findings.
    Troubleshooting,
    /// STG-008: orders everything the previous stages produced.
    TimelineBuilding,
    /// STG-009: composes and renders the report.
    ReportGeneration,
}

impl StageKind {
    pub const ALL: &'static [Self] = &[
        Self::CaptureValidation,
        Self::PacketAnalysis,
        Self::FlowReconstruction,
        Self::SessionReconstruction,
        Self::ProtocolExchange,
        Self::AnomalyDetection,
        Self::Troubleshooting,
        Self::TimelineBuilding,
        Self::ReportGeneration,
    ];

    /// Stable stage number, as used by the specification and by logs.
    pub const fn id(self) -> &'static str {
        match self {
            Self::CaptureValidation => "STG-001",
            Self::PacketAnalysis => "STG-002",
            Self::FlowReconstruction => "STG-003",
            Self::SessionReconstruction => "STG-004",
            Self::ProtocolExchange => "STG-005",
            Self::AnomalyDetection => "STG-006",
            Self::Troubleshooting => "STG-007",
            Self::TimelineBuilding => "STG-008",
            Self::ReportGeneration => "STG-009",
        }
    }

    /// Stable stage name, as used by execution plans and artifact producers.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CaptureValidation => "CAPTURE_VALIDATION",
            Self::PacketAnalysis => "PACKET_ANALYSIS",
            Self::FlowReconstruction => "FLOW_RECONSTRUCTION",
            Self::SessionReconstruction => "SESSION_RECONSTRUCTION",
            Self::ProtocolExchange => "PROTOCOL_EXCHANGE",
            Self::AnomalyDetection => "ANOMALY_DETECTION",
            Self::Troubleshooting => "TROUBLESHOOTING",
            Self::TimelineBuilding => "TIMELINE_BUILDING",
            Self::ReportGeneration => "REPORT_GENERATION",
        }
    }

    /// The stage whose output this one consumes.
    ///
    /// This is the direct predecessor of the PCAP-SD-008 §6.2 chain. §6.3
    /// states further data dependencies, such as troubleshooting also reading
    /// behaviour observations; those are declared on the stage descriptor when
    /// a stage is registered, not here, so the graph stays one source of truth.
    pub const fn predecessor(self) -> Option<Self> {
        match self {
            Self::CaptureValidation => None,
            Self::PacketAnalysis => Some(Self::CaptureValidation),
            Self::FlowReconstruction => Some(Self::PacketAnalysis),
            Self::SessionReconstruction => Some(Self::FlowReconstruction),
            Self::ProtocolExchange => Some(Self::SessionReconstruction),
            Self::AnomalyDetection => Some(Self::ProtocolExchange),
            Self::Troubleshooting => Some(Self::AnomalyDetection),
            Self::TimelineBuilding => Some(Self::Troubleshooting),
            Self::ReportGeneration => Some(Self::TimelineBuilding),
        }
    }

    /// Position in the chain, zero for the first stage.
    pub const fn order(self) -> u8 {
        match self {
            Self::CaptureValidation => 0,
            Self::PacketAnalysis => 1,
            Self::FlowReconstruction => 2,
            Self::SessionReconstruction => 3,
            Self::ProtocolExchange => 4,
            Self::AnomalyDetection => 5,
            Self::Troubleshooting => 6,
            Self::TimelineBuilding => 7,
            Self::ReportGeneration => 8,
        }
    }
}

impl fmt::Display for StageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.id(), self.as_str())
    }
}

/// Artifact categories a stage can produce (PCAP-SD-008 §10.2).
///
/// PCAP-SD-011 §4.2 lists a finer storage-facing taxonomy; that one describes
/// what the artifact manager keeps, this one describes what flows between
/// stages. The two are deliberately separate to avoid one stage enum carrying
/// two meanings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArtifactKind {
    #[default]
    CaptureMetadata,
    PacketObservationStream,
    FlowIndex,
    SessionIndex,
    ProtocolExchangeIndex,
    AnomalyFindingSet,
    DiagnosticResult,
    Timeline,
    TroubleshootingReport,
}

impl ArtifactKind {
    /// The stage that produces this artifact (PCAP-SD-008 §10.2).
    pub const fn producer(self) -> StageKind {
        match self {
            Self::CaptureMetadata => StageKind::CaptureValidation,
            Self::PacketObservationStream => StageKind::PacketAnalysis,
            Self::FlowIndex => StageKind::FlowReconstruction,
            Self::SessionIndex => StageKind::SessionReconstruction,
            Self::ProtocolExchangeIndex => StageKind::ProtocolExchange,
            Self::AnomalyFindingSet => StageKind::AnomalyDetection,
            Self::DiagnosticResult => StageKind::Troubleshooting,
            Self::Timeline => StageKind::TimelineBuilding,
            Self::TroubleshootingReport => StageKind::ReportGeneration,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CaptureMetadata => "CAPTURE_METADATA",
            Self::PacketObservationStream => "PACKET_OBSERVATION_STREAM",
            Self::FlowIndex => "FLOW_INDEX",
            Self::SessionIndex => "SESSION_INDEX",
            Self::ProtocolExchangeIndex => "PROTOCOL_EXCHANGE_INDEX",
            Self::AnomalyFindingSet => "ANOMALY_FINDING_SET",
            Self::DiagnosticResult => "DIAGNOSTIC_RESULT",
            Self::Timeline => "TIMELINE",
            Self::TroubleshootingReport => "TROUBLESHOOTING_REPORT",
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle of an artifact between stages (PCAP-SD-008 §10.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ArtifactLifecycle {
    #[default]
    Created,
    /// A stage is writing to or reading from it.
    Active,
    /// Finished and consistent.
    Completed,
    /// Stopped early; usable but not exhaustive, and never reported as normal.
    Partial,
    /// Its producer failed or its integrity check did not hold.
    Invalid,
    /// No longer retained; the reference must not be read again.
    Released,
}

impl ArtifactLifecycle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "CREATED",
            Self::Active => "ACTIVE",
            Self::Completed => "COMPLETED",
            Self::Partial => "PARTIAL",
            Self::Invalid => "INVALID",
            Self::Released => "RELEASED",
        }
    }

    /// A released or invalid artifact cannot back any further analysis; a
    /// partial one may, but the consumer has to carry the qualification on.
    pub const fn is_readable(self) -> bool {
        !matches!(self, Self::Invalid | Self::Released)
    }
}

impl fmt::Display for ArtifactLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chain_runs_from_validation_to_report() {
        assert_eq!(StageKind::ALL.len(), 9);
        assert_eq!(StageKind::CaptureValidation.predecessor(), None);
        for (index, stage) in StageKind::ALL.iter().copied().enumerate() {
            assert_eq!(stage.order() as usize, index);
            if index == 0 {
                continue;
            }
            assert_eq!(
                stage.predecessor(),
                Some(StageKind::ALL[index - 1]),
                "{stage} must follow its predecessor"
            );
        }
    }

    #[test]
    fn stage_ids_and_names_are_unique() {
        let mut ids: Vec<&str> = StageKind::ALL.iter().map(|stage| stage.id()).collect();
        let mut names: Vec<&str> = StageKind::ALL.iter().map(|stage| stage.as_str()).collect();
        ids.sort_unstable();
        names.sort_unstable();
        ids.dedup();
        names.dedup();
        assert_eq!(ids.len(), 9);
        assert_eq!(names.len(), 9);
        assert_eq!(
            StageKind::AnomalyDetection.to_string(),
            "STG-006 ANOMALY_DETECTION"
        );
    }

    #[test]
    fn every_artifact_has_a_producer_stage() {
        let artifacts = [
            ArtifactKind::CaptureMetadata,
            ArtifactKind::PacketObservationStream,
            ArtifactKind::FlowIndex,
            ArtifactKind::SessionIndex,
            ArtifactKind::ProtocolExchangeIndex,
            ArtifactKind::AnomalyFindingSet,
            ArtifactKind::DiagnosticResult,
            ArtifactKind::Timeline,
            ArtifactKind::TroubleshootingReport,
        ];
        let mut producers: Vec<&str> = artifacts.iter().map(|kind| kind.producer().id()).collect();
        producers.sort_unstable();
        producers.dedup();
        assert_eq!(producers.len(), artifacts.len(), "one producer per kind");
        assert_eq!(ArtifactKind::FlowIndex.as_str(), "FLOW_INDEX");
    }

    #[test]
    fn unusable_lifecycles_are_distinguished_from_partial_ones() {
        assert!(ArtifactLifecycle::Partial.is_readable());
        assert!(ArtifactLifecycle::Completed.is_readable());
        assert!(!ArtifactLifecycle::Invalid.is_readable());
        assert!(!ArtifactLifecycle::Released.is_readable());
        assert_eq!(ArtifactLifecycle::default(), ArtifactLifecycle::Created);
    }
}
