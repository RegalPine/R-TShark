//! STG-008: timeline building (PCAP-SD-008 §6.1 STG-008, PCAP-PLAN-001 A5.1).
//!
//! The diagnosis run reserved the timeline event ids its own claims point
//! into, judged on the snapshot it was handed (PCAP-SD-006 §3.2: a diagnosis
//! never re-reads the capture, so its packet source stays empty). This stage
//! rebuilds the full timeline over the same engine order — now the packet
//! source is real, because the run's observation decode is an artifact — and
//! files the ordered result so the report and the resource reads consume one
//! timeline (§5.1's six sources, DR-020's four-key order).
use crate::execution::artifacts::{find, keys, take};
use crate::execution::diagnosis::DiagnosisOutcome;
use crate::execution::exchange::ExchangeAnalysisOutcome;
use crate::execution::stages::memory_handle;
use crate::execution::stages::packet_analysis::ObservationSet;
use crate::services::session::SessionAnalysis;
use pcap_domain::{ArtifactKind, StageKind};
use pcap_infrastructure::diagnosis::{TimelineEngine, TimelineInputs};
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, DiagnosticLimits, StageContext, StageDescriptor,
    StageOutcome,
};
use std::sync::Arc;

/// Rebuilds the ordered timeline over the run's artifacts.
pub struct TimelineBuildingStage {
    limits: DiagnosticLimits,
}

impl TimelineBuildingStage {
    pub fn new(limits: DiagnosticLimits) -> Self {
        Self { limits }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for TimelineBuildingStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::TimelineBuilding)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::Timeline]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::DIAGNOSIS.to_owned(),
                kind: ArtifactKind::DiagnosticResult,
                producer: StageKind::Troubleshooting,
                required: true,
            },
            ArtifactInput {
                key: keys::ANOMALIES.to_owned(),
                kind: ArtifactKind::AnomalyFindingSet,
                producer: StageKind::AnomalyDetection,
                required: true,
            },
            ArtifactInput {
                key: keys::SESSIONS.to_owned(),
                kind: ArtifactKind::SessionIndex,
                producer: StageKind::SessionReconstruction,
                required: true,
            },
            ArtifactInput {
                key: keys::EXCHANGES.to_owned(),
                kind: ArtifactKind::ProtocolExchangeIndex,
                producer: StageKind::ProtocolExchange,
                required: false,
            },
            ArtifactInput {
                // The packet source the diagnosis itself never had.
                key: keys::OBSERVATIONS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: false,
            },
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let diagnosis = take::<DiagnosisOutcome>(context.values.as_ref(), keys::DIAGNOSIS)?;
        let detection =
            take::<crate::detection::DetectionOutcome>(context.values.as_ref(), keys::ANOMALIES)?;
        let sessions = take::<SessionAnalysis>(context.values.as_ref(), keys::SESSIONS)?;
        let exchanges = find::<ExchangeAnalysisOutcome>(context.values.as_ref(), keys::EXCHANGES);
        let observations = find::<ObservationSet>(context.values.as_ref(), keys::OBSERVATIONS);

        let packets: Vec<pcap_domain::PacketObservation> =
            observations.map(|set| set.packets()).unwrap_or_default();
        let (dns, tls, http): (Vec<_>, Vec<_>, Vec<_>) = exchanges.as_ref().map_or_else(
            || (Vec::new(), Vec::new(), Vec::new()),
            |outcome| {
                (
                    outcome.dns.clone(),
                    outcome.tls.clone(),
                    outcome.http.clone(),
                )
            },
        );
        let build = TimelineEngine::from_limits(self.limits)
            .build(
                diagnosis.context.diagnostic_id.as_str(),
                TimelineInputs {
                    capture_id: &detection.result.scope.capture_id,
                    packets: &packets,
                    sessions: &sessions.sessions,
                    dns_exchanges: &dns,
                    tls_exchanges: &tls,
                    http_exchanges: &http,
                    anomalies: &detection.anomalies,
                    fault_events: &diagnosis.fault_events,
                    findings: &diagnosis.findings,
                    evidence_index: &diagnosis.citations,
                },
            )
            .map_err(|failure| AnalysisError::Internal(failure.to_string()))?;
        let timeline = build.timeline;
        if build.dropped_events > 0 {
            let handle = memory_handle(&context, keys::TIMELINE, ArtifactKind::Timeline);
            context
                .values
                .put(keys::TIMELINE, Arc::new(timeline.clone()));
            return Ok(StageOutcome::partial(
                vec![handle],
                format!(
                    "the timeline kept its configured bound of {} events and dropped {} that ordered later",
                    self.limits.max_timeline_events, build.dropped_events
                ),
            ));
        }
        context
            .values
            .put(keys::TIMELINE, Arc::new(timeline.clone()));
        let handle = memory_handle(&context, keys::TIMELINE, ArtifactKind::Timeline);
        Ok(StageOutcome::completed(vec![handle]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::artifacts::RunArtifacts;
    use crate::execution::stages::packet_analysis::ObservationSet;
    use crate::support::rule_set;
    use pcap_domain::AnalysisScope;
    use tokio_util::sync::CancellationToken;

    /// A minimal diagnosis outcome: the timeline stage reads its ids, fault
    /// events, findings and citations only.
    fn diagnosis_outcome() -> DiagnosisOutcome {
        use pcap_ports::{
            AnomalyFindingProvider, DiagnosticPolicyProvider, EvidenceProvider,
            HypothesisRuleProvider, ProtocolExchangeProvider, SessionProvider,
        };
        let detection = crate::detection::DetectionOutcome {
            result: crate::execution::scan::ScanReport::default()
                .result(AnalysisScope::new("captures/a.pcap")),
            anomalies: Vec::new(),
            findings: Vec::new(),
            relations: Vec::new(),
            citations: Vec::new(),
            coverage: crate::detection::coverage::CoverageReport {
                rules: Vec::new(),
                candidates: 0,
                findings: 0,
                duplicates: 0,
            },
            summary: crate::detection::service::DetectionSummary::default(),
            limitations: Vec::new(),
            rule_versions: Vec::new(),
            settings: crate::detection::service::ConfigurationSnapshot {
                rule_set_version: "test".into(),
                settings: Vec::new(),
                resource: rule_set().resource(),
            },
        };
        let snapshot = Arc::new(crate::diagnosis::SnapshotFacts::from_detection(&detection));
        crate::diagnosis::DiagnosticService::new(
            Arc::clone(&snapshot) as Arc<dyn AnomalyFindingProvider>,
            Arc::clone(&snapshot) as Arc<dyn EvidenceProvider>,
            Arc::new(pcap_infrastructure::diagnosis::BuiltinHypothesisRules)
                as Arc<dyn HypothesisRuleProvider>,
            Arc::new(pcap_infrastructure::diagnosis::WeightedScoringPolicy::with_spec_limits())
                as Arc<dyn DiagnosticPolicyProvider>,
        )
        .with_sessions(Arc::clone(&snapshot) as Arc<dyn SessionProvider>)
        .with_exchanges(Arc::clone(&snapshot) as Arc<dyn ProtocolExchangeProvider>)
        .run(crate::diagnosis::DiagnosticRequest {
            capture_id: "captures/a.pcap".into(),
            capture_metadata: pcap_domain::CaptureMetadata {
                records_total: 0,
                records_failed: 0,
                completeness: pcap_domain::Completeness::Unknown,
                termination_reason: pcap_domain::TerminationReason::Unknown,
            },
        })
        .expect("an empty snapshot diagnoses cleanly")
    }

    fn context(outcome: &DiagnosisOutcome) -> (StageContext, Arc<RunArtifacts>) {
        let values = Arc::new(RunArtifacts::new());
        values.put(
            keys::RUN_PARAMETERS,
            Arc::new(crate::execution::artifacts::RunParameters {
                detection: crate::detection::DetectionRequest::new("captures/a.pcap"),
                flow_top_n: 10,
                session_top_n: 10,
                file_format: None,
            }),
        );
        values.put(keys::DIAGNOSIS, Arc::new(outcome.clone()));
        values.put(
            keys::ANOMALIES,
            Arc::new(crate::detection::DetectionOutcome {
                result: crate::execution::scan::ScanReport::default()
                    .result(AnalysisScope::new("captures/a.pcap")),
                anomalies: Vec::new(),
                findings: Vec::new(),
                relations: Vec::new(),
                citations: Vec::new(),
                coverage: crate::detection::coverage::CoverageReport {
                    rules: Vec::new(),
                    candidates: 0,
                    findings: 0,
                    duplicates: 0,
                },
                summary: crate::detection::service::DetectionSummary::default(),
                limitations: Vec::new(),
                rule_versions: Vec::new(),
                settings: crate::detection::service::ConfigurationSnapshot {
                    rule_set_version: "test".into(),
                    settings: Vec::new(),
                    resource: rule_set().resource(),
                },
            }),
        );
        values.put(keys::SESSIONS, Arc::new(SessionAnalysis::empty()));
        let context = StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values.clone());
        (context, values)
    }

    #[tokio::test]
    async fn an_empty_fact_base_builds_an_empty_but_complete_timeline() {
        let outcome = diagnosis_outcome();
        let stage = TimelineBuildingStage::new(pcap_ports::DiagnosticLimits::spec());
        let (context, values) = context(&outcome);
        let result = stage.execute(context).await.expect("the timeline");
        assert!(!result.is_partial());
        let timeline = values
            .take::<pcap_domain::Timeline>(keys::TIMELINE)
            .expect("filed");
        assert!(
            timeline.events.is_empty(),
            "nothing happened in this capture"
        );
        assert_eq!(
            timeline.analysis_id,
            outcome.context.diagnostic_id.as_str(),
            "the timeline names the diagnosis run it belongs to"
        );
    }

    #[tokio::test]
    async fn a_packet_decode_gives_the_timeline_its_raw_source() {
        let outcome = diagnosis_outcome();
        let stage = TimelineBuildingStage::new(pcap_ports::DiagnosticLimits::spec());
        let (context, values) = context(&outcome);
        values.put(
            keys::OBSERVATIONS,
            Arc::new(ObservationSet { events: Vec::new() }),
        );
        let result = stage.execute(context).await;
        assert!(result.is_ok(), "an empty decode contributes no events");
        let timeline = values
            .take::<pcap_domain::Timeline>(keys::TIMELINE)
            .expect("filed");
        assert!(timeline.events.is_empty());
    }

    #[tokio::test]
    async fn a_missing_diagnosis_artifact_is_a_wiring_error() {
        let values = Arc::new(RunArtifacts::new());
        values.put(keys::SESSIONS, Arc::new(SessionAnalysis::empty()));
        let context = StageContext::new(
            "task-0002",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values);
        let stage = TimelineBuildingStage::new(pcap_ports::DiagnosticLimits::spec());
        let error = stage.execute(context).await.expect_err("no diagnosis");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }
}
