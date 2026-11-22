//! STG-009: report generation (PCAP-SD-008 §6.1 STG-009, PCAP-PLAN-001 A5.1).
//!
//! Composes the troubleshooting report over what the run actually produced
//! (PCAP-SD-007 §9.2's thirteen steps, PCAP-REQ-007): the detection verdict,
//! the diagnosis when one ran (a chapter whose inputs never arrived stays
//! explicitly unavailable, §17), the ordered timeline, and the capture
//! assessment measured from the reading itself — the observed time range
//! comes off the record set, never off the request's window (§9.2 step 3).
use crate::detection::DetectionOutcome;
use crate::execution::artifacts::{find, keys, take, RunParameters};
use crate::execution::diagnosis::DiagnosisOutcome;
use crate::execution::stages::packet_analysis::RecordSet;
use crate::execution::stages::{memory_handle, run_parameters_input};
use crate::report::{ReportBuilder, ReportInputs, ReportLimits};
use crate::services::flow::FlowAnalysis;
use pcap_domain::{ArtifactKind, CaptureAssessment, StageKind, Timeline};
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Composes the report over the run's finished artifacts.
pub struct ReportGenerationStage {
    limits: ReportLimits,
}

impl ReportGenerationStage {
    pub fn new(limits: ReportLimits) -> Self {
        Self { limits }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for ReportGenerationStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::ReportGeneration)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::TroubleshootingReport]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::ANOMALIES.to_owned(),
                kind: ArtifactKind::AnomalyFindingSet,
                producer: StageKind::AnomalyDetection,
                required: true,
            },
            ArtifactInput {
                key: keys::TIMELINE.to_owned(),
                kind: ArtifactKind::Timeline,
                producer: StageKind::TimelineBuilding,
                required: true,
            },
            ArtifactInput {
                // A report without a diagnosis is legal; the diagnosis
                // chapter then states it is unavailable (§17).
                key: keys::DIAGNOSIS.to_owned(),
                kind: ArtifactKind::DiagnosticResult,
                producer: StageKind::Troubleshooting,
                required: false,
            },
            ArtifactInput {
                // The capture quality rides the transport facts.
                key: keys::RECORDS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: false,
            },
            ArtifactInput {
                key: keys::FLOWS.to_owned(),
                kind: ArtifactKind::FlowIndex,
                producer: StageKind::FlowReconstruction,
                required: false,
            },
            run_parameters_input(),
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let detection = take::<DetectionOutcome>(context.values.as_ref(), keys::ANOMALIES)?;
        let timeline = take::<Timeline>(context.values.as_ref(), keys::TIMELINE)?;
        let parameters = take::<RunParameters>(context.values.as_ref(), keys::RUN_PARAMETERS)?;
        let diagnosis = find::<DiagnosisOutcome>(context.values.as_ref(), keys::DIAGNOSIS);
        let records = find::<RecordSet>(context.values.as_ref(), keys::RECORDS);
        let flows = find::<FlowAnalysis>(context.values.as_ref(), keys::FLOWS);

        let capture_quality = flows
            .as_ref()
            .and_then(|flows| flows.transport.as_ref())
            .map(|transport| transport.quality.clone())
            .unwrap_or_default();
        // The range the reading actually observed; both bounds are measured,
        // and a reading that never saw a stamp states no range at all.
        let observed = records.and_then(|set| set.reading.observed_range());
        let capture = CaptureAssessment::assess(
            detection.result.scope.capture_id.clone(),
            capture_quality,
            observed,
        );
        let report = ReportBuilder::new(self.limits).build(ReportInputs {
            detection: &detection,
            diagnosis: diagnosis.as_deref(),
            capture,
            timeline: (*timeline).clone(),
            file_format: parameters.file_format.clone(),
        });
        context.values.put(keys::REPORT, Arc::new(report));
        let handle = memory_handle(&context, keys::REPORT, ArtifactKind::TroubleshootingReport);
        Ok(StageOutcome::completed(vec![handle]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::artifacts::RunArtifacts;
    use crate::support::rule_set;
    use pcap_domain::{AnalysisScope, PacketCount, PacketTimestamp, TerminationReason};
    use tokio_util::sync::CancellationToken;

    fn detection_outcome(termination: TerminationReason) -> DetectionOutcome {
        DetectionOutcome {
            result: pcap_domain::AnalysisResult::new(
                AnalysisScope::new("captures/a.pcap"),
                PacketCount(2),
                PacketCount(0),
                termination,
            ),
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
        }
    }

    fn context() -> (StageContext, Arc<RunArtifacts>) {
        let values = Arc::new(RunArtifacts::new());
        values.put(
            keys::RUN_PARAMETERS,
            Arc::new(RunParameters {
                detection: crate::detection::DetectionRequest::new("captures/a.pcap"),
                flow_top_n: 10,
                session_top_n: 10,
                file_format: None,
            }),
        );
        values.put(
            keys::ANOMALIES,
            Arc::new(detection_outcome(TerminationReason::Exhausted)),
        );
        values.put(
            keys::TIMELINE,
            Arc::new(
                pcap_domain::Timeline::new(
                    pcap_domain::TimelineId::new("tl-1").expect("a timeline id"),
                    "diag-0001",
                    "captures/a.pcap",
                    pcap_domain::TimelineScope::Capture,
                    Vec::new(),
                    pcap_domain::TimelineQuality::default(),
                )
                .expect("a timeline builds"),
            ),
        );
        let context = StageContext::new(
            "task-0001",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values.clone());
        (context, values)
    }

    #[tokio::test]
    async fn a_report_composes_without_a_diagnosis_chapter() {
        let stage = ReportGenerationStage::new(ReportLimits {
            max_timeline_events: 1_000,
            max_observations: 100,
            max_anomalies: 100,
            max_findings: 100,
            max_evidence_references: 100,
        });
        let (context, values) = context();
        let outcome = stage.execute(context).await.expect("the report");
        assert!(!outcome.is_partial());
        let report = values
            .take::<pcap_domain::TroubleshootingReport>(keys::REPORT)
            .expect("filed");
        assert_eq!(report.capture_id, "captures/a.pcap");
    }

    #[tokio::test]
    async fn the_capture_assessment_reads_the_observed_range_off_the_reading() {
        let stage = ReportGenerationStage::new(ReportLimits {
            max_timeline_events: 1_000,
            max_observations: 100,
            max_anomalies: 100,
            max_findings: 100,
            max_evidence_references: 100,
        });
        let (context, values) = context();
        // A record set whose reading saw two stamps: the report's capture
        // chapter then states the range the reading measured.
        let mut reading = crate::detection::service::Reading::default();
        reading.observe(pcap_domain::Timestamp::micros(1_700_000_000_000_000));
        reading.observe(pcap_domain::Timestamp::micros(1_700_000_060_000_000));
        values.put(
            keys::RECORDS,
            Arc::new(RecordSet {
                records: Vec::new(),
                report: crate::execution::scan::ScanReport {
                    termination: TerminationReason::Exhausted,
                    processed: PacketCount(2),
                    failed: PacketCount(0),
                },
                scope: AnalysisScope::new("captures/a.pcap"),
                reading,
            }),
        );
        let _ = stage.execute(context).await.expect("the report");
        let report = values
            .take::<pcap_domain::TroubleshootingReport>(keys::REPORT)
            .expect("filed");
        let (start, end) = report
            .capture_information
            .observed_time_range
            .expect("both stamps were seen");
        assert_eq!(start, PacketTimestamp::from_micros(1_700_000_000_000_000));
        assert_eq!(end, PacketTimestamp::from_micros(1_700_000_060_000_000));
    }

    #[tokio::test]
    async fn a_missing_timeline_artifact_is_a_wiring_error() {
        let values = Arc::new(RunArtifacts::new());
        values.put(
            keys::ANOMALIES,
            Arc::new(detection_outcome(TerminationReason::Exhausted)),
        );
        let context = StageContext::new(
            "task-0002",
            AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values);
        let stage = ReportGenerationStage::new(ReportLimits {
            max_timeline_events: 1_000,
            max_observations: 100,
            max_anomalies: 100,
            max_findings: 100,
            max_evidence_references: 100,
        });
        let error = stage.execute(context).await.expect_err("no timeline");
        assert!(matches!(error, AnalysisError::Internal(_)), "{error}");
    }
}
