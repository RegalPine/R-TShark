//! STG-004: TCP session reconstruction (PCAP-SD-008 §6.1 STG-004,
//! PCAP-PLAN-001 A5.1).
//!
//! Folds the TCP subset of the one reading into session observations — the
//! same fold `SessionService` performs, fed from the buffered artifact. The
//! pipeline reads every protocol once (detection judges them all), so the
//! TCP membership is decided stage-side with the domain's own rule instead
//! of a second engine call; the counts a session analysis reports stay the
//! counts of the sessions it actually folded.
//!
//! The transport behaviour and the protocol exchanges of a session analysis
//! are joined at run assembly from the flow and exchange artifacts, so the
//! stage keeps one producer per kind (§10.2).
use crate::execution::artifacts::{keys, take, RunParameters};
use crate::execution::stages::packet_analysis::RecordSet;
use crate::execution::stages::{coverage_outcome, memory_handle, run_parameters_input};
use crate::services::session::SessionAccumulator;
use crate::services::AggregateLimits;
use crate::services::RequestScope;
use pcap_domain::{is_tcp, AnalysisResult, ArtifactKind, PacketCount, StageKind};
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Folds the buffered TCP records into ranked session observations.
pub struct SessionReconstructionStage {
    limits: AggregateLimits,
}

impl SessionReconstructionStage {
    pub fn new(limits: AggregateLimits) -> Self {
        Self { limits }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for SessionReconstructionStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::SessionReconstruction)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::SessionIndex]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::RECORDS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: true,
            },
            run_parameters_input(),
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let records = take::<RecordSet>(context.values.as_ref(), keys::RECORDS)?;
        let parameters = take::<RunParameters>(context.values.as_ref(), keys::RUN_PARAMETERS)?;
        let mut accumulator =
            SessionAccumulator::new(self.limits.max_sessions, parameters.session_top_n);
        // Only TCP records are session evidence. The reading covered every
        // protocol, so the membership rule runs here; everything else stays
        // out of the session counts instead of being reported unattributed.
        let mut processed = PacketCount::zero();
        for record in &records.records {
            if is_tcp(record) {
                accumulator.observe(record);
                processed = PacketCount(processed.get().saturating_add(1));
            }
        }
        let report = crate::execution::scan::ScanReport {
            termination: records.report.termination,
            processed,
            failed: records.report.failed,
        };
        let scope = RequestScope::from_parts(
            parameters.detection.capture_id.clone(),
            parameters.detection.display_filter.clone(),
            parameters.detection.time_range.clone(),
            parameters.detection.endpoint.clone(),
        );
        // The session scope is TCP, composed the same way the service names
        // it to the engine (§4.4).
        let filter = scope.engine_filter(Some("tcp"))?;
        let result = AnalysisResult::new(
            scope.scope(filter.as_deref(), records.scope.record_limit),
            report.processed,
            report.failed,
            report.termination,
        )
        .with_termination(accumulator.termination_for(report.termination));
        let analysis = accumulator.report(result);
        // Session throughput counts the TCP records the fold consumed
        // (SD-012 §15.2): the counter moves on what the membership rule let in.
        pcap_infrastructure::observability::metrics::record_stage(
            pcap_domain::StageKind::SessionReconstruction,
            report.processed.get(),
            0,
        );
        context.values.put(keys::SESSIONS, Arc::new(analysis));
        let handle = memory_handle(&context, keys::SESSIONS, ArtifactKind::SessionIndex);
        Ok(coverage_outcome(vec![handle], &records.result(), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionRequest;
    use crate::execution::artifacts::RunArtifacts;
    use crate::services::session::SessionAnalysis;
    use crate::support::record_between;
    use pcap_domain::{AnalysisScope, Endpoint};
    use tokio_util::sync::CancellationToken;

    fn tcp(number: u64) -> pcap_domain::PacketRecord {
        record_between(
            number,
            Endpoint::network("10.0.0.1", Some(1)),
            Endpoint::network("10.0.0.2", Some(2)),
            "frame:eth:ip:tcp",
            60,
            1_700_000_000_000_000 + i64::try_from(number).unwrap_or_default(),
        )
    }

    fn udp(number: u64) -> pcap_domain::PacketRecord {
        pcap_domain::PacketRecord {
            protocols: Some("frame:eth:ip:udp".into()),
            ..tcp(number)
        }
    }

    fn context(records: Vec<pcap_domain::PacketRecord>) -> (StageContext, Arc<RunArtifacts>) {
        let values = Arc::new(RunArtifacts::new());
        values.put(
            keys::RUN_PARAMETERS,
            Arc::new(RunParameters {
                detection: DetectionRequest::new("captures/a.pcap"),
                flow_top_n: 10,
                session_top_n: 10,
                file_format: None,
            }),
        );
        values.put(
            keys::RECORDS,
            Arc::new(RecordSet {
                records,
                report: crate::execution::scan::ScanReport {
                    termination: pcap_domain::TerminationReason::Exhausted,
                    processed: PacketCount(0),
                    failed: PacketCount(0),
                },
                scope: AnalysisScope::new("captures/a.pcap"),
                reading: crate::detection::service::Reading::default(),
            }),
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
    async fn the_tcp_subset_folds_and_udp_stays_out_of_the_session_counts() {
        let stage = SessionReconstructionStage::new(AggregateLimits::default());
        let (context, values) =
            context(vec![tcp(1), udp(2), tcp(3), udp(4), tcp(5), udp(6), tcp(7)]);
        let outcome = stage.execute(context).await.expect("sessions");
        assert_eq!(outcome.artifacts.len(), 1);
        let analysis = values
            .take::<SessionAnalysis>(keys::SESSIONS)
            .expect("filed");
        assert_eq!(analysis.sessions.len(), 1, "all TCP records are one pair");
        assert_eq!(
            analysis.result.records_processed,
            PacketCount(4),
            "only the TCP subset counts as processed"
        );
        assert_eq!(
            analysis.unattributed,
            PacketCount(0),
            "UDP is not a session miss"
        );
        assert_eq!(analysis.transport, None, "joined at run assembly");
    }

    #[tokio::test]
    async fn the_session_scope_is_named_tcp_in_the_result() {
        let stage = SessionReconstructionStage::new(AggregateLimits::default());
        let (context, values) = context(vec![tcp(1)]);
        let _ = stage.execute(context).await;
        let analysis = values
            .take::<SessionAnalysis>(keys::SESSIONS)
            .expect("filed");
        assert_eq!(analysis.result.scope.filter.as_deref(), Some("tcp"));
    }
}
