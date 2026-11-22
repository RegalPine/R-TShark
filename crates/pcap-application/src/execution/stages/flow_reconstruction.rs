//! STG-003: flow reconstruction (PCAP-SD-008 §6.1 STG-003, PCAP-PLAN-001 A5.1).
//!
//! Folds the one reading into bidirectional flows and, when the observation
//! decode exists, the transport behaviour facts beside them — the same fold
//! `FlowService` performs, fed from the buffered artifact instead of a second
//! engine call (§10.2: one producer per kind). The flow list's own tracking
//! cap keeps the memory bounded exactly as before; past the cap the traffic
//! still counts, and the termination that states it comes out of the same
//! domain rule.
use crate::execution::artifacts::{find, keys, take, RunParameters};
use crate::execution::stages::{coverage_outcome, memory_handle, run_parameters_input};
use crate::execution::transport::{analyse_transport, TransportAnalysisConfig};
use crate::services::flow::FlowAccumulator;
use crate::services::AggregateLimits;
use pcap_domain::{ArtifactKind, StageKind, UdpSessionPolicy};
use pcap_infrastructure::flow_registry::FlowRegistryLimits;
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Folds the buffered records into ranked flows with their behaviour facts.
pub struct FlowReconstructionStage {
    limits: AggregateLimits,
}

impl FlowReconstructionStage {
    pub fn new(limits: AggregateLimits) -> Self {
        Self { limits }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for FlowReconstructionStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::FlowReconstruction)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::FlowIndex]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::RECORDS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: true,
            },
            ArtifactInput {
                // The transport facts ride the observation decode; without it
                // the flow index is complete for the record fold and the
                // behaviour chapters state the gap (§18.2).
                key: keys::OBSERVATIONS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: false,
            },
            run_parameters_input(),
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let records = take::<crate::execution::stages::packet_analysis::RecordSet>(
            context.values.as_ref(),
            keys::RECORDS,
        )?;
        let parameters = take::<RunParameters>(context.values.as_ref(), keys::RUN_PARAMETERS)?;
        let mut accumulator =
            FlowAccumulator::new(self.limits.max_tracked_flows, parameters.flow_top_n);
        for record in &records.records {
            accumulator.observe(record);
        }
        // Flow throughput counts the records the fold consumed (SD-012 §15.2).
        pcap_infrastructure::observability::metrics::record_stage(
            pcap_domain::StageKind::FlowReconstruction,
            records.records.len() as u64,
            0,
        );
        let transport = match find::<crate::execution::stages::packet_analysis::ObservationSet>(
            context.values.as_ref(),
            keys::OBSERVATIONS,
        ) {
            Some(observations) => Some(
                analyse_transport(
                    observations.stream(),
                    // The transport fold tracks what the record fold tracks
                    // (A5.8, DR-022): one budget names the flow cap both keep,
                    // instead of the adapter's wider default.
                    TransportAnalysisConfig {
                        flow_limits: FlowRegistryLimits {
                            max_flows: self.limits.max_tracked_flows,
                            max_retained_reports: self.limits.max_tracked_flows,
                            ..Default::default()
                        },
                        udp_policy: UdpSessionPolicy::default(),
                    },
                )
                .await,
            ),
            None => None,
        };
        let result = records
            .result()
            .with_termination(accumulator.termination_for(records.report.termination));
        let mut analysis = accumulator.report(result);
        analysis.transport = transport;
        // The aggregate's own termination carries the cap: a tracked cap makes
        // the flow list partial whatever the record pass measured (§14).
        let coverage = analysis.result.clone();
        context.values.put(keys::FLOWS, Arc::new(analysis));
        let handle = memory_handle(&context, keys::FLOWS, ArtifactKind::FlowIndex);
        Ok(coverage_outcome(vec![handle], &coverage, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionRequest;
    use crate::execution::artifacts::RunArtifacts;
    use crate::execution::stages::packet_analysis::{ObservationSet, RecordSet};
    use crate::services::flow::FlowAnalysis;
    use crate::support::record_between;
    use pcap_domain::{
        flags, AnalysisScope, ByteCount, Endpoint, FrameObservation, NetworkObservation,
        PacketCount, PacketObservation, PacketTimestamp, TcpObservation, TransportObservation,
    };
    use pcap_ports::ObservationEvent;
    use tokio_util::sync::CancellationToken;

    /// One record of the test conversation: the client side speaks from the
    /// same ephemeral port every time and the service side answers from the
    /// listening port, in both directions — exactly the pair a real session
    /// folds on (so the two records of a pair canonicalize to one key).
    fn tcp(number: u64, source: &str, destination: &str, bytes: u64) -> pcap_domain::PacketRecord {
        let (source_port, destination_port) = if source <= destination {
            (1234, 443)
        } else {
            (443, 1234)
        };
        record_between(
            number,
            Endpoint::network(source, Some(source_port)),
            Endpoint::network(destination, Some(destination_port)),
            "frame:eth:ip:tcp",
            bytes,
            1_700_000_000_000_000 + i64::try_from(number).unwrap_or_default(),
        )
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
                    processed: PacketCount(2),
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
    async fn the_buffered_reading_folds_into_one_bidirectional_flow() {
        let stage = FlowReconstructionStage::new(AggregateLimits::default());
        let (context, values) = context(vec![
            tcp(1, "10.0.0.1", "10.0.0.2", 100),
            tcp(2, "10.0.0.2", "10.0.0.1", 25),
        ]);
        let outcome = stage.execute(context).await.expect("flows");
        assert_eq!(outcome.artifacts.len(), 1);
        let flows = values.take::<FlowAnalysis>(keys::FLOWS).expect("filed");
        assert_eq!(flows.flows.len(), 1, "the pair is one flow");
        assert_eq!(flows.flows[0].aggregate().bytes, ByteCount(125));
        assert_eq!(flows.transport, None, "no observation decode, no facts");
        assert_eq!(flows.result.records_processed, PacketCount(2));
    }

    #[tokio::test]
    async fn a_tracking_cap_says_output_limit_not_exhausted() {
        let records: Vec<pcap_domain::PacketRecord> = (1..=5)
            .map(|index| tcp(index, &format!("10.0.0.{index}"), "10.0.0.99", 10))
            .collect();
        let stage = FlowReconstructionStage::new(AggregateLimits {
            max_tracked_flows: 2,
            max_top_flows: 2,
            ..AggregateLimits::default()
        });
        let (context, values) = context(records);
        let outcome = stage.execute(context).await.expect("flows");
        assert!(outcome.is_partial(), "a capped list is a stated gap");
        let flows = values.take::<FlowAnalysis>(keys::FLOWS).expect("filed");
        assert_eq!(flows.tracked_flows, 2);
        assert_eq!(
            flows.result.termination_reason,
            pcap_domain::TerminationReason::OutputLimit
        );
    }

    #[tokio::test]
    async fn the_transport_fold_tracks_what_the_budget_tracks() {
        // A5.8 (DR-022): the transport fold and the record fold track the
        // same flow cap — the budget's, not the adapter's wider default —
        // so a capped deployment degrades once, not twice.
        let stage = FlowReconstructionStage::new(AggregateLimits {
            max_tracked_flows: 1,
            ..AggregateLimits::default()
        });
        let (context, values) = context(vec![tcp(1, "10.0.0.1", "10.0.0.2", 100)]);
        values.put(
            keys::OBSERVATIONS,
            Arc::new(ObservationSet {
                events: vec![
                    observation(1, "10.0.0.1", 1234, "10.0.0.2", 443),
                    observation(2, "10.0.0.3", 1234, "10.0.0.2", 443),
                ],
            }),
        );
        let outcome = stage.execute(context).await.expect("flows");
        assert_eq!(outcome.artifacts.len(), 1);
        let flows = values.take::<FlowAnalysis>(keys::FLOWS).expect("filed");
        let transport = flows.transport.as_ref().expect("the decode rode the stage");
        assert_eq!(
            transport.flows.flows.len(),
            1,
            "the budget cap holds the transport fold"
        );
        assert_eq!(
            transport.flows.evictions + transport.flows.refused_flows,
            1,
            "the second flow never stayed past the cap"
        );
    }

    /// One observation of the test conversation, in the decode the transport
    /// fold reads — the same shape the engine's observation decode emits.
    fn observation(
        number: u64,
        source: &str,
        sport: u16,
        destination: &str,
        dport: u16,
    ) -> Result<ObservationEvent, AnalysisError> {
        Ok(ObservationEvent::Packet(Box::new(PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds: 0,
                nanoseconds: number as u32 * 1_000,
            }),
            frame: FrameObservation {
                captured_length: 100,
                original_length: Some(100),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: source.parse().expect("a literal address"),
                destination: destination.parse().expect("a literal address"),
                protocol_number: Some(6),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: sport,
                destination_port: dport,
                sequence_number: Some(1),
                acknowledgement_number: Some(1),
                flags: Some(flags::SYN),
                window_size: Some(64_000),
                payload_length: Some(50),
            })),
            application: Vec::new(),
            raw_protocols: vec!["frame".into(), "ip".into(), "tcp".into()],
        })))
    }
}
