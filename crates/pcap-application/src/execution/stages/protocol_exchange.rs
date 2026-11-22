//! STG-005: protocol exchange correlation (PCAP-SD-008 §6.1 STG-005,
//! PCAP-PLAN-001 A5.1).
//!
//! Folds the buffered observation decode into DNS, TLS and HTTP exchange
//! records — the same state machines `analyse_exchanges` runs, fed from the
//! artifact instead of a second engine call. When the deployment wired no
//! observation adapter there is nothing to correlate, and the stage files no
//! artifact at all: a consumer that finds the key absent knows the analysis
//! never looked, which is a different statement from an empty capture
//! (§18.2's none-versus-empty distinction).
use crate::execution::artifacts::{find, keys};
use crate::execution::exchange::{analyse_exchanges, ExchangeConfig};
use crate::execution::stages::{memory_handle, run_parameters_input};
use pcap_domain::{ArtifactKind, StageKind};
use pcap_ports::{
    AnalysisError, AnalysisStage, ArtifactInput, StageContext, StageDescriptor, StageOutcome,
};
use std::sync::Arc;

/// Folds the buffered observations into correlated protocol exchanges.
pub struct ProtocolExchangeStage {
    config: ExchangeConfig,
}

impl ProtocolExchangeStage {
    pub fn new(config: ExchangeConfig) -> Self {
        Self { config }
    }
}

#[async_trait::async_trait]
impl AnalysisStage for ProtocolExchangeStage {
    fn descriptor(&self) -> StageDescriptor {
        StageDescriptor::new(StageKind::ProtocolExchange)
    }

    fn produces(&self) -> Vec<ArtifactKind> {
        vec![ArtifactKind::ProtocolExchangeIndex]
    }

    fn inputs(&self) -> Vec<ArtifactInput> {
        vec![
            ArtifactInput {
                key: keys::OBSERVATIONS.to_owned(),
                kind: ArtifactKind::PacketObservationStream,
                producer: StageKind::PacketAnalysis,
                required: false,
            },
            run_parameters_input(),
        ]
    }

    async fn execute(&self, context: StageContext) -> Result<StageOutcome, AnalysisError> {
        let observations = match find::<crate::execution::stages::packet_analysis::ObservationSet>(
            context.values.as_ref(),
            keys::OBSERVATIONS,
        ) {
            Some(observations) => observations,
            None => {
                return Ok(StageOutcome::partial(
                    Vec::new(),
                    "no observation decode exists for this run, so no protocol exchange could be correlated",
                ));
            }
        };
        let outcome = analyse_exchanges(observations.stream(), &self.config).await;
        context.values.put(keys::EXCHANGES, Arc::new(outcome));
        let handle = memory_handle(
            &context,
            keys::EXCHANGES,
            ArtifactKind::ProtocolExchangeIndex,
        );
        Ok(StageOutcome::completed(vec![handle]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::artifacts::RunArtifacts;
    use crate::execution::exchange::ExchangeAnalysisOutcome;
    use crate::execution::stages::packet_analysis::ObservationSet;
    use tokio_util::sync::CancellationToken;

    fn context() -> (StageContext, Arc<RunArtifacts>) {
        let values = Arc::new(RunArtifacts::new());
        let context = StageContext::new(
            "task-0001",
            pcap_domain::AnalysisScope::new("captures/a.pcap"),
            CancellationToken::new(),
        )
        .with_values(values.clone());
        (context, values)
    }

    #[tokio::test]
    async fn without_an_observation_decode_no_exchange_artifact_exists() {
        let stage = ProtocolExchangeStage::new(ExchangeConfig::default());
        let (context, values) = context();
        let outcome = stage.execute(context).await.expect("the stated gap");
        assert!(outcome.is_partial());
        assert!(outcome.artifacts.is_empty(), "absent, not empty");
        assert!(
            values
                .find::<ExchangeAnalysisOutcome>(keys::EXCHANGES)
                .is_none(),
            "no artifact is filed for a missing decode"
        );
        let note = outcome.note.expect("the gap is stated");
        assert!(note.contains("no observation decode"), "{note}");
    }

    #[tokio::test]
    async fn an_empty_decode_still_files_an_empty_exchange_index() {
        let stage = ProtocolExchangeStage::new(ExchangeConfig::default());
        let (context, values) = context();
        values.put(
            keys::OBSERVATIONS,
            Arc::new(ObservationSet { events: Vec::new() }),
        );
        let outcome = stage.execute(context).await.expect("an empty index");
        assert!(!outcome.is_partial(), "empty is a measured fact, not a gap");
        let exchanges = values
            .take::<ExchangeAnalysisOutcome>(keys::EXCHANGES)
            .expect("filed");
        assert!(exchanges.dns.is_empty() && exchanges.tls.is_empty() && exchanges.http.is_empty());
    }
}
