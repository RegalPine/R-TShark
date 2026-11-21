//! Observation stream ports: standardized records travel with their isolated
//! quality events (PCAP-SD-002 §9.3, §10).
//!
//! The five error classes of §9.3 split across two channels: a Process or
//! Stream error ends the whole stream with a trailing `Err`, exactly like the
//! record stream, while a Record, Mapping or Validation failure is quarantined
//! to the one record and reported as an [`ObservationEvent::Issue`] so the
//! records around it keep flowing. Error counts and packet positions are
//! always carried; nothing is skipped silently.
use crate::analyzer::PacketStreamQuery;
use crate::AnalysisError;
use futures::stream::BoxStream;
use pcap_domain::{PacketObservation, PacketQuality};
use tokio_util::sync::CancellationToken;

/// Which stage of the standardization pipeline quarantined the record (§9.3).
/// Process and stream failures never appear here; they end the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IssueKind {
    /// The engine's output line for this record could not be parsed.
    RecordParse,
    /// The parsed values could not be mapped onto observation fields.
    Mapping,
    /// The mapped observation failed a domain constraint (§9.1).
    Validation,
}

impl IssueKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecordParse => "record_parse",
            Self::Mapping => "mapping",
            Self::Validation => "validation",
        }
    }
}

/// One quarantined record: what stage failed, how bad the damage is, and
/// where it happened (§9.3 requires the position to be recorded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketIssue {
    /// Frame number when the record identified one; a parse failure before
    /// the first column may not know it.
    pub packet_number: Option<u64>,
    pub kind: IssueKind,
    pub quality: PacketQuality,
    pub detail: String,
}

/// One item of an observation stream: either a standardized record or a
/// quarantined failure. A partial record appears as both: the record itself
/// keeps travelling, the issue states what is missing (§9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservationEvent {
    Packet(Box<PacketObservation>),
    Issue(PacketIssue),
}

impl ObservationEvent {
    pub fn issue(
        packet_number: Option<u64>,
        kind: IssueKind,
        quality: PacketQuality,
        detail: impl Into<String>,
    ) -> Self {
        Self::Issue(PacketIssue {
            packet_number,
            kind,
            quality,
            detail: detail.into(),
        })
    }
}

pub trait PacketObservationAnalyzer: Send + Sync {
    /// Emits standardized observations as the engine produces them, under the
    /// same back pressure and cancellation semantics as the record stream.
    /// Single-record failures surface as [`ObservationEvent::Issue`] items;
    /// only engine-level problems end the stream with a trailing `Err`.
    fn observe_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> BoxStream<'_, Result<ObservationEvent, AnalysisError>>;
}

/// Collects a stream into records and issues, keeping both in emission order.
/// Use cases that need the whole result; streaming consumers drive the stream
/// directly.
pub async fn collect_observations<S>(
    mut stream: S,
) -> Result<(Vec<PacketObservation>, Vec<PacketIssue>), AnalysisError>
where
    S: futures::Stream<Item = Result<ObservationEvent, AnalysisError>> + Unpin,
{
    use futures::TryStreamExt;
    let mut packets = Vec::new();
    let mut issues = Vec::new();
    while let Some(event) = stream.try_next().await? {
        match event {
            ObservationEvent::Packet(observation) => packets.push(*observation),
            ObservationEvent::Issue(issue) => issues.push(issue),
        }
    }
    Ok((packets, issues))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{FrameObservation, PacketObservation};

    fn observation(number: u64) -> ObservationEvent {
        ObservationEvent::Packet(Box::new(PacketObservation {
            packet_number: number,
            timestamp: None,
            frame: FrameObservation {
                captured_length: 60,
                original_length: Some(60),
                interface_id: None,
            },
            link: None,
            network: None,
            transport: None,
            application: Vec::new(),
            raw_protocols: Vec::new(),
        }))
    }

    #[test]
    fn issue_kinds_are_stable_labels() {
        assert_eq!(IssueKind::RecordParse.as_str(), "record_parse");
        assert_eq!(IssueKind::Mapping.as_str(), "mapping");
        assert_eq!(IssueKind::Validation.as_str(), "validation");
    }

    #[test]
    fn a_quarantined_record_keeps_its_position_and_grade() {
        let issue = ObservationEvent::issue(
            Some(7),
            IssueKind::Validation,
            PacketQuality::Partial,
            "tcp header fields incomplete (3 missing)",
        );
        let ObservationEvent::Issue(quarantined) = issue else {
            panic!("constructed an issue")
        };
        assert_eq!(quarantined.packet_number, Some(7));
        assert_eq!(quarantined.kind, IssueKind::Validation);
        assert_eq!(quarantined.quality, PacketQuality::Partial);
    }

    #[test]
    fn collection_splits_records_and_issues_in_emission_order() {
        let events = vec![
            Ok(observation(1)),
            Ok(ObservationEvent::issue(
                Some(2),
                IssueKind::RecordParse,
                PacketQuality::Malformed,
                "not utf-8",
            )),
            Ok(observation(3)),
        ];
        let stream = futures::stream::iter(events);
        let (packets, issues) =
            futures::executor::block_on(collect_observations(std::pin::pin!(stream)))
                .expect("no trailing error");
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[1].packet_number, 3);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, IssueKind::RecordParse);
    }

    #[test]
    fn a_stream_level_failure_still_ends_the_collection() {
        let events = vec![Ok(observation(1)), Err(AnalysisError::Timeout)];
        let stream = futures::stream::iter(events);
        let error = futures::executor::block_on(collect_observations(std::pin::pin!(stream)))
            .expect_err("engine-level errors are not quarantined");
        assert!(matches!(error, AnalysisError::Timeout));
    }
}
