//! Reading back the evidence a conclusion cited (PCAP-SD-011 §3, §10; PCAP-REQ-003 §4.4).
//!
//! A detection run states its conclusions in terms of frames: every anomaly
//! cites evidence ids, and every id resolves to one frame of one capture. This
//! service answers the reverse question — given an id, what was cited, does it
//! still resolve, and which conclusions rest on it.
//!
//! Two rules shape it. First, evidence is a *reference*, never a copy of the
//! capture (§2.3), so a read that wants the frame's decoded content asks the
//! engine for it again, on demand, and says so when no engine path is wired.
//! Second, a reference that cannot be checked is reported as unverifiable
//! rather than vouched for (§3.4): the answer always carries the resolution
//! the repository reached, never a stronger claim than the context supports.
use crate::detection::DetectionOutcome;
use crate::detection::EvidenceLocator;
use pcap_domain::{
    AnomalyFinding, Evidence, EvidenceId, EvidenceRef, EvidenceSourceRef, EvidenceType, FindingId,
    PacketDetail, PacketReference, ProtocolLayer, RuleId,
};
use pcap_ports::{
    AnalysisError, EvidenceContext, EvidenceRepository, PacketDetailAnalyzer, SourceResolution,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

/// Conclusions one piece of evidence is ever reported as supporting. Beyond the
/// bound the run says it stopped rather than listing an unbounded set.
pub const MAX_RELATED_CONCLUSIONS: usize = 64;

/// What the detection run recorded about one evidence id, kept beside the
/// repository so a citation can be traced back without re-running anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceProvenance {
    /// The capture the frame belongs to, as the run saw it.
    pub capture_id: String,
    /// The task that produced the citation, when the deployment has one.
    pub task_id: Option<String>,
    /// The rules whose findings cited this frame, in first-citation order.
    pub rule_ids: Vec<RuleId>,
    /// The rule set version that judged, so a re-read knows which judgement it
    /// was resting on (§19.2).
    pub rule_set_version: String,
}

/// One conclusion that cites a piece of evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedConclusion {
    /// The anomaly's number, so a client can ask for it by name.
    pub anomaly_id: u64,
    pub anomaly_type: pcap_domain::AnomalyType,
    pub severity: pcap_domain::Severity,
    /// Which of that anomaly's findings cited this very frame.
    pub finding_ids: Vec<FindingId>,
    pub rule_ids: Vec<RuleId>,
}

/// The whole answer to one `evidence_get`.
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceAnswer {
    pub evidence: Evidence,
    /// Whether the reference still names an object in the context it claims.
    pub traceability: SourceResolution,
    /// The frame locator, when the evidence names one.
    pub packet_reference: Option<PacketReference>,
    /// Re-read decode tree, present only when the caller asked and a detail
    /// port is wired.
    pub detail: Option<PacketDetail>,
    /// Leaf fields of that tree, dotted-path to value, in engine order.
    pub protocol_fields: Vec<(String, String)>,
    pub related: Vec<RelatedConclusion>,
    pub provenance: Option<EvidenceProvenance>,
    /// Statements about what this read could not do, so an absent section is
    /// never read as an empty one.
    pub limitations: Vec<String>,
}

/// The read side of the evidence model, and the write side a detection run
/// hands its citations to.
pub struct EvidenceService {
    repository: Arc<dyn EvidenceRepository>,
    details: Option<Arc<dyn PacketDetailAnalyzer>>,
    /// Evidence id → what the runs concluded from it. Bounded per id, and only
    /// ever grown by a finished run, so a read never sees a partial group.
    conclusions: Mutex<BTreeMap<EvidenceId, JournalEntry>>,
}

#[derive(Clone)]
struct JournalEntry {
    provenance: EvidenceProvenance,
    related: Vec<RelatedConclusion>,
}

impl EvidenceService {
    pub fn new(repository: Arc<dyn EvidenceRepository>) -> Self {
        Self {
            repository,
            details: None,
            conclusions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Wires the single-frame detail port used by `include_packet_details`.
    /// Without it a read states the omission instead of returning a blank tree.
    #[must_use]
    pub fn with_detail_port(mut self, details: Arc<dyn PacketDetailAnalyzer>) -> Self {
        self.details = Some(details);
        self
    }

    /// How many pieces of evidence are held.
    pub fn recorded(&self) -> usize {
        self.repository.len()
    }

    /// Stores one finished run's citations so they can be read back by id.
    ///
    /// The run numbers its evidence in first-citation order, so recording after
    /// it returns keeps that order intact; a second run over the same capture
    /// refreshes the journal rather than duplicating the reference.
    pub fn record_run(&self, outcome: &DetectionOutcome, task_id: Option<&str>) -> usize {
        let issued = index_references(&outcome.citations);
        // Which findings cite which issued evidence, walked once in run order so
        // a citation's rule list is the order the findings made it, not a set.
        let mut cited_by: BTreeMap<EvidenceId, Vec<&AnomalyFinding>> = BTreeMap::new();
        for finding in &outcome.findings {
            for reference in &finding.evidence {
                let Some(id) = issued.get(&reference_key(reference)).cloned() else {
                    continue;
                };
                let group = cited_by.entry(id).or_default();
                if !group
                    .iter()
                    .any(|held| held.finding_id == finding.finding_id)
                {
                    group.push(finding);
                }
            }
        }
        let mut stored = 0usize;
        let mut journal: BTreeMap<EvidenceId, JournalEntry> = BTreeMap::new();
        for citation in &outcome.citations {
            let evidence = Evidence::new(
                citation.evidence_id.clone(),
                citation.reference.capture_id(),
                EvidenceType::PacketReference,
                citation.reference.source_ref(),
                describe(&citation.reference),
            );
            let evidence = match task_id {
                Some(task) => evidence.task(task),
                None => evidence,
            };
            // A conflict means an identical id was already recorded, which is
            // the same frame under the same number: keep the first, count none.
            if self.repository.record(evidence).is_ok() {
                stored += 1;
            }
            let empty: Vec<&AnomalyFinding> = Vec::new();
            let cited = cited_by.get(&citation.evidence_id).unwrap_or(&empty);
            let mut rule_ids: Vec<RuleId> = Vec::new();
            for finding in cited {
                if !rule_ids.contains(&finding.rule_id) {
                    rule_ids.push(finding.rule_id.clone());
                }
            }
            let mut related: Vec<RelatedConclusion> = Vec::new();
            for anomaly in &outcome.anomalies {
                if related.len() == MAX_RELATED_CONCLUSIONS {
                    break;
                }
                if !anomaly.evidence.contains(&citation.evidence_id) {
                    continue;
                }
                let mut finding_ids: Vec<FindingId> = Vec::new();
                let mut rules: Vec<RuleId> = Vec::new();
                for finding in cited {
                    if !anomaly.findings.contains(&finding.finding_id) {
                        continue;
                    }
                    finding_ids.push(finding.finding_id);
                    if !rules.contains(&finding.rule_id) {
                        rules.push(finding.rule_id.clone());
                    }
                }
                related.push(RelatedConclusion {
                    anomaly_id: anomaly.anomaly_id.get(),
                    anomaly_type: anomaly.anomaly_type,
                    severity: anomaly.severity,
                    finding_ids,
                    rule_ids: rules,
                });
            }
            journal.insert(
                citation.evidence_id.clone(),
                JournalEntry {
                    provenance: EvidenceProvenance {
                        capture_id: citation.reference.capture_id().to_owned(),
                        task_id: task_id.map(str::to_owned),
                        rule_ids,
                        rule_set_version: outcome.summary.rule_set_version.clone(),
                    },
                    related,
                },
            );
        }
        if let Ok(mut held) = self.conclusions.lock() {
            for (id, entry) in journal {
                held.insert(id, entry);
            }
        }
        stored
    }

    /// Reads one evidence back, expanding the sections the caller asked for.
    pub async fn read(
        &self,
        request: &pcap_contracts::EvidenceRequest,
        cancel: CancellationToken,
    ) -> Result<EvidenceAnswer, AnalysisError> {
        let id = EvidenceId::new(request.evidence_id.as_str())
            .map_err(|_| AnalysisError::InvalidArgument(request.evidence_id.clone()))?;
        let evidence = self.repository.find(&id).ok_or_else(|| {
            AnalysisError::InvalidArgument(format!(
                "evidence {id} was not recorded by any analysis of this deployment"
            ))
        })?;
        let mut context = EvidenceContext::new(evidence.capture_id.clone());
        if let Some(task) = evidence.task_id.clone() {
            context = context.with_task(task);
        }
        let traceability = self.repository.resolve(&context, &evidence.source_ref);
        let packet_reference = reference_of(&evidence.source_ref);
        let entry = self
            .conclusions
            .lock()
            .ok()
            .and_then(|held| held.get(&id).cloned());
        let mut limitations = Vec::new();
        let mut detail = None;
        let mut protocol_fields = Vec::new();
        let wants_content = request.include_packet_details || request.include_protocol_fields;
        if wants_content {
            match (&self.details, &packet_reference) {
                (Some(port), Some(reference)) => {
                    let source = pcap_domain::CaptureSource::new(reference.capture_id.clone());
                    let read = port
                        .detail(&source, reference.packet_number, cancel)
                        .await?;
                    let completeness = read.completeness;
                    if request.include_protocol_fields {
                        protocol_fields = flatten(&read.layers);
                    }
                    if request.include_packet_details {
                        detail = Some(read);
                    }
                    if completeness != pcap_domain::Completeness::Complete {
                        limitations.push(format!(
                            "the re-read frame is {completeness}, so its tree may be shorter than the capture's"
                        ));
                    }
                }
                (None, _) => limitations.push(
                    "packet details were requested but no detail port is wired, so nothing was re-read"
                        .to_owned(),
                ),
                (_, None) => limitations.push(
                    "this evidence does not name a single frame, so no packet detail was re-read"
                        .to_owned(),
                ),
            }
        }
        if request.include_related_events && entry.is_none() {
            limitations.push(
                "no detection run of this deployment cited this evidence, so its conclusions are unknown"
                    .to_owned(),
            );
        }
        if traceability.is_unverifiable() {
            // §3.4: a reference that cannot be checked is recorded, not vouched
            // for, and the read has to say which of the two it is.
            limitations.push(format!(
                "the recorded reference could not be checked: {}",
                resolution_detail(&traceability)
            ));
        }
        let related = entry
            .as_ref()
            .filter(|_| request.include_related_events)
            .map(|held| held.related.clone())
            .unwrap_or_default();
        Ok(EvidenceAnswer {
            provenance: entry.map(|held| held.provenance),
            evidence,
            traceability,
            packet_reference,
            detail,
            protocol_fields,
            related,
            limitations,
        })
    }
}

/// Why a resolution came out the way it did, as the store stated it.
fn resolution_detail(resolution: &SourceResolution) -> &str {
    match resolution {
        SourceResolution::Resolves => "the reference resolves",
        SourceResolution::Invalid(reason) | SourceResolution::Unverifiable(reason) => reason,
    }
}

/// The locator an evidence id was issued for, the same triple the aggregation
/// keyed its numbering on, so the two cannot disagree about what is one frame.
fn reference_key(reference: &EvidenceRef) -> EvidenceLocator {
    (
        reference.capture_id().to_owned(),
        reference.packet_number(),
        reference.frame_range(),
    )
}

/// Maps every cited frame of a run onto the evidence id the aggregation issued
/// for it, so a finding's raw `EvidenceRef` can be read back as a citation.
fn index_references(
    citations: &[crate::detection::aggregation::EvidenceCitation],
) -> HashMap<EvidenceLocator, EvidenceId> {
    // Only the issued ids are indexed: a frame no anomaly ended up reporting has
    // no citation a client could ask for, and inventing one would number it out
    // of thin air (§19.2's replayability).
    citations
        .iter()
        .map(|citation| {
            (
                reference_key(&citation.reference),
                citation.evidence_id.clone(),
            )
        })
        .collect()
}

/// The frame a source reference names, `None` for any other kind of object.
fn reference_of(source: &EvidenceSourceRef) -> Option<PacketReference> {
    match source {
        EvidenceSourceRef::Packet {
            capture_id,
            packet_number,
        } => PacketReference::new(capture_id.clone(), *packet_number).ok(),
        _ => None,
    }
}

/// How a stored reference is described when it is read back.
fn describe(reference: &EvidenceRef) -> String {
    match reference.frame_range() {
        Some((first, last)) => format!(
            "frames {first}-{last} of {} support this conclusion",
            reference.capture_id()
        ),
        None => format!(
            "frame {} of {} supports this conclusion",
            reference.packet_number(),
            reference.capture_id()
        ),
    }
}

/// The leaf fields of a decoded tree, in the engine's own order.
fn flatten(layers: &[ProtocolLayer]) -> Vec<(String, String)> {
    fn walk(prefix: &str, layer: &ProtocolLayer, out: &mut Vec<(String, String)>) {
        for field in &layer.fields {
            out.push((format!("{prefix}.{}", field.name), field.value.clone()));
        }
        for child in &layer.children {
            walk(&format!("{prefix}.{}", child.name), child, out);
        }
    }
    let mut out = Vec::new();
    for layer in layers {
        walk(layer.name.as_str(), layer, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::EvidenceQuality;
    use pcap_infrastructure::MemoryEvidenceRepository;

    fn repository() -> Arc<dyn EvidenceRepository> {
        Arc::new(pcap_infrastructure::MemoryEvidenceRepository::new())
    }

    fn service() -> EvidenceService {
        EvidenceService::new(repository())
    }

    fn evidence(id: &str, frame: u64) -> Evidence {
        Evidence::new(
            EvidenceId::new(id).expect("valid id"),
            "a.pcap",
            EvidenceType::PacketReference,
            EvidenceSourceRef::Packet {
                capture_id: "a.pcap".into(),
                packet_number: frame,
            },
            "one frame",
        )
    }

    fn request(id: &str) -> pcap_contracts::EvidenceRequest {
        pcap_contracts::EvidenceRequest::new(id)
    }

    #[tokio::test]
    async fn a_recorded_reference_is_read_back_with_its_locator() {
        let service = service();
        service
            .repository
            .record(evidence("evd-00001", 7).quality(EvidenceQuality::Complete))
            .expect("stored");
        let answer = service
            .read(&request("evd-00001"), CancellationToken::new())
            .await
            .expect("read");
        assert_eq!(answer.evidence.capture_id, "a.pcap");
        assert_eq!(
            answer
                .packet_reference
                .as_ref()
                .map(|reference| reference.packet_number),
            Some(7)
        );
        assert!(
            answer.traceability.is_unverifiable(),
            "no frame count is known, so the read must not vouch for the reference: {:?}",
            answer.traceability
        );
        assert!(answer
            .limitations
            .iter()
            .any(|line| line.contains("could not be checked")));
        assert!(answer.detail.is_none(), "nothing was asked for");
        assert!(answer.related.is_empty());
        assert!(answer.provenance.is_none(), "no run cited it");
    }

    #[tokio::test]
    async fn an_unrecorded_id_is_refused_rather_than_answered_empty() {
        let service = service();
        let outcome = service
            .read(&request("evd-99999"), CancellationToken::new())
            .await;
        assert!(
            matches!(outcome, Err(AnalysisError::InvalidArgument(_))),
            "a missing citation is the caller's mistake, not a blank answer"
        );
    }

    #[tokio::test]
    async fn a_malformed_id_is_refused_before_the_store_is_read() {
        let service = service();
        assert!(matches!(
            service.read(&request("  "), CancellationToken::new()).await,
            Err(AnalysisError::InvalidArgument(id)) if id == "  "
        ));
    }

    #[tokio::test]
    async fn asking_for_details_without_a_port_is_stated_not_blanked() {
        let service = service();
        service
            .repository
            .record(evidence("evd-00001", 7))
            .expect("stored");
        let answer = service
            .read(
                &request("evd-00001").with_packet_details(true),
                CancellationToken::new(),
            )
            .await
            .expect("read");
        assert!(answer.detail.is_none());
        assert!(answer
            .limitations
            .iter()
            .any(|line| line.contains("no detail port")));
    }

    #[test]
    fn a_reference_beyond_the_recorded_bounds_is_never_vouched_for() {
        // The repository checks a packet reference against the frame count the
        // context carries; past the end is invalid, and an unknown count is
        // unverifiable rather than assumed fine (§3.4).
        assert!(matches!(
            MemoryEvidenceRepository::new().resolve(
                &EvidenceContext::new("a.pcap").with_packet_count(3),
                &EvidenceSourceRef::Packet {
                    capture_id: "a.pcap".into(),
                    packet_number: 9,
                }
            ),
            SourceResolution::Invalid(reason) if reason.contains("past the end")
        ));
        assert!(MemoryEvidenceRepository::new()
            .resolve(
                &EvidenceContext::new("a.pcap"),
                &EvidenceSourceRef::Packet {
                    capture_id: "a.pcap".into(),
                    packet_number: 9,
                }
            )
            .is_unverifiable());
        assert!(MemoryEvidenceRepository::new()
            .resolve(
                &EvidenceContext::new("a.pcap").with_packet_count(9),
                &EvidenceSourceRef::Packet {
                    capture_id: "a.pcap".into(),
                    packet_number: 9,
                }
            )
            .is_established());
    }
}
