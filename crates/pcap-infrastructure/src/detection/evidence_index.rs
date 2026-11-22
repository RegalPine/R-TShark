//! The in-memory evidence repository of PCAP-SD-011 §5, §10.3. It stores
//! *references* — a typed source locator, its quality and how it was derived —
//! and never the bytes those references point at (§2.3). Reading a cited frame
//! stays the on-demand job of the packet-detail port the MCP layer already
//! uses, so holding a thousand citations costs a thousand small records rather
//! than a copy of the capture.
//!
//! Two rules of the specification shape the implementation. §3.3: a reference
//! is only meaningful inside its capture or task context, so the store can be
//! bound to one capture and refuses citations from another. §3.4: invalid
//! evidence may exist but may never support a conclusion, so an inadmissible
//! record is rejected by default and only kept by a store explicitly opened
//! for the audit trail.
use pcap_domain::{Evidence, EvidenceId, EvidenceSourceRef, EvidenceType};
use pcap_ports::{EvidenceContext, EvidenceRepository, EvidenceStoreError, SourceResolution};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

/// The canonical identity of a source reference: the kind of object and its
/// own id. Two references that render alike cite the same object, so a
/// citation can be found back without the caller knowing how it was stored.
fn source_key(source: &EvidenceSourceRef) -> String {
    format!("{}|{}", source.source_type(), source.referenced_id())
}

/// The stored records, behind the lock the `&self` trait methods need.
#[derive(Debug, Default)]
struct Records {
    entries: Vec<Evidence>,
    positions: HashMap<EvidenceId, usize>,
    by_task: HashMap<String, Vec<usize>>,
    by_source: HashMap<String, Vec<usize>>,
}

impl Records {
    fn push(&mut self, evidence: Evidence) {
        let position = self.entries.len();
        self.positions
            .insert(evidence.evidence_id.clone(), position);
        if let Some(task_id) = evidence.task_id.as_ref() {
            self.by_task
                .entry(task_id.clone())
                .or_default()
                .push(position);
        }
        self.by_source
            .entry(source_key(&evidence.source_ref))
            .or_default()
            .push(position);
        self.entries.push(evidence);
    }

    fn at(&self, position: usize) -> Option<&Evidence> {
        self.entries.get(position)
    }
}

/// Holds evidence references, optionally bound to one capture.
#[derive(Debug)]
pub struct MemoryEvidenceRepository {
    bound_capture: Option<String>,
    keep_invalid: bool,
    records: Mutex<Records>,
}

impl Default for MemoryEvidenceRepository {
    fn default() -> Self {
        Self {
            bound_capture: None,
            keep_invalid: false,
            records: Mutex::new(Records::default()),
        }
    }
}

impl MemoryEvidenceRepository {
    /// A store that accepts any capture it is cited by.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store bound to one capture: an evidence citing another capture is
    /// rejected rather than silently mixed into this analysis' citations
    /// (PCAP-SD-011 §3.3).
    pub fn for_capture(capture_id: impl Into<String>) -> Self {
        Self {
            bound_capture: Some(capture_id.into()),
            ..Self::default()
        }
    }

    /// A store that also keeps invalid evidence for the audit trail. Recording
    /// it stays separate from using it: `find` hands it back with its quality,
    /// and `Evidence::is_admissible` keeps the conclusion layer honest (§3.4).
    pub fn keeping_invalid(mut self) -> Self {
        self.keep_invalid = true;
        self
    }

    /// Every record, in the order it was stored.
    pub fn records(&self) -> Vec<Evidence> {
        self.lock().entries.clone()
    }

    /// The capture this store is bound to, when it is.
    pub fn bound_capture(&self) -> Option<&str> {
        self.bound_capture.as_deref()
    }

    /// Drops every record. A new analysis starts from an empty citation set so
    /// a stale evidence id can never resolve against a previous run (§9.4).
    pub fn clear(&self) {
        let mut records = self.lock();
        *records = Records::default();
    }

    /// A poisoned lock means another thread died mid-write; the records are
    /// still a `Vec` plus maps that only ever grow consistently, so reading
    /// them is safer than aborting an analysis over a panic elsewhere.
    fn lock(&self) -> MutexGuard<'_, Records> {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl EvidenceRepository for MemoryEvidenceRepository {
    fn record(&self, evidence: Evidence) -> Result<(), EvidenceStoreError> {
        if let Some(capture) = self.bound_capture.as_deref() {
            if evidence.capture_id != capture {
                return Err(EvidenceStoreError::ForeignCapture {
                    stated: evidence.capture_id,
                    context: capture.to_string(),
                });
            }
        }
        if !self.keep_invalid && !evidence.is_admissible() {
            return Err(EvidenceStoreError::Inadmissible(evidence.evidence_id));
        }
        let mut records = self.lock();
        if let Some(&position) = records.positions.get(&evidence.evidence_id) {
            let existing = &records.entries[position];
            if existing != &evidence {
                // Overwriting a cited evidence would silently rewrite what a
                // report already points at (§3.1 id stability).
                return Err(EvidenceStoreError::ConflictingId(evidence.evidence_id));
            }
            return Ok(());
        }
        records.push(evidence);
        Ok(())
    }

    fn find(&self, evidence_id: &EvidenceId) -> Option<Evidence> {
        let records = self.lock();
        let &position = records.positions.get(evidence_id)?;
        records.at(position).cloned()
    }

    fn ids_of_task(&self, task_id: &str) -> Vec<EvidenceId> {
        let records = self.lock();
        records
            .by_task
            .get(task_id)
            .map(|positions| {
                positions
                    .iter()
                    .filter_map(|&position| records.at(position))
                    .map(|evidence| evidence.evidence_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn find_by_source(&self, source: &EvidenceSourceRef) -> Vec<Evidence> {
        let records = self.lock();
        records
            .by_source
            .get(&source_key(source))
            .map(|positions| {
                positions
                    .iter()
                    .filter_map(|&position| records.at(position))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn resolve(&self, context: &EvidenceContext, source: &EvidenceSourceRef) -> SourceResolution {
        match source {
            EvidenceSourceRef::Packet {
                capture_id,
                packet_number,
            } => {
                if capture_id != &context.capture_id {
                    return SourceResolution::Invalid(format!(
                        "frame {packet_number} is cited from {capture_id}, this analysis reads {}",
                        context.capture_id
                    ));
                }
                if *packet_number == 0 {
                    return SourceResolution::Invalid(
                        "frame numbers start at one, so frame 0 cannot exist".into(),
                    );
                }
                match context.packet_count {
                    // A reference can be shaped correctly and still be
                    // unverifiable; §3.4 forbids passing that off as validity.
                    None => SourceResolution::Unverifiable(format!(
                        "the frame count of {} is unknown, so {capture_id}#{packet_number} cannot be checked",
                        context.capture_id
                    )),
                    Some(count) if *packet_number > count => SourceResolution::Invalid(format!(
                        "{capture_id}#{packet_number} is past the end of a {count} frame capture"
                    )),
                    Some(_) => SourceResolution::Resolves,
                }
            }
            other => {
                // Everything else resolves against what this task recorded:
                // a flow, session or exchange the analysis never produced
                // cannot be vouched for from the evidence store alone.
                let known = self.lock().by_source.contains_key(&source_key(other))
                    || self
                        .records()
                        .iter()
                        .any(|evidence| evidence.source_ref == *other);
                if known {
                    SourceResolution::Resolves
                } else {
                    SourceResolution::Unverifiable(format!(
                        "no evidence in this task cites {}, so the reference cannot be checked",
                        other.referenced_id()
                    ))
                }
            }
        }
    }

    fn len(&self) -> usize {
        self.lock().entries.len()
    }

    fn recorded_types(&self) -> Vec<EvidenceType> {
        let mut seen = HashSet::new();
        let mut types: Vec<EvidenceType> = self
            .lock()
            .entries
            .iter()
            .map(|evidence| evidence.evidence_type)
            .filter(|kind| seen.insert(*kind))
            .collect();
        types.sort_by_key(|kind| {
            EvidenceType::ALL
                .iter()
                .position(|known| known == kind)
                .unwrap_or(usize::MAX)
        });
        types
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{DerivationInfo, EvidenceQuality};

    fn id(value: &str) -> EvidenceId {
        EvidenceId::new(value).expect("valid evidence id")
    }

    fn frame(packet_number: u64) -> EvidenceSourceRef {
        EvidenceSourceRef::Packet {
            capture_id: "a.pcap".into(),
            packet_number,
        }
    }

    fn evidence(value: &str, packet_number: u64) -> Evidence {
        Evidence::new(
            id(value),
            "a.pcap",
            EvidenceType::PacketReference,
            frame(packet_number),
            "the retransmitted SYN",
        )
    }

    fn context() -> EvidenceContext {
        EvidenceContext::new("a.pcap").with_packet_count(20)
    }

    #[test]
    fn a_recorded_evidence_reads_back_with_its_citation_intact() {
        let store = MemoryEvidenceRepository::new();
        store
            .record(evidence("ev-1", 12).task("task-1"))
            .expect("recorded");
        let found = store.find(&id("ev-1")).expect("readable");
        assert_eq!(found.task_id.as_deref(), Some("task-1"));
        assert_eq!(found.source_ref, frame(12));
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        assert_eq!(store.ids_of_task("task-1"), vec![id("ev-1")]);
        assert!(store.ids_of_task("task-2").is_empty());
    }

    #[test]
    fn recording_the_same_id_twice_is_idempotent_but_a_conflict_is_not() {
        let store = MemoryEvidenceRepository::new();
        store.record(evidence("ev-1", 12)).expect("first");
        store.record(evidence("ev-1", 12)).expect("same content");
        assert_eq!(store.len(), 1, "a repeat does not duplicate the record");

        let changed = evidence("ev-1", 13);
        let error = store.record(changed).expect_err("a conflict");
        assert_eq!(error, EvidenceStoreError::ConflictingId(id("ev-1")));
    }

    #[test]
    fn a_store_bound_to_one_capture_rejects_a_citation_from_another() {
        let store = MemoryEvidenceRepository::for_capture("a.pcap");
        let foreign = Evidence::new(
            id("ev-9"),
            "b.pcap",
            EvidenceType::PacketReference,
            EvidenceSourceRef::Packet {
                capture_id: "b.pcap".into(),
                packet_number: 1,
            },
            "from elsewhere",
        );
        assert_eq!(
            store.record(foreign),
            Err(EvidenceStoreError::ForeignCapture {
                stated: "b.pcap".into(),
                context: "a.pcap".into()
            })
        );
        assert!(store.is_empty());
    }

    #[test]
    fn invalid_evidence_is_refused_unless_the_store_keeps_the_audit_trail() {
        let stale = evidence("ev-3", 4).quality(EvidenceQuality::Invalid);
        let strict = MemoryEvidenceRepository::new();
        assert_eq!(
            strict.record(stale.clone()),
            Err(EvidenceStoreError::Inadmissible(id("ev-3")))
        );

        let audit = MemoryEvidenceRepository::new().keeping_invalid();
        audit.record(stale).expect("kept for the audit trail");
        let kept = audit.find(&id("ev-3")).expect("readable");
        assert!(
            !kept.is_admissible(),
            "recorded is not the same as usable (§3.4)"
        );
    }

    #[test]
    fn a_reference_is_checked_against_the_frame_count_of_the_capture() {
        let store = MemoryEvidenceRepository::new();
        assert_eq!(
            store.resolve(&context(), &frame(12)),
            SourceResolution::Resolves
        );
        let past = store.resolve(&context(), &frame(21));
        assert!(matches!(past, SourceResolution::Invalid(_)));
        assert!(
            matches!(
                store.resolve(&context(), &frame(0)),
                SourceResolution::Invalid(_)
            ),
            "frame zero is a shape error, not a gap in knowledge"
        );
    }

    #[test]
    fn an_unknown_frame_count_is_unverifiable_rather_than_valid() {
        let store = MemoryEvidenceRepository::new();
        let unbounded = EvidenceContext::new("a.pcap");
        let resolution = store.resolve(&unbounded, &frame(12));
        assert!(resolution.is_unverifiable());
        assert!(
            !resolution.is_established(),
            "a gap in knowledge never reads as validity (§3.4)"
        );
    }

    #[test]
    fn a_foreign_capture_reference_is_invalid_even_when_the_frame_exists() {
        let store = MemoryEvidenceRepository::new();
        let other = EvidenceSourceRef::Packet {
            capture_id: "b.pcap".into(),
            packet_number: 3,
        };
        assert!(matches!(
            store.resolve(&context(), &other),
            SourceResolution::Invalid(_)
        ));
    }

    #[test]
    fn flow_and_exchange_references_resolve_only_once_something_cites_them() {
        let store = MemoryEvidenceRepository::new();
        let flow = EvidenceSourceRef::Flow {
            flow_id: "flow-1".into(),
        };
        assert!(store.resolve(&context(), &flow).is_unverifiable());

        let citing = Evidence::new(
            id("ev-4"),
            "a.pcap",
            EvidenceType::FlowObservation,
            flow.clone(),
            "the degraded flow",
        );
        store.record(citing).expect("recorded");
        assert!(store.resolve(&context(), &flow).is_established());
    }

    #[test]
    fn citations_are_found_back_by_source_and_in_insertion_order() {
        let store = MemoryEvidenceRepository::new();
        let first = evidence("ev-1", 12);
        let second = Evidence::new(
            id("ev-2"),
            "a.pcap",
            EvidenceType::DerivedMetric,
            frame(12),
            "retransmission rate over the same frame",
        )
        .derived_from(DerivationInfo::new("PERF-001").with_input(id("ev-1")));
        store.record(first).expect("first");
        store.record(second).expect("second");

        let cited = store.find_by_source(&frame(12));
        assert_eq!(
            cited
                .iter()
                .map(|evidence| evidence.evidence_id.as_str())
                .collect::<Vec<_>>(),
            vec!["ev-1", "ev-2"],
            "the derivation cites its input by id instead of copying it (§2.3)"
        );
        assert_eq!(
            cited[1].derivation.as_ref().expect("kept").inputs,
            vec![id("ev-1")]
        );
    }

    #[test]
    fn recorded_types_are_the_distinct_kinds_in_canonical_order() {
        let store = MemoryEvidenceRepository::new();
        store
            .record(Evidence::new(
                id("ev-2"),
                "a.pcap",
                EvidenceType::DerivedMetric,
                frame(3),
                "rate",
            ))
            .expect("recorded");
        store.record(evidence("ev-1", 3)).expect("recorded");
        store.record(evidence("ev-3", 4)).expect("recorded");
        assert_eq!(
            store.recorded_types(),
            vec![EvidenceType::PacketReference, EvidenceType::DerivedMetric],
            "reported in the specification's order, not in insertion order"
        );
    }

    #[test]
    fn clearing_leaves_no_reference_resolving() {
        let store = MemoryEvidenceRepository::new();
        let flow = EvidenceSourceRef::Flow {
            flow_id: "flow-1".into(),
        };
        store
            .record(Evidence::new(
                id("ev-1"),
                "a.pcap",
                EvidenceType::FlowObservation,
                flow.clone(),
                "flow view",
            ))
            .expect("recorded");
        store.clear();
        assert_eq!(store.len(), 0);
        assert!(store.records().is_empty());
        assert!(store.resolve(&context(), &flow).is_unverifiable());
    }

    #[test]
    fn the_reference_helper_matches_how_a_source_is_rendered() {
        assert_eq!(
            source_key(&frame(12)),
            "PACKET_REFERENCE|a.pcap#12",
            "the index key is derived from the typed reference"
        );
    }
}
