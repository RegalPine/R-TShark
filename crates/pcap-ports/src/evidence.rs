//! Evidence and artifact capabilities an analysis needs to keep its conclusions
//! re-checkable (PCAP-SD-011 §3, §4, §10).
//!
//! Both ports deal in references, never in copied data. An evidence names its
//! source — a frame, a flow, a session, an exchange — and a store hands that
//! reference back so a reader can go and look; neither port is allowed to drag
//! a whole capture along, which is the memory rule of §2.3 and SD-008 §10.4
//! restated for evidence. An artifact reference states where produced content
//! lives, and never as an absolute path a client could aim anywhere it does not
//! own (§4.3).
use crate::pipeline::ArtifactReference;
use pcap_domain::{Evidence, EvidenceId, EvidenceSourceRef, EvidenceType};
use std::fmt;

/// The context a source reference has to be valid in (PCAP-SD-011 §3.3): the
/// capture the analysis is reading and, when the caller has one, the task that
/// produced the evidence.
///
/// `packet_count` is the frame count of that capture when it is already known.
/// Without it a reference to a frame can be *shaped* correctly and still be
/// unverifiable, which is reported as such rather than accepted silently
/// (§3.4: invalid evidence never supports a conclusion).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceContext {
    pub capture_id: String,
    pub task_id: Option<String>,
    pub packet_count: Option<u64>,
}

impl EvidenceContext {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
            task_id: None,
            packet_count: None,
        }
    }

    pub fn with_task(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = Some(task_id.into());
        self
    }

    pub fn with_packet_count(mut self, packet_count: u64) -> Self {
        self.packet_count = Some(packet_count);
        self
    }
}

/// What checking a reference against a context can conclude (PCAP-SD-011 §3.3,
/// §3.4). The three outcomes are distinct on purpose: "this reference is
/// wrong", "this store cannot tell" and "this reference holds" must never
/// collapse into one another, or a gap in knowledge would read as validity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceResolution {
    /// The reference names an object that exists in this context.
    Resolves,
    /// The reference is from another capture, names frame zero, or points past
    /// the end of the capture.
    Invalid(String),
    /// Nothing in the context lets this reference be checked; it is recorded,
    /// not vouched for.
    Unverifiable(String),
}

impl SourceResolution {
    /// Whether the reference may stand behind a conclusion right now. An
    /// unverifiable reference does not qualify: the report has to say so.
    pub fn is_established(&self) -> bool {
        matches!(self, Self::Resolves)
    }

    pub const fn is_unverifiable(&self) -> bool {
        matches!(self, Self::Unverifiable(_))
    }
}

/// Why an evidence could not be stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceStoreError {
    /// The same identifier is already held with different content, so
    /// accepting the new record would silently rewrite a cited evidence.
    ConflictingId(EvidenceId),
    /// The record names a capture other than the one being analysed, so its
    /// reference could not be resolved in this context (§3.3).
    ForeignCapture { stated: String, context: String },
    /// The evidence is explicitly invalid. It may be recorded for the audit
    /// trail only through a store that keeps invalid records.
    Inadmissible(EvidenceId),
}

impl fmt::Display for EvidenceStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingId(id) => write!(f, "evidence {id} is already recorded differently"),
            Self::ForeignCapture { stated, context } => {
                write!(
                    f,
                    "evidence cites capture {stated}, this analysis reads {context}"
                )
            }
            Self::Inadmissible(id) => {
                write!(
                    f,
                    "evidence {id} is invalid and cannot support a conclusion"
                )
            }
        }
    }
}

impl std::error::Error for EvidenceStoreError {}

/// Store and re-read of evidence references (PCAP-SD-011 §5, §10.3).
///
/// The port keeps the citable objects only. Reading the bytes a reference
/// points at is a separate capability — the packet-detail port the MCP layer
/// already uses — so a tool that wants the frame content re-reads it on demand
/// instead of the repository holding a copy of every cited frame.
pub trait EvidenceRepository: Send + Sync {
    /// Records one evidence, rejecting a conflict with what is already held.
    fn record(&self, evidence: Evidence) -> Result<(), EvidenceStoreError>;

    /// Reads one evidence back by its identifier.
    fn find(&self, evidence_id: &EvidenceId) -> Option<Evidence>;

    /// The evidence recorded for one task, in the order it was stored (§9.4's
    /// task isolation, so a task's citations never leak into another's).
    fn ids_of_task(&self, task_id: &str) -> Vec<EvidenceId>;

    /// The evidence cited by one object, so a finding's citations can be read
    /// back without the caller knowing how they were stored.
    fn find_by_source(&self, source: &EvidenceSourceRef) -> Vec<Evidence>;

    /// Checks a reference against the current capture or task context (§3.3).
    fn resolve(&self, context: &EvidenceContext, source: &EvidenceSourceRef) -> SourceResolution;

    /// How many records the store holds.
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The types actually recorded, sorted, so a report can state which kinds
    /// of evidence backed an analysis without enumerating them by hand.
    fn recorded_types(&self) -> Vec<EvidenceType>;
}

/// Why an artifact could not be written or read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactStoreError {
    /// The task workspace is unknown to the store, so the reference points at
    /// a place no stage produced.
    UnknownTask(String),
    /// The reference names content that is not there any more, typically after
    /// the task's cleanup ran (§9.4).
    MissingContent(String),
    /// Writing would exceed the task's disk budget (§9.4, SD-012 §14).
    BudgetExceeded { task_id: String, limit_bytes: u64 },
    /// A path was asked for that escapes the task workspace. The store refuses
    /// it rather than following it (PCAP-SD-013 §15.1).
    PathEscape(String),
    /// The content could not be written or read.
    Io { detail: String },
}

impl fmt::Display for ArtifactStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownTask(task) => write!(f, "no workspace is open for task {task}"),
            Self::MissingContent(reference) => {
                write!(f, "artifact content for {reference} is no longer available")
            }
            Self::BudgetExceeded {
                task_id,
                limit_bytes,
            } => write!(
                f,
                "task {task_id} would exceed its {limit_bytes} byte artifact budget"
            ),
            Self::PathEscape(path) => write!(f, "{path} escapes the task workspace"),
            Self::Io { detail } => write!(f, "artifact storage failed: {detail}"),
        }
    }
}

impl std::error::Error for ArtifactStoreError {}

/// Where a stage's produced content is kept and how it is read back
/// (PCAP-SD-011 §4.3, §9.4). References are stated per task, so no caller can
/// ask for another task's artifact by guessing a path.
pub trait ArtifactStore: Send + Sync {
    /// Opens the workspace one task writes into, idempotently.
    fn open_task(&self, task_id: &str) -> Result<(), ArtifactStoreError>;

    /// Holds a small result in memory under a key and returns its reference.
    fn put_memory(
        &self,
        task_id: &str,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<ArtifactReference, ArtifactStoreError>;

    /// Writes a large result into the task's temporary area and returns a
    /// reference relative to that workspace, never an absolute path (§4.3).
    fn put_temporary(
        &self,
        task_id: &str,
        relative_path: &str,
        bytes: &[u8],
    ) -> Result<ArtifactReference, ArtifactStoreError>;

    /// Reads the content a reference points at.
    fn read(
        &self,
        task_id: &str,
        reference: &ArtifactReference,
    ) -> Result<Option<Vec<u8>>, ArtifactStoreError>;

    /// Drops everything the task produced. A completion handler calls this when
    /// the task ends (§9.4); a released artifact must not be readable after it.
    fn cleanup_task(&self, task_id: &str) -> Result<u64, ArtifactStoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_context_carries_only_what_a_reference_can_be_checked_against() {
        let context = EvidenceContext::new("a.pcap")
            .with_task("task-1")
            .with_packet_count(120);
        assert_eq!(context.capture_id, "a.pcap");
        assert_eq!(context.task_id.as_deref(), Some("task-1"));
        assert_eq!(context.packet_count, Some(120));
        assert_eq!(
            EvidenceContext::new("a.pcap").packet_count,
            None,
            "an unbounded context is not a zero-count one"
        );
    }

    #[test]
    fn an_unverifiable_reference_is_never_read_as_established() {
        assert!(SourceResolution::Resolves.is_established());
        assert!(!SourceResolution::Invalid("past the end".into()).is_established());
        let unknown = SourceResolution::Unverifiable("no frame count known".into());
        assert!(!unknown.is_established());
        assert!(unknown.is_unverifiable());
    }

    #[test]
    fn the_three_failure_kinds_stay_distinguishable_in_words() {
        assert_eq!(
            EvidenceStoreError::ForeignCapture {
                stated: "b.pcap".into(),
                context: "a.pcap".into()
            }
            .to_string(),
            "evidence cites capture b.pcap, this analysis reads a.pcap"
        );
        assert!(ArtifactStoreError::PathEscape("../x".into())
            .to_string()
            .contains("escapes"));
        assert!(ArtifactStoreError::BudgetExceeded {
            task_id: "task-1".into(),
            limit_bytes: 1024
        }
        .to_string()
        .contains("1024"));
    }

    #[test]
    fn errors_compare_by_value_so_a_test_can_name_the_failure() {
        assert_eq!(
            EvidenceStoreError::Inadmissible(EvidenceId::new("ev-1").expect("valid id")),
            EvidenceStoreError::Inadmissible(EvidenceId::new("ev-1").expect("valid id"))
        );
    }
}
