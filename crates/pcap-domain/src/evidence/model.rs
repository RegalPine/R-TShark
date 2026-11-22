//! The evidence object of PCAP-SD-011 §3.1. An `Evidence` is the smallest
//! citable support for a judgement: it names its source and points at it by
//! reference rather than copying a packet (§2.3), states how trustworthy it
//! is (§3.4), and — because a conclusion must be re-checkable — how it was
//! derived and what limits apply to it. Reading the cited bytes back is the
//! repository's on-demand job, never this object's (§10.3).
use super::reference::{EvidenceId, EvidenceQuality, EvidenceSourceRef, EvidenceType};
use crate::packet::observation::PacketTimestamp;

/// How an evidence came to exist, so a reader can trace a derived fact back
/// to the observations that produced it (PCAP-SD-011 §3.1 `derivation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationInfo {
    /// The rule, metric or stage that produced this evidence.
    pub producer: String,
    /// The evidence this one was computed from, cited by id so nothing is
    /// duplicated (§2.3 references, not copies).
    pub inputs: Vec<EvidenceId>,
}

impl DerivationInfo {
    pub fn new(producer: impl Into<String>) -> Self {
        Self {
            producer: producer.into(),
            inputs: Vec::new(),
        }
    }

    pub fn with_input(mut self, input: EvidenceId) -> Self {
        self.inputs.push(input);
        self
    }

    pub fn inputs(mut self, inputs: Vec<EvidenceId>) -> Self {
        self.inputs = inputs;
        self
    }
}

/// A stated limit on what this evidence can support (PCAP-SD-011 §3.1
/// `limitations`), kept beside the evidence so a report never over-claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceLimitation {
    pub reason: String,
}

impl EvidenceLimitation {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// The role evidence plays under a hypothesis (PCAP-SD-011 §3.5). It belongs
/// to the hypothesis-evidence link, not to the evidence itself, so the same
/// evidence can support one hypothesis and counter another; MVP names the four
/// documented roles for the diagnosis layer (A4) to assign.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvidenceRole {
    /// Weighs in favour of the hypothesis.
    Supporting,
    /// Weighs against the hypothesis.
    Counter,
    /// Frames the hypothesis without judging it.
    Contextual,
    /// Recorded, neither for nor against.
    #[default]
    Neutral,
}

impl EvidenceRole {
    pub const ALL: &'static [Self] = &[
        Self::Supporting,
        Self::Counter,
        Self::Contextual,
        Self::Neutral,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supporting => "supporting",
            Self::Counter => "counter",
            Self::Contextual => "contextual",
            Self::Neutral => "neutral",
        }
    }
}

impl std::fmt::Display for EvidenceRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A citable piece of evidence (PCAP-SD-011 §3.1), field for field. It holds a
/// typed source reference rather than bytes, and an optional derivation and
/// limitation set that keep a re-check possible and an over-claim impossible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub evidence_id: EvidenceId,
    pub capture_id: String,
    pub task_id: Option<String>,
    pub evidence_type: EvidenceType,
    pub source_ref: EvidenceSourceRef,
    pub observed_at: Option<PacketTimestamp>,
    pub description: String,
    pub quality: EvidenceQuality,
    pub derivation: Option<DerivationInfo>,
    pub limitations: Vec<EvidenceLimitation>,
}

impl Evidence {
    /// A complete-quality evidence citing its source directly, the shape every
    /// raw observation takes before a rule or metric derives from it.
    pub fn new(
        evidence_id: EvidenceId,
        capture_id: impl Into<String>,
        evidence_type: EvidenceType,
        source_ref: EvidenceSourceRef,
        description: impl Into<String>,
    ) -> Self {
        Self {
            evidence_id,
            capture_id: capture_id.into(),
            task_id: None,
            evidence_type,
            source_ref,
            observed_at: None,
            description: description.into(),
            quality: EvidenceQuality::Complete,
            derivation: None,
            limitations: Vec::new(),
        }
    }

    pub fn task(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = Some(task_id.into());
        self
    }

    pub fn observed_at(mut self, at: PacketTimestamp) -> Self {
        self.observed_at = Some(at);
        self
    }

    pub fn quality(mut self, quality: EvidenceQuality) -> Self {
        self.quality = quality;
        self
    }

    pub fn derived_from(mut self, derivation: DerivationInfo) -> Self {
        self.derivation = Some(derivation);
        self
    }

    pub fn add_limitation(mut self, reason: impl Into<String>) -> Self {
        self.limitations.push(EvidenceLimitation::new(reason));
        self
    }

    /// Whether this evidence may stand behind a conclusion at all: invalid
    /// evidence is recorded but never admissible (PCAP-SD-011 §3.4).
    pub fn is_admissible(&self) -> bool {
        self.quality.is_admissible()
    }

    /// The type of source this evidence points at, so a repository can verify
    /// the reference resolves in the current capture or task context (§3.3).
    pub fn source_type(&self) -> EvidenceType {
        self.source_ref.source_type()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: &str) -> EvidenceId {
        EvidenceId::new(value).expect("valid evidence id")
    }

    fn packet_ref() -> EvidenceSourceRef {
        EvidenceSourceRef::Packet {
            capture_id: "a.pcap".into(),
            packet_number: 12,
        }
    }

    #[test]
    fn a_fresh_evidence_is_complete_and_admissible() {
        let evidence = Evidence::new(
            id("ev-1"),
            "a.pcap",
            EvidenceType::PacketReference,
            packet_ref(),
            "the retransmitted SYN",
        );
        assert_eq!(evidence.quality, EvidenceQuality::Complete);
        assert!(evidence.is_admissible());
        assert_eq!(evidence.source_type(), EvidenceType::PacketReference);
        assert!(evidence.task_id.is_none());
        assert!(evidence.derivation.is_none());
    }

    #[test]
    fn invalid_evidence_is_recorded_but_never_admissible() {
        let evidence = Evidence::new(
            id("ev-2"),
            "a.pcap",
            EvidenceType::AnomalyFinding,
            packet_ref(),
            "stale",
        )
        .quality(EvidenceQuality::Invalid);
        assert!(!evidence.is_admissible());
    }

    #[test]
    fn derivation_cites_inputs_without_copying_them() {
        let evidence = Evidence::new(
            id("ev-3"),
            "a.pcap",
            EvidenceType::DerivedMetric,
            packet_ref(),
            "retransmission rate",
        )
        .derived_from(DerivationInfo::new("PERF-001").with_input(id("ev-1")));
        let derivation = evidence.derivation.expect("recorded");
        assert_eq!(derivation.producer, "PERF-001");
        assert_eq!(derivation.inputs, vec![id("ev-1")]);
    }

    #[test]
    fn limitations_accumulate_in_order() {
        let evidence = Evidence::new(
            id("ev-4"),
            "a.pcap",
            EvidenceType::FlowObservation,
            packet_ref(),
            "partial view",
        )
        .add_limitation("unidirectional capture")
        .add_limitation("timestamps truncated");
        assert_eq!(evidence.limitations.len(), 2);
        assert_eq!(evidence.limitations[0].reason, "unidirectional capture");
    }

    #[test]
    fn roles_are_distinct_from_the_evidence_itself() {
        assert_eq!(EvidenceRole::default(), EvidenceRole::Neutral);
        assert_eq!(EvidenceRole::ALL.len(), 4);
        for role in EvidenceRole::ALL {
            assert_eq!(role.to_string(), role.as_str());
        }
    }
}
