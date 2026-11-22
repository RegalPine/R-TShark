//! Counter-evidence: what weighs *against* a conclusion without erasing it
//! (PCAP-SD-005 §16.5).
//!
//! A finding says what a rule saw; counter-evidence says why seeing it may not
//! mean what it appears to mean — the zero window later closed, the answer that
//! arrived on another path, the "retransmission" that is one frame mirrored onto
//! two interfaces, the gap in the capture where the answer would have been.
//! §16.5 is explicit about the duty this creates: such a record must never
//! delete the original finding. It adjusts the evaluation — the standing, or the
//! confidence, whichever the impact speaks to — and stays in the report so the
//! audit trail shows both sides of the same question.
//!
//! The reference is optional because two of the four documented impacts are
//! statements about the observation as a whole: a capture gap or a mirrored
//! copy has no single frame that carries it, and inventing a packet number to
//! fill the field would cite a frame that proves nothing (§16.1). Where a frame
//! does carry it, the run cites it like any other evidence, so the weakening
//! claim is re-readable rather than merely asserted.
use super::confidence::ConfidenceFactor;
use crate::evidence::reference::{EvidenceId, EvidenceRef};
use std::fmt;

/// The typical situations §16.5 lists, named rather than left as free text, so
/// a report can count what weighed against what.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CounterEvidenceImpact {
    /// A later observation showed recovery: what looked unfinished did finish.
    RecoveryObservedLater,
    /// The request was answered, but along a path the judgement was not reading.
    AnsweredOnOtherPath,
    /// What looked like a retransmission is one frame captured twice.
    DuplicateMirrorCapture,
    /// The capture is missing records in the period the conclusion depends on.
    CaptureGapInWindow,
}

impl CounterEvidenceImpact {
    pub const ALL: &'static [Self] = &[
        Self::RecoveryObservedLater,
        Self::AnsweredOnOtherPath,
        Self::DuplicateMirrorCapture,
        Self::CaptureGapInWindow,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecoveryObservedLater => "recovery_observed_later",
            Self::AnsweredOnOtherPath => "answered_on_other_path",
            Self::DuplicateMirrorCapture => "duplicate_mirror_capture",
            Self::CaptureGapInWindow => "capture_gap_in_window",
        }
    }

    /// The confidence factor the evaluation records for this impact. Recovery is
    /// not a doubt about what was seen — it says the phenomenon stood aside — so
    /// it moves the lifecycle standing (§17.4) and names no weakening factor.
    /// The other three each question the reading itself, and each maps to the
    /// §14.2 factor that says so.
    pub const fn weakens(self) -> Option<ConfidenceFactor> {
        match self {
            Self::RecoveryObservedLater => None,
            Self::AnsweredOnOtherPath => Some(ConfidenceFactor::AmbiguousCorrelation),
            Self::DuplicateMirrorCapture => Some(ConfidenceFactor::PossibleDuplicateCapture),
            Self::CaptureGapInWindow => Some(ConfidenceFactor::MissingPackets),
        }
    }

    /// Whether the impact speaks to how long the phenomenon stood rather than to
    /// how trustworthy the observation of it was.
    pub const fn resolves_the_standing(self) -> bool {
        matches!(self, Self::RecoveryObservedLater)
    }
}

impl fmt::Display for CounterEvidenceImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One recorded piece of counter-evidence (PCAP-SD-005 §16.5): the impact it
/// has, the statement of what was seen, the frame that shows it when a frame
/// does, and the id the run issued for that frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterEvidence {
    pub impact: CounterEvidenceImpact,
    pub description: String,
    /// The locator the weakening observation was read from, when one exists.
    pub reference: Option<EvidenceRef>,
    /// The id the run gave `reference` when it cited it (§16.5's `evidence_id`).
    /// A rule predicate cannot know it — ids are issued once all rules have
    /// spoken, in first-appearance order — so a hit carries `None` and the
    /// aggregation fills it in.
    pub evidence_id: Option<EvidenceId>,
}

impl CounterEvidence {
    pub fn new(impact: CounterEvidenceImpact, description: impl Into<String>) -> Self {
        Self {
            impact,
            description: description.into(),
            reference: None,
            evidence_id: None,
        }
    }

    /// Attaches the frame the observation came from. The id is left for the run
    /// to issue, so the same locator shares one id with the supporting evidence
    /// rather than being numbered twice (§19.2's replayable ids).
    #[must_use]
    pub fn pointing_at(mut self, reference: EvidenceRef) -> Self {
        self.reference = Some(reference);
        self
    }

    /// Attaches a frame that may not exist: a rule that looked for the
    /// observation carrying its counter-evidence can hand back nothing, and the
    /// record then stays a stated observation-wide claim instead of citing a
    /// frame that was never there.
    #[must_use]
    pub fn pointing_at_one(mut self, reference: Option<EvidenceRef>) -> Self {
        self.reference = reference;
        self
    }

    /// Whether a reader can walk this record back to a frame of the capture.
    /// A capture-wide statement cannot, and says so instead of pretending.
    pub fn is_traceable(&self) -> bool {
        self.reference.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(number: u64) -> EvidenceRef {
        EvidenceRef::new("a.pcap", number).expect("a citable frame")
    }

    #[test]
    fn the_four_impacts_are_named_in_one_frozen_vocabulary() {
        assert_eq!(CounterEvidenceImpact::ALL.len(), 4);
        let labels: Vec<&str> = CounterEvidenceImpact::ALL
            .iter()
            .map(|impact| impact.as_str())
            .collect();
        assert_eq!(
            labels,
            vec![
                "recovery_observed_later",
                "answered_on_other_path",
                "duplicate_mirror_capture",
                "capture_gap_in_window",
            ]
        );
        for impact in CounterEvidenceImpact::ALL {
            assert_eq!(impact.to_string(), impact.as_str());
        }
    }

    #[test]
    fn three_impacts_weaken_the_reading_and_one_moves_the_standing() {
        assert!(CounterEvidenceImpact::RecoveryObservedLater
            .weakens()
            .is_none());
        assert!(CounterEvidenceImpact::RecoveryObservedLater.resolves_the_standing());
        assert_eq!(
            CounterEvidenceImpact::AnsweredOnOtherPath.weakens(),
            Some(ConfidenceFactor::AmbiguousCorrelation)
        );
        assert_eq!(
            CounterEvidenceImpact::DuplicateMirrorCapture.weakens(),
            Some(ConfidenceFactor::PossibleDuplicateCapture)
        );
        assert_eq!(
            CounterEvidenceImpact::CaptureGapInWindow.weakens(),
            Some(ConfidenceFactor::MissingPackets)
        );
        for impact in CounterEvidenceImpact::ALL {
            // Every impact is stated one way or the other: it either lowers the
            // trust in the observation or changes how the phenomenon stands.
            assert!(impact.weakens().is_some() || impact.resolves_the_standing());
            assert!(
                impact.weakens().is_none_or(|factor| !factor.strengthens()),
                "counter-evidence never raises confidence: {impact}"
            );
        }
    }

    #[test]
    fn a_frame_backed_record_is_traceable_and_an_observation_wide_one_is_not() {
        let backed = CounterEvidence::new(
            CounterEvidenceImpact::RecoveryObservedLater,
            "a window update reopened the connection",
        )
        .pointing_at(frame(41));
        assert!(backed.is_traceable());
        assert_eq!(backed.evidence_id, None, "the run issues the id");

        let wide = CounterEvidence::new(
            CounterEvidenceImpact::CaptureGapInWindow,
            "the read stopped before the answer could arrive",
        );
        assert!(
            !wide.is_traceable(),
            "an observation-wide statement cites no frame"
        );

        let lost = CounterEvidence::new(
            CounterEvidenceImpact::RecoveryObservedLater,
            "the connection completed on a frame the run could not cite",
        )
        .pointing_at_one(None);
        assert!(
            !lost.is_traceable(),
            "a missing locator degrades the record to a stated claim, never to a fake citation"
        );
    }
}
