//! Stage lifecycle vocabulary and attempt records (PCAP-SD-009 §4, §7.2).
//!
//! A stage moves through the ten-state machine the specification fixes: the
//! three states a stage passes while it waits and runs, plus the terminal
//! six. Terminal states are written once and never rewritten, and a stage
//! that runs again gets a fresh [`StageAttempt`] instead of overwriting its
//! history (§4.3). This module is pure domain: no serde, no tokio, no clock
//! — times arrive as [`Timestamp`] values the caller measured.
use super::pipeline::StageKind;
use crate::Timestamp;
use std::fmt;

/// The ten states one stage attempt can sit in (PCAP-SD-009 §4.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StageState {
    /// Waiting for its dependencies to be satisfied.
    #[default]
    Pending,
    /// Dependencies satisfied, ready to execute.
    Ready,
    /// Executing.
    Running,
    /// Preparing the next execution attempt (§4.3: a new attempt, not a
    /// rewritten one).
    Retrying,
    /// The stage succeeded.
    Succeeded,
    /// The stage succeeded but reported gaps.
    SucceededWithWarnings,
    /// The stage failed.
    Failed,
    /// The stage was skipped by the failure policy; the reason is recorded
    /// on the attempt (§4.3's "SKIPPED must record why").
    Skipped,
    /// The stage was cancelled.
    Cancelled,
    /// The stage ran past its deadline.
    TimedOut,
}

impl StageState {
    /// The six states a stage never leaves (§4.1's terminal column).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::SucceededWithWarnings
                | Self::Failed
                | Self::Skipped
                | Self::Cancelled
                | Self::TimedOut
        )
    }

    /// The stable wire name, as `task_get_status` reports it (§11.1).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Ready => "READY",
            Self::Running => "RUNNING",
            Self::Retrying => "RETRYING",
            Self::Succeeded => "SUCCEEDED",
            Self::SucceededWithWarnings => "SUCCEEDED_WITH_WARNINGS",
            Self::Failed => "FAILED",
            Self::Skipped => "SKIPPED",
            Self::Cancelled => "CANCELLED",
            Self::TimedOut => "TIMED_OUT",
        }
    }
}

impl fmt::Display for StageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One concrete execution of one stage (PCAP-SD-009 §7.2).
///
/// A stage's history is a list of attempts: the record is appended when the
/// attempt ends and never mutated afterwards, so a re-run of the same stage
/// adds a new attempt instead of overwriting the old one. The task it
/// belongs to is the context the history is stored under, so the attempt
/// carries the stage and its own sequence number.
#[derive(Clone, Debug)]
pub struct StageAttempt {
    /// Sequence number of this attempt, one-based within the task.
    pub attempt_number: u32,
    /// The stage this attempt ran.
    pub stage: StageKind,
    /// When the attempt started; unknown times stay unknown.
    pub started_at: Timestamp,
    /// When the attempt reached its terminal state, if it has.
    pub finished_at: Option<Timestamp>,
    /// The state the attempt sits in.
    pub state: StageState,
    /// Why the attempt did not finish normally (§4.3: SKIPPED and every
    /// other non-success terminal state names its reason).
    pub failure: Option<String>,
}

impl StageAttempt {
    /// A new attempt, freshly started.
    pub fn started(attempt_number: u32, stage: StageKind, started_at: Timestamp) -> Self {
        Self {
            attempt_number,
            stage,
            started_at,
            finished_at: None,
            state: StageState::Running,
            failure: None,
        }
    }

    /// Closes the attempt with its terminal state and reason, measured at
    /// the given time. The record is then frozen: later attempts append, they
    /// never rewrite this one.
    pub fn finish(&mut self, finished_at: Timestamp, state: StageState, failure: Option<String>) {
        debug_assert!(
            state.is_terminal(),
            "a finished attempt must sit in a terminal state"
        );
        self.finished_at = Some(finished_at);
        self.state = state;
        self.failure = failure;
    }

    /// Whether the attempt has reached a terminal state (§4.1).
    pub const fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }

    /// How long the attempt ran, when both ends are known; the subtraction
    /// saturates at zero instead of inventing a negative duration.
    pub fn elapsed_micros(&self) -> Option<i64> {
        let finished = self.finished_at?.as_micros()?;
        let started = self.started_at.as_micros()?;
        Some((finished - started).max(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_specified_six_states_are_terminal() {
        let open = [
            StageState::Pending,
            StageState::Ready,
            StageState::Running,
            StageState::Retrying,
        ];
        for state in open {
            assert!(!state.is_terminal(), "{state} stays open");
        }
        let terminal = [
            StageState::Succeeded,
            StageState::SucceededWithWarnings,
            StageState::Failed,
            StageState::Skipped,
            StageState::Cancelled,
            StageState::TimedOut,
        ];
        for state in terminal {
            assert!(state.is_terminal(), "{state} is terminal");
        }
    }

    #[test]
    fn state_names_are_unique_and_match_the_wire_vocabulary() {
        let all = [
            StageState::Pending,
            StageState::Ready,
            StageState::Running,
            StageState::Retrying,
            StageState::Succeeded,
            StageState::SucceededWithWarnings,
            StageState::Failed,
            StageState::Skipped,
            StageState::Cancelled,
            StageState::TimedOut,
        ];
        let mut names: Vec<&str> = all.iter().map(|state| state.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len(), "ten states, ten names");
        assert_eq!(
            StageState::SucceededWithWarnings.as_str(),
            "SUCCEEDED_WITH_WARNINGS"
        );
        assert_eq!(StageState::TimedOut.to_string(), "TIMED_OUT");
        assert_eq!(StageState::default(), StageState::Pending);
    }

    #[test]
    fn an_attempt_records_when_it_ran_and_why_it_stopped() {
        let mut attempt =
            StageAttempt::started(1, StageKind::FlowReconstruction, Timestamp::micros(100));
        assert_eq!(attempt.state, StageState::Running);
        assert!(!attempt.is_terminal());
        assert_eq!(
            attempt.elapsed_micros(),
            None,
            "a running attempt has no length"
        );

        attempt.finish(
            Timestamp::micros(450),
            StageState::TimedOut,
            Some("stage deadline".into()),
        );
        assert_eq!(attempt.finished_at, Some(Timestamp::micros(450)));
        assert_eq!(attempt.state, StageState::TimedOut);
        assert_eq!(attempt.failure.as_deref(), Some("stage deadline"));
        assert!(attempt.is_terminal());
        assert_eq!(attempt.elapsed_micros(), Some(350));
    }

    #[test]
    fn elapsed_never_goes_negative_when_the_clock_moves_backwards() {
        let mut attempt =
            StageAttempt::started(2, StageKind::PacketAnalysis, Timestamp::micros(500));
        attempt.finish(Timestamp::micros(400), StageState::Succeeded, None);
        assert_eq!(
            attempt.elapsed_micros(),
            Some(0),
            "saturating, not negative"
        );
    }

    #[test]
    fn a_second_attempt_is_a_fresh_record_not_a_rewrite() {
        // §4.3: re-runs append. The first record stays frozen; the new one
        // carries the next sequence number with its own state.
        let mut first =
            StageAttempt::started(1, StageKind::SessionReconstruction, Timestamp::micros(10));
        first.finish(
            Timestamp::micros(20),
            StageState::Failed,
            Some("fold failed".into()),
        );

        let second =
            StageAttempt::started(2, StageKind::SessionReconstruction, Timestamp::micros(30));
        assert_ne!(first.attempt_number, second.attempt_number);
        assert_eq!(
            first.state,
            StageState::Failed,
            "history is not overwritten"
        );
        assert_eq!(
            second.state,
            StageState::Running,
            "the new attempt starts fresh"
        );
    }
}
