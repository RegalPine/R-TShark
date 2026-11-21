//! Analysis task lifecycle. Seven states with explicit transition validation:
//! terminal states are irreversible.
use crate::shared::value_objects::{PacketCount, TerminationReason};
use crate::DomainError;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TaskStatus {
    /// Accepted but not yet started.
    Pending,
    /// Consuming records.
    Running,
    /// Every requested record was processed successfully.
    Completed,
    /// Work stopped early or some records failed; the result is still usable.
    PartiallyCompleted,
    /// Work ended because the caller cancelled it.
    Cancelled,
    /// Work ended because the time budget was exhausted.
    TimedOut,
    /// Work ended with an error and produced no usable result.
    Failed,
}

impl TaskStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::PartiallyCompleted => "partially_completed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Failed => "failed",
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Running)
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Running)
    }

    /// States reachable from `self`. Kept as data so the rules stay inspectable.
    pub const fn allowed_targets(self) -> &'static [TaskStatus] {
        use TaskStatus::*;
        match self {
            Pending => &[Running, Cancelled, TimedOut, Failed],
            Running => &[Completed, PartiallyCompleted, Cancelled, TimedOut, Failed],
            Completed | PartiallyCompleted | Cancelled | TimedOut | Failed => &[],
        }
    }

    /// Moves to `next`, rejecting transitions that would rewrite history.
    pub fn transition(self, next: TaskStatus) -> Result<TaskStatus, DomainError> {
        if self.is_terminal() {
            return Err(DomainError::illegal_transition(
                self.as_str(),
                next.as_str(),
            ));
        }
        if self.allowed_targets().contains(&next) {
            Ok(next)
        } else {
            Err(DomainError::illegal_transition(
                self.as_str(),
                next.as_str(),
            ))
        }
    }

    /// Terminal status implied by how record consumption ended.
    pub const fn from_termination(reason: TerminationReason, records_failed: u64) -> TaskStatus {
        match reason {
            TerminationReason::Cancelled => Self::Cancelled,
            TerminationReason::TimedOut => Self::TimedOut,
            TerminationReason::EngineFailure => Self::Failed,
            TerminationReason::Exhausted if records_failed == 0 => Self::Completed,
            TerminationReason::Exhausted
            | TerminationReason::RecordLimit
            | TerminationReason::OutputLimit
            | TerminationReason::Unknown => Self::PartiallyCompleted,
        }
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How far an active task has come, reported with its terminal status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskProgress {
    pub processed: PacketCount,
    pub failed: PacketCount,
}

impl TaskProgress {
    pub const fn new(processed: PacketCount, failed: PacketCount) -> Self {
        Self { processed, failed }
    }

    pub const fn records_processed(self) -> u64 {
        self.processed.get()
    }

    pub const fn records_failed(self) -> u64 {
        self.failed.get()
    }

    pub const fn record_failure(&mut self) {
        self.failed = PacketCount(self.failed.get().saturating_add(1));
        self.processed = PacketCount(self.processed.get().saturating_add(1));
    }

    pub const fn record_success(&mut self) {
        self.processed = PacketCount(self.processed.get().saturating_add(1));
    }
}

#[cfg(test)]
mod tests {
    use super::TaskStatus::*;
    use super::*;
    use crate::shared::value_objects::TerminationReason;

    const ALL: [TaskStatus; 7] = [
        Pending,
        Running,
        Completed,
        PartiallyCompleted,
        Cancelled,
        TimedOut,
        Failed,
    ];

    #[test]
    fn the_full_transition_matrix_is_declared() {
        let expected: &[(TaskStatus, TaskStatus)] = &[
            (Pending, Running),
            (Pending, Cancelled),
            (Pending, TimedOut),
            (Pending, Failed),
            (Running, Completed),
            (Running, PartiallyCompleted),
            (Running, Cancelled),
            (Running, TimedOut),
            (Running, Failed),
        ];
        let mut allowed = Vec::new();
        let mut denied = Vec::new();
        for from in ALL {
            for to in ALL {
                match from.transition(to) {
                    Ok(target) => allowed.push((from, target)),
                    Err(DomainError::IllegalTransition { .. }) => denied.push((from, to)),
                    Err(other) => panic!("unexpected error {other:?}"),
                }
            }
        }
        assert_eq!(allowed, expected.to_vec());
        assert_eq!(allowed.len() + denied.len(), 49);
        assert_eq!(denied.len(), 40);
    }

    #[test]
    fn terminal_states_cannot_be_rewrite() {
        for terminal in [Completed, PartiallyCompleted, Cancelled, TimedOut, Failed] {
            assert!(terminal.is_terminal());
            assert!(terminal.allowed_targets().is_empty());
            for target in ALL {
                assert_eq!(
                    terminal.transition(target),
                    Err(DomainError::illegal_transition(
                        terminal.as_str(),
                        target.as_str()
                    )),
                    "{terminal} must be irreversible"
                );
            }
        }
    }

    #[test]
    fn illegal_jumps_are_rejected() {
        assert_eq!(
            Pending.transition(Completed),
            Err(DomainError::illegal_transition("pending", "completed"))
        );
        assert_eq!(
            Pending.transition(Pending),
            Err(DomainError::illegal_transition("pending", "pending"))
        );
        assert_eq!(
            Running.transition(Running),
            Err(DomainError::illegal_transition("running", "running"))
        );
    }

    #[test]
    fn termination_reasons_map_onto_terminal_states() {
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::Exhausted, 0),
            Completed
        );
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::Exhausted, 3),
            PartiallyCompleted
        );
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::RecordLimit, 0),
            PartiallyCompleted
        );
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::Cancelled, 0),
            Cancelled
        );
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::TimedOut, 0),
            TimedOut
        );
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::EngineFailure, 0),
            Failed
        );
        assert_eq!(
            TaskStatus::from_termination(TerminationReason::Unknown, 0),
            PartiallyCompleted
        );
        for reason in [
            TerminationReason::Exhausted,
            TerminationReason::Cancelled,
            TerminationReason::TimedOut,
            TerminationReason::RecordLimit,
            TerminationReason::OutputLimit,
            TerminationReason::EngineFailure,
            TerminationReason::Unknown,
        ] {
            assert!(
                TaskStatus::from_termination(reason, 0).is_terminal(),
                "{reason} must produce a terminal state"
            );
        }
    }

    #[test]
    fn status_labels_are_stable_contract_keys() {
        assert_eq!(Pending.as_str(), "pending");
        assert_eq!(PartiallyCompleted.as_str(), "partially_completed");
        assert_eq!(TimedOut.as_str(), "timed_out");
        assert_eq!(Running.to_string(), "running");
        assert!(!Running.is_terminal() && Running.is_active());
        assert!(!Pending.is_terminal() && Pending.is_active());
    }

    #[test]
    fn progress_counts_every_record_exactly_once() {
        let mut progress = TaskProgress::default();
        progress.record_success();
        progress.record_failure();
        assert_eq!(progress.records_processed(), 2);
        assert_eq!(progress.records_failed(), 1);
        assert_eq!(
            TaskProgress::new(PacketCount(u64::MAX), PacketCount::zero()).records_processed(),
            u64::MAX
        );
        let mut saturated = TaskProgress::new(PacketCount(u64::MAX), PacketCount::zero());
        saturated.record_success();
        assert_eq!(saturated.records_processed(), u64::MAX);
    }
}
