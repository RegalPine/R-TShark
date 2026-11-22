//! How an anomaly's standing changes as evidence accumulates (PCAP-SD-005 §17).
//! The states describe what the detections support, not a guess about the root
//! cause; recovery needs positive evidence, so the end of a capture never
//! resolves an anomaly by itself (§17.4).
use super::category::AnomalyType;
use crate::DomainError;
use std::fmt;

/// The lifecycle states of PCAP-SD-005 §17.1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AnomalyLifecycleState {
    /// First seen by a detection.
    #[default]
    Detected,
    /// Still present as further evidence arrives.
    Active,
    /// A later observation showed recovery.
    Resolved,
    /// Replaced by a more accurate finding.
    Superseded,
    /// Evidence is too thin to decide the standing.
    Incomplete,
}

impl AnomalyLifecycleState {
    pub const ALL: &'static [Self] = &[
        Self::Detected,
        Self::Active,
        Self::Resolved,
        Self::Superseded,
        Self::Incomplete,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::Active => "active",
            Self::Resolved => "resolved",
            Self::Superseded => "superseded",
            Self::Incomplete => "incomplete",
        }
    }

    /// A resolved, superseded or incomplete anomaly has no further transitions
    /// of its own; only `Detected` and `Active` stay open (§17.3).
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Resolved | Self::Superseded | Self::Incomplete)
    }

    /// The transitions the state diagram of PCAP-SD-005 §17.3 allows:
    /// `Detected -> {Active, Incomplete}`, `Active -> {Resolved, Incomplete,
    /// Superseded}`. Everything else, including staying put, is rejected.
    pub const fn can_follow(self, from: Self) -> bool {
        matches!(
            (from, self),
            (Self::Detected, Self::Active)
                | (Self::Detected, Self::Incomplete)
                | (Self::Active, Self::Resolved)
                | (Self::Active, Self::Incomplete)
                | (Self::Active, Self::Superseded)
        )
    }
}

impl fmt::Display for AnomalyLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A lifecycle standing paired with the anomaly it describes, so a report names
/// both the phenomenon and how it currently reads (§17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalyLifecycle {
    pub anomaly_type: AnomalyType,
    pub state: AnomalyLifecycleState,
}

impl AnomalyLifecycle {
    pub const fn new(anomaly_type: AnomalyType, state: AnomalyLifecycleState) -> Self {
        Self {
            anomaly_type,
            state,
        }
    }

    /// Moves to a new state, refusing a transition the diagram forbids so an
    /// anomaly cannot jump straight from first sight to resolved.
    pub fn transition(&mut self, to: AnomalyLifecycleState) -> Result<(), DomainError> {
        if to.can_follow(self.state) {
            self.state = to;
            Ok(())
        } else {
            Err(DomainError::illegal_transition(
                self.state.as_str(),
                to.as_str(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::category::AnomalyType;

    #[test]
    fn the_open_states_are_detected_and_active() {
        assert!(!AnomalyLifecycleState::Detected.is_final());
        assert!(!AnomalyLifecycleState::Active.is_final());
        for state in [
            AnomalyLifecycleState::Resolved,
            AnomalyLifecycleState::Superseded,
            AnomalyLifecycleState::Incomplete,
        ] {
            assert!(state.is_final(), "{state} closes the anomaly");
        }
    }

    #[test]
    fn only_diagram_transitions_are_allowed() {
        // The five edges of the PCAP-SD-005 §17.3 diagram, stated once each.
        for (from, to) in [
            (
                AnomalyLifecycleState::Detected,
                AnomalyLifecycleState::Active,
            ),
            (
                AnomalyLifecycleState::Detected,
                AnomalyLifecycleState::Incomplete,
            ),
            (
                AnomalyLifecycleState::Active,
                AnomalyLifecycleState::Resolved,
            ),
            (
                AnomalyLifecycleState::Active,
                AnomalyLifecycleState::Incomplete,
            ),
            (
                AnomalyLifecycleState::Active,
                AnomalyLifecycleState::Superseded,
            ),
        ] {
            assert!(to.can_follow(from), "{from} -> {to} is a diagram edge");
        }
        // A detected anomaly is not yet resolved or superseded.
        assert!(!AnomalyLifecycleState::Resolved.can_follow(AnomalyLifecycleState::Detected));
        assert!(!AnomalyLifecycleState::Superseded.can_follow(AnomalyLifecycleState::Detected));
        // Final states go nowhere, and nothing stays put.
        for from in AnomalyLifecycleState::ALL {
            assert!(!from.can_follow(*from), "{from} does not self-transition");
        }
        for to in AnomalyLifecycleState::ALL {
            assert!(
                !to.can_follow(AnomalyLifecycleState::Resolved),
                "resolved leads nowhere, got {to}"
            );
        }
    }

    #[test]
    fn a_lifecycle_walks_the_diagram_or_refuses() {
        let mut zero_window =
            AnomalyLifecycle::new(AnomalyType::TcpZeroWindow, AnomalyLifecycleState::Detected);
        assert!(zero_window
            .transition(AnomalyLifecycleState::Resolved)
            .is_err());
        zero_window
            .transition(AnomalyLifecycleState::Active)
            .expect("detected -> active");
        zero_window
            .transition(AnomalyLifecycleState::Resolved)
            .expect("active -> resolved");
        assert!(matches!(
            zero_window.transition(AnomalyLifecycleState::Active),
            Err(DomainError::IllegalTransition { .. })
        ));
    }
}
