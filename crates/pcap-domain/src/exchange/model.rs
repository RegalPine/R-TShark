//! The vocabulary that describes one reconstructed request/response
//! interaction. State and quality are independent: a completed exchange can
//! still be of partial quality because a field could not be parsed
//! (PCAP-SD-004 §2.3~§2.4).
//!
//! The reconstruction itself arrives with A2 (PCAP-PLAN-001 A2.1~A2.5).
use crate::DomainError;
use std::fmt;

/// Identifier of one interaction inside one capture, assigned by the exchange
/// engine and referenced by evidence and findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExchangeId(u64);

impl ExchangeId {
    /// Interactions are numbered from one, so zero is not a usable identifier.
    pub fn new(value: u64) -> Result<Self, DomainError> {
        if value == 0 {
            Err(DomainError::field_out_of_range("exchange id", 1))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ExchangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// How far an interaction was observed (PCAP-SD-004 §2.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExchangeState {
    /// A protocol message was observed, nothing more.
    #[default]
    Observed,
    /// A request or interaction start was seen and later messages are awaited.
    Pending,
    /// A message satisfying the completion condition was observed.
    Completed,
    /// The protocol explicitly refused the interaction; refusal evidence is
    /// required, absence of a response is not refusal.
    Rejected,
    /// The observation window passed the configured threshold. This is an
    /// analytical conclusion, not proof that the peer failed.
    TimedOut,
    /// The capture ended or the data was insufficient to correlate. It does
    /// not mean the peer never responded.
    Incomplete,
    /// Several correlation targets remained possible.
    Ambiguous,
}

impl ExchangeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::TimedOut => "timed_out",
            Self::Incomplete => "incomplete",
            Self::Ambiguous => "ambiguous",
        }
    }

    /// Only a terminal state may be archived; `Pending` stays under the
    /// resource limits of PCAP-SD-004 §10.5 until the capture is exhausted.
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Observed | Self::Pending)
    }
}

impl fmt::Display for ExchangeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How trustworthy the correlation behind a state is (PCAP-SD-004 §2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExchangeQuality {
    /// Every message and field needed for the state was parsed.
    #[default]
    Complete,
    /// Some message or field was missing or unparsable.
    Partial,
    /// The capture did not contain the whole interaction.
    IncompleteCapture,
    /// Encryption hid the evidence that would confirm the outcome.
    EncryptedVisibilityLimited,
    /// More than one correlation candidate survived.
    AmbiguousCorrelation,
    /// A message was present but malformed.
    Malformed,
}

impl ExchangeQuality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::IncompleteCapture => "incomplete_capture",
            Self::EncryptedVisibilityLimited => "encrypted_visibility_limited",
            Self::AmbiguousCorrelation => "ambiguous_correlation",
            Self::Malformed => "malformed",
        }
    }
}

impl fmt::Display for ExchangeQuality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_ids_start_at_one() {
        assert!(matches!(
            ExchangeId::new(0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
        let id = ExchangeId::new(7).expect("valid exchange id");
        assert_eq!(id.get(), 7);
        assert_eq!(id.to_string(), "7");
    }

    #[test]
    fn state_labels_are_the_specification_names() {
        let cases = [
            (ExchangeState::Observed, "observed"),
            (ExchangeState::Pending, "pending"),
            (ExchangeState::Completed, "completed"),
            (ExchangeState::Rejected, "rejected"),
            (ExchangeState::TimedOut, "timed_out"),
            (ExchangeState::Incomplete, "incomplete"),
            (ExchangeState::Ambiguous, "ambiguous"),
        ];
        for (state, label) in cases {
            assert_eq!(state.as_str(), label);
            assert_eq!(state.to_string(), label);
        }
        assert_eq!(ExchangeState::default(), ExchangeState::Observed);
    }

    #[test]
    fn only_waiting_states_are_non_terminal() {
        assert!(!ExchangeState::Observed.is_terminal());
        assert!(!ExchangeState::Pending.is_terminal());
        for state in [
            ExchangeState::Completed,
            ExchangeState::Rejected,
            ExchangeState::TimedOut,
            ExchangeState::Incomplete,
            ExchangeState::Ambiguous,
        ] {
            assert!(state.is_terminal(), "{state} must be terminal");
        }
    }

    #[test]
    fn quality_is_stated_apart_from_state() {
        // A completed exchange may still be partial: state never implies quality.
        let state = ExchangeState::Completed;
        let quality = ExchangeQuality::EncryptedVisibilityLimited;
        assert_eq!(state.as_str(), "completed");
        assert_eq!(quality.as_str(), "encrypted_visibility_limited");
        assert_eq!(ExchangeQuality::default(), ExchangeQuality::Complete);
    }
}
