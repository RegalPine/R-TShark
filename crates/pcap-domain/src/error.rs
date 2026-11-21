//! Errors raised by domain invariants. The domain never performs IO, so these
//! describe values that cannot exist rather than operations that failed.

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    #[error("{field} must not be empty")]
    Empty { field: &'static str },
    #[error("{field} must be at least {minimum}")]
    FieldOutOfRange { field: &'static str, minimum: u64 },
    #[error("invalid capture timestamp: {0}")]
    InvalidTimestamp(String),
    #[error("{field} is not a valid value: {value}")]
    InvalidValue { field: &'static str, value: String },
    #[error("cannot move from {from} to {to}")]
    IllegalTransition {
        from: &'static str,
        to: &'static str,
    },
    #[error("flow endpoints must be distinct")]
    IdenticalFlowEndpoints,
}

impl DomainError {
    pub fn empty(field: &'static str) -> Self {
        Self::Empty { field }
    }

    pub fn field_out_of_range(field: &'static str, minimum: u64) -> Self {
        Self::FieldOutOfRange { field, minimum }
    }

    pub fn invalid_timestamp(raw: String) -> Self {
        Self::InvalidTimestamp(raw)
    }

    pub fn invalid_value(field: &'static str, value: String) -> Self {
        Self::InvalidValue { field, value }
    }

    pub fn illegal_transition(from: &'static str, to: &'static str) -> Self {
        Self::IllegalTransition { from, to }
    }
}

#[cfg(test)]
mod tests {
    use super::DomainError;

    #[test]
    fn messages_name_the_broken_invariant() {
        assert_eq!(
            DomainError::empty("capture resource id").to_string(),
            "capture resource id must not be empty"
        );
        assert_eq!(
            DomainError::field_out_of_range("frame number", 1).to_string(),
            "frame number must be at least 1"
        );
        assert_eq!(
            DomainError::illegal_transition("completed", "running").to_string(),
            "cannot move from completed to running"
        );
    }
}
