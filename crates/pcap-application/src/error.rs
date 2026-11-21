//! Error helpers shared by the use cases.
//!
//! Port errors already classify every IO failure, so the application layer only
//! has to translate domain invariant violations into the same vocabulary. A
//! broken value never becomes an internal mystery: it is reported as the invalid
//! argument that it is.
use pcap_domain::DomainError;
use pcap_ports::AnalysisError;

/// Translates a domain invariant violation into a port-level error.
pub fn domain_error(error: DomainError) -> AnalysisError {
    match error {
        DomainError::Empty { field } => AnalysisError::InvalidArgument(format!("{field} is empty")),
        DomainError::FieldOutOfRange { field, minimum } => {
            AnalysisError::InvalidArgument(format!("{field} must be at least {minimum}"))
        }
        DomainError::InvalidTimestamp(raw) => {
            AnalysisError::InvalidArgument(format!("invalid timestamp: {raw}"))
        }
        // A value the domain refuses is a bad argument, described by the field
        // that rejected it rather than by the caller's intentions.
        DomainError::InvalidValue { field, value } => {
            AnalysisError::InvalidArgument(format!("{field} is not a valid value: {value}"))
        }
        DomainError::IdenticalFlowEndpoints => {
            AnalysisError::InvalidArgument("flow endpoints must be distinct".into())
        }
        // A rejected state transition means the service asked the model to
        // rewrite history, which is a defect here rather than a client error.
        DomainError::IllegalTransition { from, to } => {
            AnalysisError::Internal(format!("illegal task transition from {from} to {to}"))
        }
    }
}

/// Runs a domain computation and maps its error into the port vocabulary.
pub fn from_domain<T>(result: Result<T, DomainError>) -> Result<T, AnalysisError> {
    result.map_err(domain_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_values_become_invalid_arguments() {
        assert_eq!(
            domain_error(DomainError::field_out_of_range("frame number", 1)),
            AnalysisError::InvalidArgument("frame number must be at least 1".into())
        );
        assert_eq!(
            domain_error(DomainError::InvalidTimestamp("abc".into())),
            AnalysisError::InvalidArgument("invalid timestamp: abc".into())
        );
        assert_eq!(
            domain_error(DomainError::IdenticalFlowEndpoints),
            AnalysisError::InvalidArgument("flow endpoints must be distinct".into())
        );
        assert_eq!(
            domain_error(DomainError::empty("capture resource id")),
            AnalysisError::InvalidArgument("capture resource id is empty".into())
        );
        assert_eq!(
            domain_error(DomainError::invalid_value("content hash", "zz".into())),
            AnalysisError::InvalidArgument("content hash is not a valid value: zz".into())
        );
    }

    #[test]
    fn a_rejected_transition_is_a_service_defect() {
        let error = domain_error(DomainError::illegal_transition("completed", "running"));
        assert_eq!(
            error,
            AnalysisError::Internal("illegal task transition from completed to running".into())
        );
    }

    #[test]
    fn values_pass_through_unchanged() {
        assert_eq!(from_domain(Ok::<u64, DomainError>(7)).expect("value"), 7);
    }
}
