//! Typed port-level error. Classification must never rely on message matching.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnalysisError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("capture not found: {0}")]
    CaptureNotFound(String),
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("tshark unavailable: {0}")]
    TsharkUnavailable(String),
    #[error("parse failed: {0}")]
    ParseFailed(String),
    #[error("execution timed out")]
    Timeout,
    #[error("execution cancelled")]
    Cancelled,
    #[error("resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("task not found")]
    TaskNotFound,
    #[error("task not cancellable: {0}")]
    TaskNotCancellable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl AnalysisErrorKind {
    /// Stable snake-case name, used for log fields and protocol categories.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::CaptureNotFound => "capture_not_found",
            Self::AccessDenied => "access_denied",
            Self::UnsupportedFormat => "unsupported_format",
            Self::TsharkUnavailable => "tshark_unavailable",
            Self::ParseFailed => "parse_failed",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::ResourceLimit => "resource_limit",
            Self::TaskNotFound => "task_not_found",
            Self::TaskNotCancellable => "task_not_cancellable",
            Self::Internal => "internal",
        }
    }
}

/// Stable classification used when mapping errors onto protocol error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalysisErrorKind {
    InvalidArgument,
    CaptureNotFound,
    AccessDenied,
    UnsupportedFormat,
    TsharkUnavailable,
    ParseFailed,
    Timeout,
    Cancelled,
    ResourceLimit,
    TaskNotFound,
    TaskNotCancellable,
    Internal,
}

impl AnalysisError {
    pub fn kind(&self) -> AnalysisErrorKind {
        match self {
            Self::InvalidArgument(_) => AnalysisErrorKind::InvalidArgument,
            Self::CaptureNotFound(_) => AnalysisErrorKind::CaptureNotFound,
            Self::AccessDenied(_) => AnalysisErrorKind::AccessDenied,
            Self::UnsupportedFormat(_) => AnalysisErrorKind::UnsupportedFormat,
            Self::TsharkUnavailable(_) => AnalysisErrorKind::TsharkUnavailable,
            Self::ParseFailed(_) => AnalysisErrorKind::ParseFailed,
            Self::Timeout => AnalysisErrorKind::Timeout,
            Self::Cancelled => AnalysisErrorKind::Cancelled,
            Self::ResourceLimit(_) => AnalysisErrorKind::ResourceLimit,
            Self::TaskNotFound => AnalysisErrorKind::TaskNotFound,
            Self::TaskNotCancellable(_) => AnalysisErrorKind::TaskNotCancellable,
            Self::Internal(_) => AnalysisErrorKind::Internal,
        }
    }

    /// True when a stopped analysis may still report the records it did read.
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Timeout | Self::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::{AnalysisError, AnalysisErrorKind::*};

    #[test]
    fn each_variant_classifies_to_its_own_kind() {
        let cases = [
            (AnalysisError::InvalidArgument("x".into()), InvalidArgument),
            (AnalysisError::CaptureNotFound("x".into()), CaptureNotFound),
            (AnalysisError::AccessDenied("x".into()), AccessDenied),
            (
                AnalysisError::UnsupportedFormat("x".into()),
                UnsupportedFormat,
            ),
            (
                AnalysisError::TsharkUnavailable("x".into()),
                TsharkUnavailable,
            ),
            (AnalysisError::ParseFailed("x".into()), ParseFailed),
            (AnalysisError::Timeout, Timeout),
            (AnalysisError::Cancelled, Cancelled),
            (AnalysisError::ResourceLimit("x".into()), ResourceLimit),
            (AnalysisError::TaskNotFound, TaskNotFound),
            (
                AnalysisError::TaskNotCancellable("x".into()),
                TaskNotCancellable,
            ),
            (AnalysisError::Internal("x".into()), Internal),
        ];
        for (error, expected) in cases {
            assert_eq!(error.kind(), expected, "classification of {error:?}");
        }
    }

    #[test]
    fn message_text_never_influences_classification() {
        // Wording that the removed string heuristics would have misread stays typed.
        let error = AnalysisError::ParseFailed("timed out while reading frame number".into());
        assert_eq!(error.kind(), ParseFailed);
    }

    #[test]
    fn only_timeout_and_cancellation_allow_partial_results() {
        assert!(AnalysisError::Timeout.is_stopped());
        assert!(AnalysisError::Cancelled.is_stopped());
        assert!(!AnalysisError::ParseFailed("bad record".into()).is_stopped());
        assert!(!AnalysisError::AccessDenied("outside root".into()).is_stopped());
    }
}
