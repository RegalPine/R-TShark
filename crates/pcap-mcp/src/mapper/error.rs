//! Mapping from a typed port error onto the protocol's stable error codes.
//!
//! The classification reads the error *variant*, never its message, so wording in
//! an adapter cannot change what a client sees. The message a client does receive
//! is the adapter's own text with any absolute path reduced to its final
//! component: a refusal has to be explainable without disclosing where the
//! service keeps its files.
use crate::dto::ApiError;
use pcap_ports::{AnalysisError, AnalysisErrorKind};

/// Code, category, retryability and short explanation of one failure class.
struct Class {
    code: &'static str,
    category: &'static str,
    retryable: bool,
    summary: &'static str,
}

const fn class(kind: AnalysisErrorKind) -> Class {
    use AnalysisErrorKind as Kind;
    match kind {
        Kind::InvalidArgument => Class {
            code: "PCAP-001",
            category: "INVALID_ARGUMENT",
            retryable: false,
            summary: "Analysis arguments are invalid",
        },
        Kind::CaptureNotFound => Class {
            code: "PCAP-002",
            category: "CAPTURE_NOT_FOUND",
            retryable: false,
            summary: "Capture resource unavailable",
        },
        Kind::AccessDenied => Class {
            code: "PCAP-003",
            category: "ACCESS_DENIED",
            retryable: false,
            summary: "Capture access denied",
        },
        Kind::UnsupportedFormat => Class {
            code: "PCAP-004",
            category: "UNSUPPORTED_FORMAT",
            retryable: false,
            summary: "Capture format is unsupported",
        },
        Kind::TsharkUnavailable => Class {
            code: "PCAP-005",
            category: "TSHARK_UNAVAILABLE",
            retryable: true,
            summary: "TShark engine is unavailable",
        },
        Kind::ParseFailed => Class {
            code: "PCAP-006",
            category: "PARSE_FAILED",
            retryable: false,
            summary: "Capture parsing failed",
        },
        Kind::TaskNotFound => Class {
            code: "PCAP-007",
            category: "TASK_NOT_FOUND",
            retryable: false,
            summary: "Analysis task not found",
        },
        Kind::TaskNotCancellable => Class {
            code: "PCAP-008",
            category: "TASK_NOT_CANCELLABLE",
            retryable: false,
            summary: "Analysis task cannot be cancelled",
        },
        Kind::Timeout => Class {
            code: "PCAP-009",
            category: "EXECUTION_TIMEOUT",
            retryable: true,
            summary: "Analysis execution timed out",
        },
        Kind::ResourceLimit => Class {
            code: "PCAP-010",
            category: "RESOURCE_LIMIT_EXCEEDED",
            retryable: false,
            summary: "Analysis resource limit exceeded",
        },
        // A stopped analysis is neither an ordinary success nor a failure: the
        // records it did read are reported, and the caller may run it again.
        Kind::Cancelled => Class {
            code: "PCAP-011",
            category: "PARTIAL_RESULT",
            retryable: true,
            summary: "Analysis was cancelled and reports only what it read",
        },
        Kind::Internal => Class {
            code: "PCAP-012",
            category: "INTERNAL_ERROR",
            retryable: false,
            summary: "Analysis could not be completed",
        },
    }
}

/// Builds the protocol error for one port failure.
pub fn classify(error: &AnalysisError) -> ApiError {
    let kind = error.kind();
    let bound = class(kind);
    let detail = detail_of(error);
    let message = match detail {
        Some(text) if !text.is_empty() => format!("{}: {}", bound.summary, sanitize(&text)),
        _ => bound.summary.to_owned(),
    };
    ApiError::new(bound.code, bound.category, message, bound.retryable)
}

/// The adapter's own explanation, when the variant carries one.
fn detail_of(error: &AnalysisError) -> Option<String> {
    match error {
        AnalysisError::InvalidArgument(text)
        | AnalysisError::CaptureNotFound(text)
        | AnalysisError::AccessDenied(text)
        | AnalysisError::UnsupportedFormat(text)
        | AnalysisError::TsharkUnavailable(text)
        | AnalysisError::ParseFailed(text)
        | AnalysisError::ResourceLimit(text)
        | AnalysisError::TaskNotCancellable(text)
        | AnalysisError::Internal(text) => Some(text.clone()),
        AnalysisError::Timeout | AnalysisError::Cancelled | AnalysisError::TaskNotFound => None,
    }
}

/// Redacts absolute paths, which the protocol contract forbids exposing.
///
/// Each whitespace-separated word that starts with `/` keeps only its final
/// component, so `no such file: /srv/captures/a.pcap` becomes
/// `no such file: a.pcap` while a relative capture identifier stays verbatim.
fn sanitize(text: &str) -> String {
    text.split_whitespace()
        .map(reduce_path)
        .collect::<Vec<_>>()
        .join(" ")
}

fn reduce_path(word: &str) -> &str {
    if !word.starts_with('/') {
        return word;
    }
    // The last non-empty component, with trailing punctuation left attached so
    // the sentence around it still reads correctly.
    word.split('/')
        .rfind(|part| !part.is_empty())
        .unwrap_or("[path]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_reaches_its_contracted_code() {
        let cases = [
            (AnalysisError::InvalidArgument("x".into()), "PCAP-001"),
            (AnalysisError::CaptureNotFound("x".into()), "PCAP-002"),
            (AnalysisError::AccessDenied("x".into()), "PCAP-003"),
            (AnalysisError::UnsupportedFormat("x".into()), "PCAP-004"),
            (AnalysisError::TsharkUnavailable("x".into()), "PCAP-005"),
            (AnalysisError::ParseFailed("x".into()), "PCAP-006"),
            (AnalysisError::TaskNotFound, "PCAP-007"),
            (AnalysisError::TaskNotCancellable("x".into()), "PCAP-008"),
            (AnalysisError::Timeout, "PCAP-009"),
            (AnalysisError::ResourceLimit("x".into()), "PCAP-010"),
            (AnalysisError::Cancelled, "PCAP-011"),
            (AnalysisError::Internal("x".into()), "PCAP-012"),
        ];
        for (error, code) in cases {
            let payload = classify(&error);
            assert_eq!(payload.code, code, "{error}");
            assert!(!payload.category.is_empty(), "{error}");
        }
    }

    #[test]
    fn only_a_transient_failure_is_retryable() {
        assert!(classify(&AnalysisError::Timeout).retryable);
        assert!(classify(&AnalysisError::TsharkUnavailable("x".into())).retryable);
        assert!(classify(&AnalysisError::Cancelled).retryable);
        assert!(!classify(&AnalysisError::InvalidArgument("x".into())).retryable);
        assert!(!classify(&AnalysisError::AccessDenied("x".into())).retryable);
    }

    #[test]
    fn wording_never_changes_the_classification() {
        // The removed string heuristics would have read this as a timeout.
        let payload = classify(&AnalysisError::ParseFailed(
            "timed out reading frame 12".into(),
        ));
        assert_eq!(payload.code, "PCAP-006");
        assert!(!payload.retryable);
        assert!(payload.message.contains("timed out reading frame 12"));
    }

    #[test]
    fn an_absolute_path_never_reaches_the_client() {
        let payload = classify(&AnalysisError::CaptureNotFound(
            "no such capture: /srv/captures/inner/secret.pcap".into(),
        ));
        assert_eq!(
            payload.message,
            "Capture resource unavailable: no such capture: secret.pcap"
        );
        assert!(!payload.message.contains("/srv"), "{}", payload.message);
    }

    #[test]
    fn a_relative_identifier_is_kept_verbatim() {
        let payload = classify(&AnalysisError::InvalidArgument(
            "capture_id captures/a.pcap is too long".into(),
        ));
        assert!(
            payload
                .message
                .contains("captures/a.pcap is too long".split(" ").next().unwrap()),
            "{}",
            payload.message
        );
        assert!(
            payload.message.contains("captures/a.pcap"),
            "{}",
            payload.message
        );
    }

    #[test]
    fn a_bare_variant_explains_itself_without_a_suffix() {
        assert_eq!(
            classify(&AnalysisError::Timeout).message,
            "Analysis execution timed out"
        );
        assert_eq!(
            classify(&AnalysisError::TaskNotFound).message,
            "Analysis task not found"
        );
    }

    #[test]
    fn a_path_that_is_only_a_root_still_redacts() {
        assert_eq!(reduce_path("/"), "[path]");
    }
}
