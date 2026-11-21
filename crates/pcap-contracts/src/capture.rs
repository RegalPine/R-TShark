//! Capture-facing requests.

/// Identification of one capture resource, as the client named it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureRequest {
    pub capture_id: String,
}

impl CaptureRequest {
    pub fn new(capture_id: impl Into<String>) -> Self {
        Self {
            capture_id: capture_id.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_identifier_is_kept_verbatim() {
        assert_eq!(
            CaptureRequest::new(" captures/a.pcap ").capture_id,
            " captures/a.pcap "
        );
    }
}
