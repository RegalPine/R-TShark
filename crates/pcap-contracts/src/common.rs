//! Request pieces shared by several use cases.

/// Half-open time window `[start, end)`, carried as RFC 3339 text.
///
/// Only the boundaries a client actually stated are present; a missing end is
/// not silently turned into "now", because that would make the same request
/// return different records later.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeRange {
    pub start: Option<String>,
    pub end: Option<String>,
}

impl TimeRange {
    pub fn new(start: impl Into<String>, end: Option<String>) -> Self {
        Self {
            start: Some(start.into()),
            end,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.start.is_none() && self.end.is_none()
    }
}

/// Pagination request: zero-based offset and positive limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageRequest {
    pub offset: u64,
    pub limit: u64,
}

impl PageRequest {
    pub const fn new(offset: u64, limit: u64) -> Self {
        Self { offset, limit }
    }
}

/// Communication partner a client named as `address` or `address:port`.
///
/// The text is kept exactly as stated; the server validates it and then builds
/// the engine expression itself, so no client string is ever concatenated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointSelector {
    raw: String,
}

impl EndpointSelector {
    pub fn new(raw: impl Into<String>) -> Self {
        Self { raw: raw.into() }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn into_raw(self) -> String {
        self.raw
    }
}

/// Reference to an already accepted analysis task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskRequest {
    pub task_id: String,
}

impl TaskRequest {
    pub fn new(task_id: impl Into<String>) -> Self {
        Self {
            task_id: task_id.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_window_stays_absent() {
        assert!(TimeRange::default().is_empty());
        let open_end = TimeRange::new("2026-11-20T08:00:00Z", None);
        assert!(!open_end.is_empty());
        assert_eq!(open_end.end, None);
    }

    #[test]
    fn endpoint_text_round_trips() {
        let endpoint = EndpointSelector::new("192.0.2.10:443");
        assert_eq!(endpoint.as_str(), "192.0.2.10:443");
        assert_eq!(endpoint.clone().into_raw(), "192.0.2.10:443");
        assert_eq!(EndpointSelector::default().as_str(), "");
    }

    #[test]
    fn pages_carry_both_bounds() {
        assert_eq!(
            PageRequest::new(10, 5),
            PageRequest {
                offset: 10,
                limit: 5
            }
        );
        assert_eq!(TaskRequest::new("task-1").task_id, "task-1");
    }
}
