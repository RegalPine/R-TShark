//! The timeline aggregate (PCAP-SD-007 §4.1): one analysis or diagnosis's
//! time-ordered event set, with the span it covers and the quality its
//! provenance earns.
//!
//! Ordering itself is the infrastructure engine's job (PCAP-PLAN-001 DR-020:
//! the timeline sorts facts, it never infers causes); this aggregate keeps
//! the ordered result. The span it reports is derived from what its events
//! carry — a time the events do not show is never invented here (§5.3).
use crate::{DomainError, PacketTimestamp, TimelineEvent, TimelineQuality, TimelineScope};
use std::fmt;

/// Identifier of one timeline (§4.1's `timeline_id`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimelineId(String);

impl TimelineId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("timeline id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TimelineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The timeline aggregate (PCAP-SD-007 §4.1). Events from different scopes
/// never share a timeline: the scope names which entity's story this is
/// (§4.5), so two sessions' facts stay two stories, not one blended one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timeline {
    pub timeline_id: TimelineId,
    /// The analysis (or diagnosis) run the timeline belongs to.
    pub analysis_id: String,
    /// The capture the events came from. Packet numbers across timelines of
    /// different captures never mix (SD-007 §13.2).
    pub capture_id: String,
    pub scope: TimelineScope,
    /// The events, in the order the builder established (§5.2's four keys).
    pub events: Vec<TimelineEvent>,
    /// The earliest time an event carries; `None` when no event is timed.
    pub start_time: Option<PacketTimestamp>,
    /// The latest time an event carries; `None` when no event is timed.
    pub end_time: Option<PacketTimestamp>,
    /// How reliably the order was established (§6.1). Never read as a
    /// diagnostic confidence (§6.2).
    pub quality: TimelineQuality,
}

impl Timeline {
    /// Assembles a timeline from already-ordered events and derives the span
    /// from what they carry. The event list may be empty: a capture whose
    /// timeline is empty is stated, not hidden.
    pub fn new(
        timeline_id: TimelineId,
        analysis_id: impl Into<String>,
        capture_id: impl Into<String>,
        scope: TimelineScope,
        events: Vec<TimelineEvent>,
        quality: TimelineQuality,
    ) -> Result<Self, DomainError> {
        let analysis_id = analysis_id.into();
        let capture_id = capture_id.into();
        if analysis_id.trim().is_empty() {
            return Err(DomainError::empty("analysis id"));
        }
        if capture_id.trim().is_empty() {
            return Err(DomainError::empty("capture id"));
        }
        let start_time = events.iter().filter_map(|event| event.timestamp).min();
        let end_time = events.iter().filter_map(|event| event.timestamp).max();
        Ok(Self {
            timeline_id,
            analysis_id,
            capture_id,
            scope,
            events,
            start_time,
            end_time,
            quality,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnomalyEntityReference, EventSource, EventType, Severity, TimelineEventId};

    fn timed_event(number: u64, seconds: i64) -> TimelineEvent {
        TimelineEvent::new(
            TimelineEventId::new(format!("evt-{number:04}")).expect("valid id"),
            Some(PacketTimestamp {
                seconds,
                nanoseconds: 0,
            }),
            EventType::DiagnosticCompleted,
            EventSource::Diagnostic,
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
            format!("event {number}"),
            Vec::new(),
            Severity::Info,
            crate::ConfidenceLevel::Low,
            number,
        )
        .expect("a stated fact")
    }

    #[test]
    fn timeline_ids_reject_blank_values() {
        assert!(matches!(
            TimelineId::new(""),
            Err(DomainError::Empty { .. })
        ));
        assert_eq!(
            TimelineId::new("timeline-01")
                .expect("valid id")
                .to_string(),
            "timeline-01"
        );
    }

    #[test]
    fn the_span_is_derived_from_the_events_it_carries() {
        let timeline = Timeline::new(
            TimelineId::new("timeline-01").expect("valid id"),
            "analysis-01",
            "a.pcap",
            TimelineScope::Capture,
            vec![timed_event(1, 145), timed_event(2, 100)],
            TimelineQuality::High,
        )
        .expect("valid timeline");
        // The span comes from the events, not from a declared range: min 100,
        // max 145, whatever the input order was.
        assert_eq!(timeline.start_time.map(|t| t.seconds), Some(100));
        assert_eq!(timeline.end_time.map(|t| t.seconds), Some(145));
    }

    #[test]
    fn an_untimed_timeline_states_no_span() {
        let timeline = Timeline::new(
            TimelineId::new("timeline-02").expect("valid id"),
            "analysis-01",
            "a.pcap",
            TimelineScope::Capture,
            Vec::new(),
            TimelineQuality::Unreliable,
        )
        .expect("valid timeline");
        assert!(timeline.events.is_empty());
        assert_eq!(timeline.start_time, None);
        assert_eq!(timeline.end_time, None);
    }

    #[test]
    fn blank_ids_are_refused() {
        let id = TimelineId::new("timeline-03").expect("valid id");
        assert!(matches!(
            Timeline::new(
                id,
                "  ",
                "a.pcap",
                TimelineScope::Capture,
                Vec::new(),
                TimelineQuality::Low
            ),
            Err(DomainError::Empty { .. })
        ));
    }
}
