//! Timeline quality (PCAP-SD-007 §6): how reliably a timeline establishes
//! order and association.
//!
//! This grade speaks about the *timeline*, never about a fault. §6.2 forbids
//! mixing it with diagnostic confidence — a HIGH-quality timeline under an
//! INDETERMINATE diagnosis stays exactly that combination, because the first
//! says "the order we saw is dependable" and the second says "what we saw
//! does not decide between the hypotheses".
use std::fmt;

/// How reliably the timeline establishes order and association (§6.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TimelineQuality {
    /// Time and association are complete; the order is dependable.
    #[default]
    High,
    /// Local time or association limits exist.
    Medium,
    /// Many events are missing or the time precision is thin.
    Low,
    /// The timeline cannot be established reliably at all.
    Unreliable,
}

impl TimelineQuality {
    /// The four §6.1 levels, in descending reliability.
    pub const ALL: &'static [Self] = &[Self::High, Self::Medium, Self::Low, Self::Unreliable];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Unreliable => "UNRELIABLE",
        }
    }
}

impl fmt::Display for TimelineQuality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quality_levels_are_the_specification_labels() {
        assert_eq!(TimelineQuality::ALL.len(), 4);
        assert_eq!(TimelineQuality::default(), TimelineQuality::High);
        assert_eq!(TimelineQuality::Medium.as_str(), "MEDIUM");
        assert_eq!(TimelineQuality::Unreliable.to_string(), "UNRELIABLE");
    }

    #[test]
    fn quality_is_not_confidence() {
        // §6.2: TimelineQuality must never be read as diagnostic confidence.
        // The two vocabularies share no conversion: a grade is a statement
        // about the order of facts, a confidence is one about a conclusion.
        // The proof here is structural: the enum has no From<ConfidenceLevel>
        // and the values are spelled differently ("HIGH" vs "High" bands of
        // the confidence ladder).
        assert_ne!(TimelineQuality::High.as_str(), "High");
        assert_ne!(TimelineQuality::Low.as_str(), "LOW_CONFIDENCE");
    }
}
