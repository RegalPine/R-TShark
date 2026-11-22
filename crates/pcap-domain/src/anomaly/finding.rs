//! One rule's output about one entity, before aggregation (PCAP-SD-005 §4.2).
//! A finding names the rule and rule-set version that produced it, so a
//! conclusion can be re-checked after a threshold moved (§5, §6.4), and it
//! cites evidence by reference instead of restating packet bytes (§16.1).
//!
//! [`RuleHit`] is what a domain rule predicate returns: the same content
//! without an identifier, because assigning finding ids is the application
//! orchestrator's job once all rules have spoken in a deterministic order.
use super::category::AnomalyType;
use super::confidence::Confidence;
use super::counter_evidence::CounterEvidence;
use super::entity::AnomalyEntityReference;
use super::rule::{RuleId, RuleVersion};
use super::severity::Severity;
use crate::evidence::reference::EvidenceRef;
use crate::packet::observation::PacketTimestamp;
use crate::DomainError;
use std::collections::BTreeMap;
use std::fmt;

/// Identifier of one finding inside a task, assigned from one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FindingId(u64);

impl FindingId {
    pub fn new(value: u64) -> Result<Self, DomainError> {
        if value == 0 {
            Err(DomainError::field_out_of_range("finding id", 1))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn from_count(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The quality of a finding's support (PCAP-SD-005 §18.1). It is stated apart
/// from severity and confidence: a finding can be severe yet only partially
/// supported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FindingQuality {
    /// Every input the rule needed was present.
    #[default]
    Complete,
    /// Some input was missing but the finding still stands.
    Partial,
    /// The inputs were too thin for a real judgement; recorded, never "normal".
    InsufficientData,
    /// More than one reading of the evidence survived.
    Ambiguous,
}

impl FindingQuality {
    pub const ALL: &'static [Self] = &[
        Self::Complete,
        Self::Partial,
        Self::InsufficientData,
        Self::Ambiguous,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::InsufficientData => "insufficient_data",
            Self::Ambiguous => "ambiguous",
        }
    }

    /// Whether a finding of this quality may support an anomaly. An
    /// insufficient-data finding is recorded for coverage but stands alone.
    pub const fn supports_conclusion(self) -> bool {
        matches!(self, Self::Complete | Self::Partial)
    }
}

impl fmt::Display for FindingQuality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed quantity a rule attaches to its finding, so a report can print the
/// number that tripped the rule rather than only the verdict.
#[derive(Clone, Debug, PartialEq)]
pub enum AttributeValue {
    Count(u64),
    Micros(u64),
    Millis(u64),
    Bytes(u64),
    Ratio(f64),
    Code(u32),
    Text(String),
    Flag(bool),
}

/// Rule-specific supporting numbers, keyed by a fixed vocabulary so the map
/// stays bounded and its iteration order is deterministic.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnomalyAttributes {
    values: BTreeMap<&'static str, AttributeValue>,
}

impl AnomalyAttributes {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: &'static str, value: AttributeValue) -> &mut Self {
        self.values.insert(key, value);
        self
    }

    pub fn count(&mut self, key: &'static str, value: u64) -> &mut Self {
        self.insert(key, AttributeValue::Count(value))
    }

    pub fn micros(&mut self, key: &'static str, value: u64) -> &mut Self {
        self.insert(key, AttributeValue::Micros(value))
    }

    pub fn ratio(&mut self, key: &'static str, value: f64) -> &mut Self {
        self.insert(key, AttributeValue::Ratio(value))
    }

    pub fn code(&mut self, key: &'static str, value: u32) -> &mut Self {
        self.insert(key, AttributeValue::Code(value))
    }

    pub fn get(&self, key: &str) -> Option<&AttributeValue> {
        self.values.get(key)
    }

    /// Adds the entries of `other` whose keys this map does not carry yet. A
    /// judge states a partial finding's limitation on the hit itself, and the
    /// numbers a predicate attaches afterwards must not silence it (§16.2).
    pub fn fill_absent_from(&mut self, other: &Self) -> &mut Self {
        for (key, value) in &other.values {
            if !self.values.contains_key(key) {
                self.values.insert(*key, value.clone());
            }
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// The keys in deterministic (sorted) order, for stable rendering.
    pub fn keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.values.keys().copied()
    }
}

/// What a domain rule predicate produced, before it becomes a numbered
/// finding. The rule set version is carried so a hit is never divorced from
/// the thresholds that made it (PCAP-SD-005 §5, SD-047).
#[derive(Clone, Debug, PartialEq)]
pub struct RuleHit {
    pub rule_id: RuleId,
    pub rule_version: RuleVersion,
    pub anomaly_type: AnomalyType,
    pub severity: Severity,
    pub confidence: Confidence,
    pub affected_entity: AnomalyEntityReference,
    pub observed_at: Option<PacketTimestamp>,
    pub description: String,
    pub evidence: Vec<EvidenceRef>,
    /// What weighs against the conclusion, recorded beside it rather than in
    /// place of it (§16.5).
    pub counter_evidence: Vec<CounterEvidence>,
    pub quality: FindingQuality,
    pub attributes: AnomalyAttributes,
}

impl RuleHit {
    /// A hit with the confidence and quality a plain single-evidence detection
    /// carries; rules override the pieces that differ.
    pub fn new(
        rule_id: RuleId,
        rule_version: RuleVersion,
        anomaly_type: AnomalyType,
        severity: Severity,
        affected_entity: AnomalyEntityReference,
        description: impl Into<String>,
    ) -> Self {
        Self {
            rule_id,
            rule_version,
            anomaly_type,
            severity,
            confidence: Confidence::new(0.75, Vec::new()),
            affected_entity,
            observed_at: None,
            description: description.into(),
            evidence: Vec::new(),
            counter_evidence: Vec::new(),
            quality: FindingQuality::Complete,
            attributes: AnomalyAttributes::new(),
        }
    }

    pub fn confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    pub fn observed_at(mut self, at: Option<PacketTimestamp>) -> Self {
        self.observed_at = at;
        self
    }

    pub fn quality(mut self, quality: FindingQuality) -> Self {
        self.quality = quality;
        self
    }

    pub fn evidence(mut self, evidence: Vec<EvidenceRef>) -> Self {
        self.evidence = evidence;
        self
    }

    pub fn add_evidence(&mut self, evidence: EvidenceRef) -> &mut Self {
        self.evidence.push(evidence);
        self
    }

    /// Records what weighs against this hit. It never removes the evidence that
    /// supports it and never lowers the hit's own confidence: the confidence and
    /// the standing of the conclusion are recomputed from both sides when the
    /// findings are gathered, which is what keeps the audit trail honest
    /// (§16.5, §14).
    pub fn add_counter_evidence(&mut self, counter: CounterEvidence) -> &mut Self {
        self.counter_evidence.push(counter);
        self
    }

    /// The whole record of what weighs against this hit, in the order it was
    /// gathered.
    #[must_use]
    pub fn counter_evidence(mut self, counter: Vec<CounterEvidence>) -> Self {
        self.counter_evidence = counter;
        self
    }

    /// Records one more thing that weighs against this hit, keeping the ones it
    /// already carried.
    #[must_use]
    pub fn with_counter_evidence(mut self, counter: CounterEvidence) -> Self {
        self.counter_evidence.push(counter);
        self
    }

    pub fn attributes(mut self, attributes: AnomalyAttributes) -> Self {
        self.attributes.fill_absent_from(&attributes);
        self
    }
}

/// One numbered finding: a `RuleHit` plus the identifier the orchestrator gave
/// it, matching PCAP-SD-005 §4.2 field for field.
#[derive(Clone, Debug, PartialEq)]
pub struct AnomalyFinding {
    pub finding_id: FindingId,
    pub rule_id: RuleId,
    pub rule_version: RuleVersion,
    pub anomaly_type: AnomalyType,
    pub severity: Severity,
    pub confidence: Confidence,
    pub detected_at: Option<PacketTimestamp>,
    pub observed_time_range: Option<(PacketTimestamp, PacketTimestamp)>,
    pub affected_entity: AnomalyEntityReference,
    pub description: String,
    pub explanation: String,
    pub evidence: Vec<EvidenceRef>,
    /// Carried over from the hit unchanged: a finding is never dropped because
    /// something weighs against it (§16.5).
    pub counter_evidence: Vec<CounterEvidence>,
    pub quality: FindingQuality,
    pub attributes: AnomalyAttributes,
}

impl AnomalyFinding {
    /// Turns a hit into a finding under a given id, explaining the verdict with
    /// the rule name and the affected entity by default.
    pub fn from_hit(finding_id: FindingId, hit: RuleHit) -> Self {
        let explanation = format!(
            "{} reported {} on {}",
            hit.rule_id,
            hit.anomaly_type,
            hit.affected_entity.kind()
        );
        // A single-observation hit opens a window that starts and ends at the
        // stamp it carries; a rule spanning two stamps records the range in
        // `attributes` until A3.9 widens it.
        let observed_time_range = hit.observed_at.map(|at| (at, at));
        Self {
            finding_id,
            rule_id: hit.rule_id,
            rule_version: hit.rule_version,
            anomaly_type: hit.anomaly_type,
            severity: hit.severity,
            confidence: hit.confidence,
            detected_at: hit.observed_at,
            observed_time_range,
            affected_entity: hit.affected_entity,
            description: hit.description,
            explanation,
            evidence: hit.evidence,
            counter_evidence: hit.counter_evidence,
            quality: hit.quality,
            attributes: hit.attributes,
        }
    }

    /// The deduplication identity of this finding (PCAP-SD-005 §15.2): the
    /// anomaly type, the affected entity as its typed reference rather than a
    /// rendering, and the bucket its observation time falls in. Two findings
    /// that share it describe the same phenomenon on the same object.
    pub fn dedup_key(&self, width: super::TimeBucketWidth) -> super::AnomalyDeduplicationKey {
        let observed_at = self
            .detected_at
            .or_else(|| self.observed_time_range.map(|(start, _)| start));
        super::AnomalyDeduplicationKey::bucketed(
            self.anomaly_type,
            self.affected_entity.clone(),
            observed_at,
            width,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::rule::RuleGroup;

    fn rule() -> RuleId {
        RuleId::new(RuleGroup::Tcp, 3).expect("valid rule id")
    }

    fn version() -> RuleVersion {
        RuleVersion::INITIAL
    }

    fn entity() -> AnomalyEntityReference {
        AnomalyEntityReference::Capture {
            capture_id: "a.pcap".into(),
        }
    }

    fn hit() -> RuleHit {
        RuleHit::new(
            rule(),
            version(),
            AnomalyType::TcpRetransmission,
            Severity::Medium,
            entity(),
            "one segment was retransmitted",
        )
    }

    #[test]
    fn finding_ids_start_at_one() {
        assert!(matches!(
            FindingId::new(0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
        assert_eq!(FindingId::new(5).expect("valid").get(), 5);
    }

    #[test]
    fn a_hit_defaults_to_a_confident_complete_single_observation() {
        let hit = hit();
        assert_eq!(hit.quality, FindingQuality::Complete);
        assert!(hit.attributes.is_empty());
        assert!(hit.evidence.is_empty());
        assert!(
            hit.counter_evidence.is_empty(),
            "weighing against a conclusion is a statement a rule has to make"
        );
        assert_eq!(
            hit.confidence.level(),
            super::Confidence::new(0.75, Vec::new()).level()
        );
    }

    #[test]
    fn a_finding_carries_the_rule_and_version_that_produced_it() {
        let finding = AnomalyFinding::from_hit(FindingId::new(1).expect("id"), hit());
        assert_eq!(finding.rule_id, rule());
        assert_eq!(finding.rule_version, version());
        assert!(finding.explanation.contains("PCAP-RULE-TCP-003"));
        assert!(finding.explanation.contains("TCP_RETRANSMISSION"));
    }

    #[test]
    fn a_finding_carries_what_weighs_against_it_without_losing_its_own_record() {
        let mut hit = hit();
        hit.add_evidence(EvidenceRef::new("a.pcap", 3).expect("a citable frame"));
        hit.add_counter_evidence(CounterEvidence::new(
            crate::anomaly::counter_evidence::CounterEvidenceImpact::RecoveryObservedLater,
            "a later window update reopened the connection",
        ));
        let finding = AnomalyFinding::from_hit(FindingId::new(1).expect("id"), hit);
        assert_eq!(
            finding.evidence.len(),
            1,
            "counter-evidence never erases the supporting citation (§16.5)"
        );
        assert_eq!(finding.counter_evidence.len(), 1);
        assert_eq!(
            finding.quality,
            FindingQuality::Complete,
            "the finding's own quality stands; the gathering weighs the two sides"
        );
    }

    #[test]
    fn dedup_key_groups_the_same_phenomenon_on_the_same_object() {
        let width = crate::anomaly::dedup::TimeBucketWidth::default();
        let a = AnomalyFinding::from_hit(FindingId::new(1).expect("id"), hit());
        let b = AnomalyFinding::from_hit(FindingId::new(2).expect("id"), hit());
        assert_eq!(a.dedup_key(width), b.dedup_key(width));
        assert_eq!(
            a.dedup_key(width).entity,
            entity(),
            "the key keeps the typed entity reference (§15.2)"
        );
        // An unstamped finding gets no bucket, so it is never folded into a
        // timed neighbour's window.
        assert_eq!(a.dedup_key(width).time_bucket, None);
    }

    #[test]
    fn a_stamp_inside_the_same_window_shares_the_bucket() {
        let width = crate::anomaly::dedup::TimeBucketWidth::seconds(10);
        let mut first = hit();
        first.observed_at = Some(PacketTimestamp {
            seconds: 15,
            nanoseconds: 0,
        });
        let mut second = hit();
        second.observed_at = Some(PacketTimestamp {
            seconds: 19,
            nanoseconds: 0,
        });
        let a = AnomalyFinding::from_hit(FindingId::new(1).expect("id"), first);
        let b = AnomalyFinding::from_hit(FindingId::new(2).expect("id"), second);
        assert_eq!(a.dedup_key(width), b.dedup_key(width));

        let mut third = hit();
        third.observed_at = Some(PacketTimestamp {
            seconds: 25,
            nanoseconds: 0,
        });
        let c = AnomalyFinding::from_hit(FindingId::new(3).expect("id"), third);
        assert_ne!(a.dedup_key(width), c.dedup_key(width), "a new window");
    }

    #[test]
    fn attributes_iterate_in_a_deterministic_order() {
        let mut attributes = AnomalyAttributes::new();
        attributes.count("occurrences", 3);
        attributes.code("status", 500);
        attributes.ratio("retransmission_rate", 0.4);
        // Insertion order does not matter: keys come back sorted.
        let keys: Vec<&str> = attributes.keys().collect();
        assert_eq!(keys, vec!["occurrences", "retransmission_rate", "status"]);
        assert_eq!(attributes.len(), 3);
        assert!(matches!(
            attributes.get("occurrences"),
            Some(AttributeValue::Count(3))
        ));
    }

    #[test]
    fn only_complete_and_partial_findings_support_a_conclusion() {
        assert!(FindingQuality::Complete.supports_conclusion());
        assert!(FindingQuality::Partial.supports_conclusion());
        assert!(!FindingQuality::InsufficientData.supports_conclusion());
        assert!(!FindingQuality::Ambiguous.supports_conclusion());
        assert_eq!(FindingQuality::default(), FindingQuality::Complete);
        assert_eq!(
            FindingQuality::InsufficientData.as_str(),
            "insufficient_data"
        );
    }
}
