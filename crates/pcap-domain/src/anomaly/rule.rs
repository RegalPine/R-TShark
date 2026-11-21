//! Rule identity. Every detection output names the rule and the rule-set
//! version that produced it, so a conclusion can be re-checked after a
//! threshold changed (PCAP-SD-005 §5, §12; PCAP-PLAN-001 §5.2).
//!
//! The rule bodies themselves arrive with A3.2; only the naming contract is
//! fixed here because findings, configuration and test expectations all have to
//! agree on it first.
use crate::DomainError;
use std::fmt;

/// The six documented rule groups of PCAP-SD-005 §5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleGroup {
    Tcp,
    Dns,
    Tls,
    Http,
    Performance,
    Capture,
}

impl RuleGroup {
    pub const ALL: &'static [Self] = &[
        Self::Tcp,
        Self::Dns,
        Self::Tls,
        Self::Http,
        Self::Performance,
        Self::Capture,
    ];

    /// The group token as it appears inside a rule id.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Dns => "DNS",
            Self::Tls => "TLS",
            Self::Http => "HTTP",
            Self::Performance => "PERF",
            Self::Capture => "CAP",
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|group| group.code() == code)
    }
}

impl fmt::Display for RuleGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Why a rule id could not be built.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RuleIdError {
    #[error("rule id must not be empty")]
    Empty,
    #[error("rule id {0} is not PCAP-RULE-<TCP|DNS|TLS|HTTP|PERF|CAP>-<NNN>")]
    Malformed(String),
}

/// Stable id of one detection rule, `PCAP-RULE-TCP-001` and so on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(String);

impl RuleId {
    /// Builds the canonical id for a group and a one-based rule number.
    pub fn new(group: RuleGroup, number: u32) -> Result<Self, RuleIdError> {
        if number == 0 || number > 999 {
            return Err(RuleIdError::Malformed(format!(
                "{}-{number:03}",
                group.code()
            )));
        }
        Ok(Self(format!("PCAP-RULE-{}-{number:03}", group.code())))
    }

    /// Parses an id stated by a client or a configuration file, accepting only
    /// the canonical spelling so a typo cannot silently create a new rule.
    pub fn parse(value: &str) -> Result<Self, RuleIdError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(RuleIdError::Empty);
        }
        let parts: Vec<&str> = value.split('-').collect();
        if parts.len() != 4 || parts[0] != "PCAP" || parts[1] != "RULE" {
            return Err(RuleIdError::Malformed(value.to_owned()));
        }
        if RuleGroup::from_code(parts[2]).is_none() {
            return Err(RuleIdError::Malformed(value.to_owned()));
        }
        let digits = parts[3].as_bytes();
        if digits.len() != 3 || !digits.iter().all(u8::is_ascii_digit) || parts[3] == "000" {
            return Err(RuleIdError::Malformed(value.to_owned()));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn group(&self) -> Option<RuleGroup> {
        let code = self.0.split('-').nth(2)?;
        RuleGroup::from_code(code)
    }

    pub fn number(&self) -> Option<u32> {
        self.0.split('-').nth(3)?.parse().ok()
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Version of the rule set that produced a finding. Changing a default
/// threshold counts as a configuration change and must be recorded
/// (PCAP-SD-005 §6.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleVersion(String);

impl RuleVersion {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(DomainError::empty("rule set version"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_through_the_canonical_spelling() {
        let id = RuleId::new(RuleGroup::Tcp, 1).expect("valid rule id");
        assert_eq!(id.as_str(), "PCAP-RULE-TCP-001");
        assert_eq!(RuleId::parse("PCAP-RULE-TCP-001").expect("parses"), id);
        assert_eq!(id.group(), Some(RuleGroup::Tcp));
        assert_eq!(id.number(), Some(1));
    }

    #[test]
    fn every_group_has_a_distinct_code() {
        for group in RuleGroup::ALL {
            let id = RuleId::new(*group, 7).expect("valid rule id");
            assert_eq!(id.group(), Some(*group));
            assert_eq!(RuleId::parse(id.as_str()).expect("parses"), id);
        }
        let codes: Vec<&str> = RuleGroup::ALL.iter().map(|group| group.code()).collect();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), codes.len(), "group codes must be unique");
    }

    #[test]
    fn non_canonical_ids_are_refused() {
        for value in [
            "",
            "   ",
            "PCAP-RULE-UDP-001",
            "PCAP-RULE-TCP-1",
            "PCAP-RULE-TCP-0001",
            "PCAP-RULE-TCP-000",
            "PCAP-RULE-TCP-ABC",
            "RULE-TCP-001",
            "pcap-rule-tcp-001",
        ] {
            assert!(
                RuleId::parse(value).is_err(),
                "{value:?} must not name a rule"
            );
        }
    }

    #[test]
    fn rule_numbers_stay_inside_three_digits() {
        assert!(RuleId::new(RuleGroup::Dns, 0).is_err());
        assert!(RuleId::new(RuleGroup::Dns, 1_000).is_err());
        assert!(RuleId::new(RuleGroup::Dns, 999).is_ok());
    }

    #[test]
    fn a_blank_rule_set_version_is_not_a_version() {
        assert!(matches!(
            RuleVersion::new(""),
            Err(DomainError::Empty { .. })
        ));
        assert!(matches!(
            RuleVersion::new("  "),
            Err(DomainError::Empty { .. })
        ));
        let version = RuleVersion::new("1.0").expect("valid version");
        assert_eq!(version.to_string(), "1.0");
    }
}
