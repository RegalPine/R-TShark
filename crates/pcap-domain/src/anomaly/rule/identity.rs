//! Rule identity. Every detection output names the rule and the rule-set
//! version that produced it, so a conclusion can be re-checked after a
//! threshold changed (PCAP-SD-005 §5, §12; PCAP-PLAN-001 §5.2).
//!
//! The naming contract is fixed here because findings, configuration and test
//! expectations all have to agree on it before any rule body exists.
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

/// Version of one rule, the `major.minor.patch` triple of PCAP-SD-005 §5.3.
/// A finding carries it so a judgement can be re-checked against the exact
/// logic that produced it, and so §5.3's change principles stay mechanical:
/// a judgement change bumps minor, an incompatible semantic change bumps
/// major, a wording-only revision bumps patch, and a changed default
/// threshold is recorded in the rule set version instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// Why a version string could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("rule version {0} is not <major>.<minor>.<patch>")]
pub struct InvalidRuleVersion(pub String);

impl RuleVersion {
    /// The first shipped version of every built-in rule.
    pub const INITIAL: Self = Self {
        major: 1,
        minor: 0,
        patch: 0,
    };

    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Reads the dotted spelling a configuration file or a report uses.
    pub fn parse(value: &str) -> Result<Self, InvalidRuleVersion> {
        let parts: Vec<&str> = value.trim().split('.').collect();
        if parts.len() != 3 {
            return Err(InvalidRuleVersion(value.to_owned()));
        }
        let mut numbers = [0u16; 3];
        for (index, part) in parts.iter().enumerate() {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(InvalidRuleVersion(value.to_owned()));
            }
            numbers[index] = part
                .parse()
                .map_err(|_| InvalidRuleVersion(value.to_owned()))?;
        }
        Ok(Self {
            major: numbers[0],
            minor: numbers[1],
            patch: numbers[2],
        })
    }

    /// The version after a judgement-logic change (§5.3).
    pub const fn with_minor_bump(self) -> Self {
        Self {
            major: self.major,
            minor: self.minor + 1,
            patch: 0,
        }
    }

    /// The version after an incompatible semantic change (§5.3).
    pub const fn with_major_bump(self) -> Self {
        Self {
            major: self.major + 1,
            minor: 0,
            patch: 0,
        }
    }

    /// The version after a revision that changes no judgement (§5.3).
    pub const fn with_patch_bump(self) -> Self {
        Self {
            major: self.major,
            minor: self.minor,
            patch: self.patch + 1,
        }
    }
}

impl fmt::Display for RuleVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl std::str::FromStr for RuleVersion {
    type Err = InvalidRuleVersion;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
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
    fn versions_round_trip_through_the_dotted_spelling() {
        let version = RuleVersion::new(1, 2, 3);
        assert_eq!(version.to_string(), "1.2.3");
        assert_eq!(RuleVersion::parse("1.2.3").expect("parses"), version);
        assert_eq!("1.2.3".parse::<RuleVersion>().expect("parses"), version);
        assert_eq!(RuleVersion::INITIAL, RuleVersion::new(1, 0, 0));
        assert_eq!(RuleVersion::INITIAL.to_string(), "1.0.0");
    }

    #[test]
    fn malformed_versions_are_refused() {
        for value in [
            "",
            "  ",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1..3",
            ".2.3",
            "70000.0.0",
        ] {
            assert!(
                RuleVersion::parse(value).is_err(),
                "{value:?} must not name a rule version"
            );
        }
    }

    #[test]
    fn each_change_principle_bumps_the_documented_component() {
        let base = RuleVersion::new(1, 2, 3);
        assert_eq!(base.with_minor_bump(), RuleVersion::new(1, 3, 0));
        assert_eq!(base.with_major_bump(), RuleVersion::new(2, 0, 0));
        assert_eq!(base.with_patch_bump(), RuleVersion::new(1, 2, 4));
        assert!(RuleVersion::new(2, 0, 0) > base, "ordering follows major");
    }
}
