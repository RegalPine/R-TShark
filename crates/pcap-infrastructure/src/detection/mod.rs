//! The detection infrastructure of PCAP-SD-005 and PCAP-SD-011: the rule
//! registry that turns `[detection]` configuration into the rule set one
//! analysis runs, the finding index the deduplication keys itself with, and
//! the evidence and artifact stores that keep a conclusion traceable without
//! copying a capture around (§16.4, SD-011 §2.3).
pub mod artifact_store;
pub mod evidence_index;
pub mod finding_index;
pub mod rule_registry;

pub use artifact_store::MemoryArtifactStore;
pub use evidence_index::MemoryEvidenceRepository;
pub use finding_index::FindingIndex;
pub use rule_registry::{
    EffectiveSetting, RegistryError, RuleRegistry, RuleSet, BUILTIN_RULE_COUNT,
    DEFAULT_RULE_SET_VERSION,
};
