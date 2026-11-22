//! The detection-rule vocabulary (PCAP-SD-005 §5): identity, the execution
//! scope a rule runs over, the observations it requires, and the rule
//! definition that ties them together. The rule bodies (the predicates that
//! actually judge a flow or an exchange) arrive in A3.4~A3.8b and are keyed by
//! the identities defined here.
mod def;
mod identity;
mod input;
mod scope;
mod window;

pub use def::DetectionRule;
pub use identity::{InvalidRuleVersion, RuleGroup, RuleId, RuleIdError, RuleVersion};
pub use input::{ObservationRequirement, ObservationType, RuleInput, RuleTarget};
pub use scope::RuleExecutionScope;
pub use window::ObservationWindow;
