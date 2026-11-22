//! The security policy one deployment runs under (PCAP-SD-013 section 15.1).
//!
//! The `[security]` keys are policy facts a deployment states once: no tool
//! parameter can widen them (section 15.2), and the composition root is the
//! only reader. Outside paths stay refused inside the capture roots' own
//! boundary regardless of the flag, because section 2.1's least privilege
//! keeps the roots the single allow-list. The size bound is the stricter of
//! the two sections that state a capture size, so tightening either section
//! tightens both. Nothing here invents a rule the specification did not state.
use crate::SecurityConfig;

/// The security facts every guarded boundary reads (PCAP-SD-013 section 5.1,
/// section 5.4 and section 15.1's first three keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityPolicy {
    /// Whether captures outside the authorized roots may be named at all
    /// (section 5.1). `false` — the shipped default — keeps the roots the
    /// single allow-list; the MVP refuses outside paths either way, since
    /// no stated requirement asks the boundary to widen.
    pub allow_external_paths: bool,
    /// Whether a capture may arrive through a symbolic link (section 5.4's
    /// default refusal). `false` refuses a linked path even when its target
    /// sits inside a root, so a replacement under the link cannot swap the
    /// file that ends up read.
    pub allow_symlinks: bool,
    /// The capture size the roots enforce: the stricter of the filesystem
    /// section's key and `[security] max_capture_file_size` (section 15.1;
    /// a zero means "unset", which the filesystem layer reads as unlimited).
    pub max_capture_file_bytes: u64,
}

impl SecurityPolicy {
    /// The policy the two config sections state together.
    pub fn from_config(security: &SecurityConfig, filesystem_max_file_bytes: u64) -> Self {
        Self {
            allow_external_paths: security.allow_external_paths,
            allow_symlinks: security.allow_symlinks,
            max_capture_file_bytes: stricter_of(
                security.max_capture_file_size,
                filesystem_max_file_bytes,
            ),
        }
    }
}

/// The stricter of two size bounds: whichever is set and smaller wins, and
/// a zero means unset rather than unlimited (PCAP-SD-013 section 15.1).
fn stricter_of(security: u64, filesystem: u64) -> u64 {
    match (security, filesystem) {
        (0, other) => other,
        (own, 0) => own,
        (own, other) => own.min(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PCAP-SD-013 section 15.1: the shipped keys refuse what they refuse,
    // and the size bound is the one the sections agree on.
    #[test]
    fn the_default_policy_refuses_external_paths_and_links() {
        let policy = SecurityPolicy::from_config(&SecurityConfig::default(), 0);
        assert!(!policy.allow_external_paths);
        assert!(!policy.allow_symlinks);
        assert_eq!(policy.max_capture_file_bytes, 4 * 1024 * 1024 * 1024);
    }

    // The size bound is whichever section is stricter; a zero means unset,
    // never unlimited.
    #[test]
    fn the_size_bound_is_the_stricter_of_the_two_sections() {
        let tighter_by_security = SecurityConfig {
            max_capture_file_size: 1_000,
            ..SecurityConfig::default()
        };
        let policy = SecurityPolicy::from_config(&tighter_by_security, 2_000);
        assert_eq!(policy.max_capture_file_bytes, 1_000, "security tighter");
        let policy = SecurityPolicy::from_config(&tighter_by_security, 500);
        assert_eq!(policy.max_capture_file_bytes, 500, "filesystem tighter");
        let unset_by_security = SecurityConfig {
            max_capture_file_size: 0,
            ..SecurityConfig::default()
        };
        let policy = SecurityPolicy::from_config(&unset_by_security, 2_000);
        assert_eq!(policy.max_capture_file_bytes, 2_000, "unset falls back");
        let policy = SecurityPolicy::from_config(&unset_by_security, 0);
        assert_eq!(policy.max_capture_file_bytes, 0, "both unset stay unset");
    }
}
