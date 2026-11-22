//! Central startup configuration, stderr-only logging and the bounded runtime
//! state an analysis keeps between packets.
//!
//! Three concerns live here and nowhere else: how an effective configuration is
//! produced ([`configuration`] — defaults, file, environment, command line), how
//! the process talks to its operator ([`AppConfig::init_logging`], which never
//! writes to stdout, because stdout is the protocol channel), and how much flow
//! state one analysis may hold ([`flow_registry`], the resource bound of
//! PCAP-SD-003 §15.7~§15.8), and the detection side tables that turn
//! `[detection]` configuration into a rule set and keep a finding's citations
//! re-checkable ([`detection`], PCAP-SD-005 §5, PCAP-SD-011 §5).
pub mod configuration;
pub mod detection;
pub mod diagnosis;
pub mod flow_registry;
pub mod observability;
pub mod orchestration;
pub mod report;
pub mod resources;
pub mod security;

use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf, time::Duration};

pub use configuration::{ConfigurationError, Overrides, Statement};
pub use detection::{
    EffectiveSetting, FindingIndex, MemoryArtifactStore, MemoryEvidenceRepository, RegistryError,
    RuleRegistry, RuleSet, BUILTIN_RULE_COUNT, DEFAULT_RULE_SET_VERSION,
};
pub use diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
pub use report::{validate_report, JsonRenderer, MarkdownRenderer};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub tshark: TsharkConfig,
    pub filesystem: FilesystemConfig,
    pub resources: ResourceConfig,
    pub analysis: AnalysisConfig,
    pub logging: LoggingConfig,
    pub detection: DetectionConfig,
    pub security: SecurityConfig,
    pub reliability: ReliabilityConfig,
    pub artifacts: ArtifactsConfig,
    pub report: ReportConfig,
    pub diagnostic: DiagnosticConfig,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub name: String,
    pub version: String,
    pub transport: String,
    pub shutdown_timeout_seconds: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TsharkConfig {
    pub executable: PathBuf,
    pub discovery_enabled: bool,
    pub startup_check: bool,
    pub disable_name_resolution: bool,
    pub default_output_format: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct FilesystemConfig {
    pub allowed_roots: Vec<PathBuf>,
    pub follow_symlinks: bool,
    pub max_capture_file_bytes: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ResourceConfig {
    pub max_execution_seconds: u64,
    pub max_concurrent_processes: usize,
    pub max_output_bytes: usize,
    pub max_stderr_bytes: usize,
    pub max_record_bytes: usize,
    pub channel_capacity: usize,
    pub max_page_size: u64,
    /// Concurrent tasks a run may hold (PCAP-SD-012 §14); consumed by A5.7.
    pub max_concurrent_tasks: usize,
    /// Tasks allowed to wait for a slot (PCAP-SD-012 §14); consumed by A5.7.
    pub max_queued_tasks: usize,
    /// Concurrent stages inside one task (PCAP-SD-012 §14); consumed by A5.7.
    pub max_concurrent_stages: usize,
    /// Memory one task may spend (PCAP-SD-012 §14); consumed by A5.7.
    pub task_memory_budget_bytes: u64,
    /// Temporary disk one task may spend (PCAP-SD-012 §14); consumed by A5.7.
    pub task_disk_budget_bytes: u64,
    /// List size a tool returns when the client asks for none (A5.7).
    pub mcp_default_list_limit: u64,
    /// Largest list size a client may ask for (A5.7).
    pub mcp_max_list_limit: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct AnalysisConfig {
    pub default_packet_limit: u64,
    pub max_packet_limit: u64,
    pub default_page_size: u64,
    pub max_page_size: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub format: String,
    pub include_source_location: bool,
}

/// Rule enablement and thresholds of the detection engine.
///
/// The shape follows PCAP-SD-005 §12.1 with the per-rule tuning table of
/// PCAP-SD-001 §8.4 next to it. Nothing reads this section before A3.2, which
/// is why every threshold is optional: the specification names the knobs but
/// states example values only, and a value nobody chose must not look like a
/// tuned one.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct DetectionConfig {
    /// Version of the rule set the numbers below belong to (A3.2 fills it).
    pub rule_set_version: String,
    /// Rule IDs to run, written as `PCAP-RULE-TCP-001`; parsed into domain rule
    /// identities by A3.2 and never interpreted here.
    pub enabled_rules: Vec<String>,
    pub tcp: TcpDetectionConfig,
    pub dns: DnsDetectionConfig,
    pub tls: TlsDetectionConfig,
    pub http: HttpDetectionConfig,
    pub performance: PerformanceDetectionConfig,
    /// Bounded-execution policy of PCAP-SD-005 §19.1, named `resource` by §12.1.
    pub resource: DetectionResourceConfig,
    /// Per-rule overrides keyed by rule ID (A3.2).
    pub rules: HashMap<String, RuleTuning>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct TcpDetectionConfig {
    pub minimum_retransmission_samples: Option<u32>,
    pub retransmission_rate_threshold: Option<f64>,
    pub duplicate_ack_threshold: Option<u32>,
    pub high_rtt_threshold_ms: Option<u64>,
    pub zero_window_persistence_ms: Option<u64>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct DnsDetectionConfig {
    pub udp_timeout_ms: Option<u64>,
    pub tcp_timeout_ms: Option<u64>,
    pub slow_response_threshold_ms: Option<u64>,
    /// Whether repeated identical queries count as retries (A3.5).
    pub enable_retry_detection: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TlsDetectionConfig {
    pub handshake_timeout_ms: Option<u64>,
    /// Whether TLS alerts become findings (A3.6).
    pub enable_alert_detection: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct HttpDetectionConfig {
    pub response_timeout_ms: Option<u64>,
    pub slow_response_threshold_ms: Option<u64>,
    /// Whether 4xx responses become findings (A3.7).
    pub report_4xx: bool,
    /// Whether 5xx responses become findings (A3.7).
    pub report_5xx: bool,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct PerformanceDetectionConfig {
    pub minimum_rtt_samples: Option<u32>,
    pub high_rtt_threshold_ms: Option<u64>,
    pub low_throughput_threshold_bps: Option<u64>,
    pub minimum_payload_bytes: Option<u64>,
}
/// Detection engine execution bounds (PCAP-SD-005 §19.1, referenced by §12.1).
///
/// Read by A3.2: a key left unset falls back to the initial value §21 publishes
/// inside `pcap_domain::DetectionResourcePolicy`, so the run is always bounded
/// and only the bounds an operator chose differ from that. A key set to zero is
/// refused at resolve time, because a zero bound would forbid every result
/// rather than bound one. `maximum_execution_duration_ms` carries §19.1's
/// `maximum_execution_duration: Duration`, which TOML cannot write.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct DetectionResourceConfig {
    pub max_concurrent_rules: Option<usize>,
    pub max_pending_findings: Option<usize>,
    pub max_findings_per_entity: Option<usize>,
    pub max_evidence_per_finding: Option<usize>,
    pub max_correlation_candidates: Option<usize>,
    pub maximum_execution_duration_ms: Option<u64>,
}

/// One rule's override block (PCAP-SD-001 §8.4).
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct RuleTuning {
    pub enabled: bool,
    /// Replaces the severity the rule itself states; one of the five levels.
    pub severity: Option<String>,
    pub timeout_ms: Option<u64>,
    pub threshold_ms: Option<u64>,
    pub min_occurrences: Option<u64>,
}

/// Security policy of PCAP-SD-013 §15.1, read by A5.9.
///
/// The values are the specification's initial suggestions. A5.9 enforces them,
/// so until then they describe the policy rather than apply it, and no tool
/// parameter can widen them.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub allow_external_paths: bool,
    pub allow_symlinks: bool,
    pub max_capture_file_size: u64,
    pub max_filter_length: usize,
    pub max_output_record_size: usize,
    pub max_stderr_buffer_size: usize,
    pub redact_sensitive_fields: bool,
    pub allow_payload_export: bool,
    pub filesystem: SecurityFilesystemConfig,
    pub process: SecurityProcessConfig,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct SecurityFilesystemConfig {
    pub workspace_isolated: bool,
    pub restrict_input_directories: bool,
    pub restrict_output_directories: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct SecurityProcessConfig {
    pub use_explicit_tshark_path: bool,
    pub inherit_environment: bool,
    pub disable_unnecessary_plugins: bool,
    pub process_timeout_seconds: u64,
}

/// Recovery behaviour of PCAP-SD-013 §15.1, read by A5.10.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ReliabilityConfig {
    pub cleanup_temp_files: bool,
    pub terminate_orphan_processes: bool,
    /// Whether a stopped analysis keeps what it already measured.
    pub preserve_partial_results: bool,
}

/// Where artifacts live (PCAP-SD-011 §9.4), read by A3.11.
///
/// PCAP-SD-011 states the directory layout but no TOML table, so these key
/// names are engineering choices awaiting the scope-freeze review of
/// PCAP-PLAN-001 §9.3.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ArtifactsConfig {
    /// Root holding the per-task workspaces; a stage never names an absolute
    /// path of its own.
    pub root: PathBuf,
    pub isolate_per_task: bool,
    pub max_task_disk_bytes: u64,
    pub cleanup_on_completion: bool,
}

/// Report rendering budgets of PCAP-SD-007 §16.3, read by A4.9.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ReportConfig {
    pub max_timeline_events: u64,
    pub max_observations: u64,
    pub max_anomalies: u64,
    pub max_findings: u64,
    pub max_evidence_references: u64,
    pub max_markdown_bytes: u64,
    pub max_json_bytes: u64,
}

/// Diagnostic engine bounds of PCAP-SD-006 §16.2, read by A4 (SD-006 §16.2's
/// five keys). `max_concurrent_diagnostics` is consumed by A4.11's task
/// admission, together with the global task cap (the stricter wins).
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct DiagnosticConfig {
    pub max_hypotheses: u64,
    pub max_evidence_per_hypothesis: u64,
    pub max_timeline_events: u64,
    pub max_diagnostic_duration_seconds: u64,
    pub max_concurrent_diagnostics: u64,
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "rust-pcap-mcp".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            transport: "stdio".into(),
            shutdown_timeout_seconds: 15,
        }
    }
}
impl Default for TsharkConfig {
    fn default() -> Self {
        Self {
            executable: "tshark".into(),
            discovery_enabled: true,
            startup_check: true,
            disable_name_resolution: true,
            default_output_format: "fields".into(),
        }
    }
}
impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            allowed_roots: vec!["./captures".into()],
            follow_symlinks: false,
            max_capture_file_bytes: 10 * 1024 * 1024 * 1024,
        }
    }
}
impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            max_execution_seconds: 300,
            max_concurrent_processes: 4,
            max_output_bytes: 8 * 1024 * 1024,
            max_stderr_bytes: 1024 * 1024,
            max_record_bytes: 1024 * 1024,
            channel_capacity: 256,
            max_page_size: 1000,
            // PCAP-SD-012 §14. The three values above stay as they are until
            // A5.7 lands budget admission with them (PCAP-PLAN-001 DR-006).
            max_concurrent_tasks: 2,
            max_queued_tasks: 8,
            max_concurrent_stages: 2,
            task_memory_budget_bytes: 1024 * 1024 * 1024,
            task_disk_budget_bytes: 4 * 1024 * 1024 * 1024,
            mcp_default_list_limit: 50,
            mcp_max_list_limit: 500,
        }
    }
}
impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            default_packet_limit: 1000,
            max_packet_limit: 10_000,
            default_page_size: 100,
            max_page_size: 1000,
        }
    }
}
impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "pretty".into(),
            include_source_location: false,
        }
    }
}

impl Default for DnsDetectionConfig {
    fn default() -> Self {
        Self {
            udp_timeout_ms: None,
            tcp_timeout_ms: None,
            slow_response_threshold_ms: None,
            enable_retry_detection: true,
        }
    }
}
impl Default for TlsDetectionConfig {
    fn default() -> Self {
        Self {
            handshake_timeout_ms: None,
            enable_alert_detection: true,
        }
    }
}
impl Default for HttpDetectionConfig {
    fn default() -> Self {
        Self {
            response_timeout_ms: None,
            slow_response_threshold_ms: None,
            report_4xx: true,
            report_5xx: true,
        }
    }
}
impl Default for RuleTuning {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: None,
            timeout_ms: None,
            threshold_ms: None,
            min_occurrences: None,
        }
    }
}
impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            allow_external_paths: false,
            allow_symlinks: false,
            max_capture_file_size: 4 * 1024 * 1024 * 1024,
            max_filter_length: 4096,
            max_output_record_size: 1024 * 1024,
            max_stderr_buffer_size: 64 * 1024,
            redact_sensitive_fields: true,
            allow_payload_export: false,
            filesystem: SecurityFilesystemConfig::default(),
            process: SecurityProcessConfig::default(),
        }
    }
}
impl Default for SecurityFilesystemConfig {
    fn default() -> Self {
        Self {
            workspace_isolated: true,
            restrict_input_directories: true,
            restrict_output_directories: true,
        }
    }
}
impl Default for SecurityProcessConfig {
    fn default() -> Self {
        Self {
            use_explicit_tshark_path: true,
            inherit_environment: false,
            disable_unnecessary_plugins: true,
            process_timeout_seconds: 600,
        }
    }
}
impl Default for ReliabilityConfig {
    fn default() -> Self {
        Self {
            cleanup_temp_files: true,
            terminate_orphan_processes: true,
            preserve_partial_results: true,
        }
    }
}
impl Default for ArtifactsConfig {
    fn default() -> Self {
        Self {
            root: "./var/artifacts".into(),
            isolate_per_task: true,
            max_task_disk_bytes: 4 * 1024 * 1024 * 1024,
            cleanup_on_completion: true,
        }
    }
}
impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            max_timeline_events: 10_000,
            max_observations: 500,
            max_anomalies: 500,
            max_findings: 100,
            max_evidence_references: 1000,
            max_markdown_bytes: 2 * 1024 * 1024,
            max_json_bytes: 4 * 1024 * 1024,
        }
    }
}

impl Default for DiagnosticConfig {
    fn default() -> Self {
        // PCAP-SD-006 §16.2's five bounds.
        Self {
            max_hypotheses: 100,
            max_evidence_per_hypothesis: 100,
            max_timeline_events: 10_000,
            max_diagnostic_duration_seconds: 300,
            max_concurrent_diagnostics: 2,
        }
    }
}

impl AppConfig {
    /// Reads the effective configuration using the environment layer only.
    ///
    /// A launcher that also parsed flags should call
    /// [`configuration::Overrides::layer`] with its own statement and then
    /// [`configuration::Overrides::load`], so the flag beats the variable.
    pub fn load() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Overrides::from_env().load()?)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.server.name.trim().is_empty() {
            return Err("server.name must not be empty".into());
        }
        if self.server.version.trim().is_empty() {
            return Err("server.version must not be empty".into());
        }
        if self.server.transport != "stdio" {
            return Err("only stdio transport is supported".into());
        }
        if !self.tshark.executable.as_os_str().is_empty() && self.is_named_engine_path() {
            let path = &self.tshark.executable;
            if !path.is_file() {
                return Err(format!(
                    "tshark.executable is not an executable file: {}",
                    path.display()
                ));
            }
        }
        if self.filesystem.allowed_roots.is_empty() {
            return Err("filesystem.allowed_roots must contain an authorized directory".into());
        }
        for root in &self.filesystem.allowed_roots {
            if !root.exists() {
                // Reasonable default behavior: create configured authorized roots at startup
                // so a fresh checkout can run without extra setup steps.
                std::fs::create_dir_all(root).map_err(|e| {
                    format!("authorized root {} cannot be created: {e}", root.display())
                })?;
            }
            if !root.is_dir() {
                return Err(format!(
                    "authorized root is not a directory: {}",
                    root.display()
                ));
            }
        }
        if self.filesystem.max_capture_file_bytes == 0 {
            return Err("filesystem.max_capture_file_bytes must be greater than zero".into());
        }
        if self.resources.max_execution_seconds == 0
            || self.resources.max_concurrent_processes == 0
            || self.resources.max_output_bytes == 0
            || self.resources.max_stderr_bytes == 0
            || self.resources.max_record_bytes == 0
            || self.resources.channel_capacity == 0
            || self.resources.max_page_size == 0
        {
            return Err("resource limits must be greater than zero".into());
        }
        if self.server.shutdown_timeout_seconds == 0 {
            return Err("server.shutdown_timeout_seconds must be greater than zero".into());
        }
        if self.analysis.default_packet_limit == 0
            || self.analysis.max_packet_limit == 0
            || self.analysis.default_page_size == 0
            || self.analysis.max_page_size == 0
        {
            return Err("analysis limits must be greater than zero".into());
        }
        if self.analysis.max_page_size < self.analysis.default_page_size {
            return Err("analysis.max_page_size must not be less than default_page_size".into());
        }
        if matches!(
            self.tshark.default_output_format.as_str(),
            "fields" | "ek" | "json"
        ) {
        } else {
            return Err("tshark.default_output_format must be fields, ek or json".into());
        }
        if matches!(self.logging.format.as_str(), "pretty" | "json" | "compact") {
        } else {
            return Err("logging.format must be pretty, json or compact".into());
        }
        if self.logging.level.parse::<tracing::Level>().is_err() {
            return Err("logging.level must be a tracing level".into());
        }
        if self.resources.max_concurrent_tasks == 0
            || self.resources.max_queued_tasks == 0
            || self.resources.max_concurrent_stages == 0
            || self.resources.task_memory_budget_bytes == 0
            || self.resources.task_disk_budget_bytes == 0
            || self.resources.mcp_default_list_limit == 0
            || self.resources.mcp_max_list_limit == 0
        {
            return Err("task and stage budgets must be greater than zero".into());
        }
        if self.resources.mcp_default_list_limit > self.resources.mcp_max_list_limit {
            return Err(
                "resources.mcp_default_list_limit must not exceed mcp_max_list_limit".into(),
            );
        }
        if self.report.max_timeline_events == 0
            || self.report.max_observations == 0
            || self.report.max_anomalies == 0
            || self.report.max_findings == 0
            || self.report.max_evidence_references == 0
            || self.report.max_markdown_bytes == 0
            || self.report.max_json_bytes == 0
        {
            return Err("report budgets must be greater than zero".into());
        }
        if self.diagnostic.max_hypotheses == 0
            || self.diagnostic.max_evidence_per_hypothesis == 0
            || self.diagnostic.max_timeline_events == 0
            || self.diagnostic.max_diagnostic_duration_seconds == 0
            || self.diagnostic.max_concurrent_diagnostics == 0
        {
            return Err("diagnostic bounds must be greater than zero".into());
        }
        if self.security.process.process_timeout_seconds == 0 {
            return Err(
                "security.process.process_timeout_seconds must be greater than zero".into(),
            );
        }
        if self.artifacts.root.as_os_str().is_empty() {
            return Err("artifacts.root must name a directory".into());
        }
        if self.artifacts.max_task_disk_bytes == 0 {
            return Err("artifacts.max_task_disk_bytes must be greater than zero".into());
        }
        for (rule_id, tuning) in &self.detection.rules {
            if rule_id.trim().is_empty() {
                return Err("detection.rules keys must name a rule id".into());
            }
            if let Some(severity) = &tuning.severity {
                // The five levels of PCAP-SD-005 §13.1, spelled as the domain
                // renders them; anything else would silently rename a severity.
                if !matches!(
                    severity.trim().to_ascii_lowercase().as_str(),
                    "info" | "low" | "medium" | "high" | "critical"
                ) {
                    return Err(format!(
                        "detection.rules.{rule_id}.severity must be info, low, medium, high or \
                         critical"
                    ));
                }
            }
        }
        Ok(())
    }
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.resources.max_execution_seconds)
    }

    /// Whether the engine was named by path rather than looked up in `PATH`.
    fn is_named_engine_path(&self) -> bool {
        self.tshark.executable.is_absolute() || self.tshark.executable.components().count() > 1
    }

    /// Installs the process-wide subscriber, on stderr and only on stderr.
    ///
    /// stdout carries the protocol, so a banner, a log line or a stray `println!`
    /// there corrupts every response. The renderer follows `logging.format`, and
    /// source locations are opt-in because they cost a lookup per event.
    pub fn init_logging(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let filter = tracing_subscriber::EnvFilter::try_new(&self.logging.level)?;
        let builder = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(true)
            .with_ansi(false)
            .with_file(self.logging.include_source_location)
            .with_line_number(self.logging.include_source_location);
        match self.logging.format.as_str() {
            "json" => builder.json().try_init()?,
            "compact" => builder.compact().try_init()?,
            _ => builder.pretty().try_init()?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("pcap-cfg-test-{tag}-{}", std::process::id()));
        p
    }

    #[test]
    fn default_config_validates_and_creates_missing_root() {
        let root = temp_root("default");
        let _ = std::fs::remove_dir_all(&root);
        let mut config = AppConfig::default();
        config.filesystem.allowed_roots = vec![root.clone()];
        config.validate().expect("default config must validate");
        assert!(root.is_dir());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn empty_roots_are_rejected() {
        let mut config = AppConfig::default();
        config.filesystem.allowed_roots = vec![];
        assert!(config.validate().is_err());
    }

    #[test]
    fn zero_resource_limits_are_rejected() {
        let mut config = AppConfig::default();
        config.resources.channel_capacity = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn page_size_order_is_enforced() {
        let mut config = AppConfig::default();
        config.analysis.default_page_size = 2000;
        assert!(config.validate().is_err());
    }

    #[test]
    fn invalid_output_format_is_rejected() {
        let mut config = AppConfig::default();
        config.tshark.default_output_format = "text".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn bundled_default_toml_parses_with_expected_values() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/default.toml");
        let text = std::fs::read_to_string(&path).expect("bundled default.toml must exist");
        let config: AppConfig = toml::from_str(&text).expect("bundled default.toml must parse");
        assert_eq!(
            config.filesystem.allowed_roots,
            vec![PathBuf::from("./captures")]
        );
        assert_eq!(config.tshark.default_output_format, "fields");
        assert_eq!(config.resources.channel_capacity, 256);
        assert_eq!(config.analysis.max_page_size, 1000);
        assert_eq!(config.server.shutdown_timeout_seconds, 15);
    }

    /// Reads the file the repository ships, so a comment that silently became
    /// an active value shows up as a failing assertion here.
    fn bundled() -> AppConfig {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/default.toml");
        let text = std::fs::read_to_string(&path).expect("bundled default.toml must exist");
        toml::from_str(&text).expect("bundled default.toml must parse")
    }

    #[test]
    fn bundled_default_toml_answers_the_reserved_sections_with_defaults() {
        let config = bundled();
        // PCAP-SD-012 §14 budgets are reserved but not consumed before A5.7.
        assert_eq!(config.resources.max_concurrent_tasks, 2);
        assert_eq!(config.resources.max_queued_tasks, 8);
        assert_eq!(config.resources.max_concurrent_stages, 2);
        assert_eq!(
            config.resources.task_memory_budget_bytes,
            1024 * 1024 * 1024
        );
        assert_eq!(
            config.resources.task_disk_budget_bytes,
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(config.resources.mcp_default_list_limit, 50);
        assert_eq!(config.resources.mcp_max_list_limit, 500);
        // PCAP-SD-005 §12: the knobs are active, and only the numbers
        // PCAP-REQ-005 §11 states are written; the rest stay untuned.
        assert_eq!(config.detection.rule_set_version, "");
        assert!(config.detection.enabled_rules.is_empty());
        assert!(config.detection.rules.is_empty());
        assert_eq!(config.detection.tcp.duplicate_ack_threshold, Some(3));
        assert_eq!(config.detection.tcp.retransmission_rate_threshold, None);
        assert_eq!(config.detection.dns.udp_timeout_ms, Some(3000));
        assert_eq!(config.detection.dns.slow_response_threshold_ms, Some(1000));
        assert_eq!(config.detection.tls.handshake_timeout_ms, Some(5000));
        assert_eq!(config.detection.http.response_timeout_ms, Some(5000));
        assert_eq!(config.detection.http.slow_response_threshold_ms, Some(2000));
        assert_eq!(config.detection.performance.minimum_payload_bytes, None);
        assert!(config.detection.dns.enable_retry_detection);
        assert!(config.detection.http.report_4xx);
        // PCAP-SD-013 §15.1 and PCAP-SD-011 §9.4.
        assert!(!config.security.allow_external_paths);
        assert!(!config.security.allow_payload_export);
        assert!(config.security.redact_sensitive_fields);
        assert_eq!(
            config.security.max_capture_file_size,
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(config.security.max_stderr_buffer_size, 64 * 1024);
        assert!(config.security.filesystem.workspace_isolated);
        assert!(!config.security.process.inherit_environment);
        assert_eq!(config.security.process.process_timeout_seconds, 600);
        assert!(config.reliability.cleanup_temp_files);
        assert!(config.reliability.preserve_partial_results);
        assert_eq!(config.artifacts.root, PathBuf::from("./var/artifacts"));
        assert!(config.artifacts.isolate_per_task);
        assert!(config.artifacts.cleanup_on_completion);
        assert_eq!(config.artifacts.max_task_disk_bytes, 4 * 1024 * 1024 * 1024);
        // PCAP-SD-007 §16.3.
        assert_eq!(config.report.max_timeline_events, 10_000);
        assert_eq!(config.report.max_findings, 100);
        assert_eq!(config.report.max_markdown_bytes, 2 * 1024 * 1024);
        assert_eq!(config.report.max_json_bytes, 4 * 1024 * 1024);
        // PCAP-SD-006 §16.2's five diagnostic bounds.
        assert_eq!(config.diagnostic.max_hypotheses, 100);
        assert_eq!(config.diagnostic.max_evidence_per_hypothesis, 100);
        assert_eq!(config.diagnostic.max_timeline_events, 10_000);
        assert_eq!(config.diagnostic.max_diagnostic_duration_seconds, 300);
        assert_eq!(config.diagnostic.max_concurrent_diagnostics, 2);
    }

    #[test]
    fn out_of_range_reserved_values_are_rejected() {
        let root = temp_root("reserved");
        let base = || {
            let mut config = AppConfig::default();
            config.filesystem.allowed_roots = vec![root.clone()];
            config
        };

        let mut widened = base();
        widened.resources.mcp_default_list_limit = 600;
        assert!(widened.validate().is_err(), "a default above the cap");

        let mut budgetless = base();
        budgetless.resources.task_memory_budget_bytes = 0;
        assert!(
            budgetless.validate().is_err(),
            "a zero budget admits nothing"
        );

        let mut endless = base();
        endless.security.process.process_timeout_seconds = 0;
        assert!(
            endless.validate().is_err(),
            "a process that may run forever"
        );

        let mut homeless = base();
        homeless.artifacts.root = PathBuf::new();
        assert!(homeless.validate().is_err(), "artifacts need a root");

        let mut unbounded = base();
        unbounded.diagnostic.max_concurrent_diagnostics = 0;
        assert!(
            unbounded.validate().is_err(),
            "a zero diagnostic bound admits nothing"
        );

        let mut misnamed = base();
        misnamed.detection.rules.insert(
            "PCAP-RULE-TCP-001".into(),
            RuleTuning {
                severity: Some("fatal".into()),
                ..RuleTuning::default()
            },
        );
        let error = misnamed.validate().expect_err("an unknown severity");
        assert!(error.contains("severity"), "{error}");

        let mut renamed = base();
        renamed.detection.rules.insert(
            "PCAP-RULE-DNS-002".into(),
            RuleTuning {
                severity: Some("  HIGH ".into()),
                ..RuleTuning::default()
            },
        );
        assert!(renamed.validate().is_ok(), "the five levels are accepted");
        assert!(base().validate().is_ok(), "the reserved defaults validate");
        std::fs::remove_dir_all(&root).ok();
    }
}
