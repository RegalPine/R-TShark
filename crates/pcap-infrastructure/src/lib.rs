//! Central startup configuration and stderr-only logging.
//!
//! Two concerns live here and nowhere else: how an effective configuration is
//! produced ([`configuration`] — defaults, file, environment, command line) and
//! how the process talks to its operator ([`AppConfig::init_logging`], which
//! never writes to stdout, because stdout is the protocol channel).
pub mod configuration;

use serde::Deserialize;
use std::{path::PathBuf, time::Duration};

pub use configuration::{ConfigurationError, Overrides, Statement};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub tshark: TsharkConfig,
    pub filesystem: FilesystemConfig,
    pub resources: ResourceConfig,
    pub analysis: AnalysisConfig,
    pub logging: LoggingConfig,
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
}
