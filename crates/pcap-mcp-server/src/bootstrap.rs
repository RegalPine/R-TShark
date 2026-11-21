//! How the process is started: what the operator stated, what it means.
//!
//! Startup is ordered, because the order is what makes a broken deployment
//! explain itself: parse the flags, layer them over the environment and the
//! configuration file, validate the result, install the log subscriber (stderr,
//! always stderr) and only then build anything that could read a capture. A
//! failure at any step aborts before a single engine process exists.
use crate::composition::{self, Application, CompositionError};
use clap::Parser;
use pcap_infrastructure::configuration::{ConfigurationError, Overrides, Statement};
use pcap_infrastructure::AppConfig;
use std::path::PathBuf;

/// What an operator may state on the command line.
///
/// Every flag is optional: stating nothing keeps the documented defaults, and
/// stating something always beats the environment and the file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Parser)]
#[command(
    name = "pcap-mcp-server",
    version,
    about = "MCP server that answers questions about authorized PCAP captures"
)]
pub struct Cli {
    /// Configuration file to read instead of `config/default.toml`.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Authorized capture root; repeatable, and replaces the configured roots.
    #[arg(long, value_name = "DIR")]
    pub root: Vec<PathBuf>,
    /// TShark executable to run instead of discovering one.
    #[arg(long, value_name = "PATH")]
    pub tshark: Option<PathBuf>,
    /// Log level filter, overriding the configured one.
    #[arg(long, value_name = "LEVEL")]
    pub log_level: Option<String>,
    /// Log renderer, overriding the configured one.
    #[arg(long, value_name = "FORMAT")]
    pub log_format: Option<String>,
}

impl Cli {
    /// The command-line layer of the configuration.
    pub fn statement(&self) -> Statement {
        Statement {
            config_path: self.config.clone(),
            capture_roots: self.root.clone(),
            executable: self.tshark.clone(),
            log_level: self.log_level.clone(),
            log_format: self.log_format.clone(),
        }
    }
}

/// Why a process could not be started.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error(transparent)]
    Configuration(#[from] ConfigurationError),
    #[error("logging could not be installed: {0}")]
    Logging(String),
    #[error(transparent)]
    Composition(#[from] CompositionError),
}

/// Reads the effective configuration: defaults, file, environment, flags.
pub fn configure(cli: &Cli) -> Result<AppConfig, BootstrapError> {
    let overrides = Overrides::from_env().layer(cli.statement());
    Ok(overrides.load()?)
}

/// Loads configuration, installs logging and wires the application.
pub async fn startup(cli: &Cli) -> Result<Application, BootstrapError> {
    let config = configure(cli)?;
    config
        .init_logging()
        .map_err(|failure| BootstrapError::Logging(failure.to_string()))?;
    let application = composition::build(&config).await?;
    tracing::info!(
        server = %config.server.name,
        version = %config.server.version,
        transport = %config.server.transport,
        roots = config.filesystem.allowed_roots.len(),
        engine = %engine_label(&config),
        log_level = %config.logging.level,
        log_format = %config.logging.format,
        process_id = std::process::id(),
        "server.started"
    );
    Ok(application)
}

/// States which engine will run without writing a full path to the log.
fn engine_label(config: &AppConfig) -> String {
    if config.tshark.executable.as_os_str().is_empty() {
        return "discovered".to_owned();
    }
    config
        .tshark
        .executable
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "configured".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("arguments parse")
    }

    #[test]
    fn a_starter_ships_every_documented_flag() {
        Cli::command().debug_assert();
        let bare = parse(&["pcap-mcp-server"]);
        assert_eq!(bare, Cli::default(), "no flag states anything");
        let stated = parse(&[
            "pcap-mcp-server",
            "--config",
            "config/development.toml",
            "--root",
            "/srv/a",
            "--root",
            "/srv/b",
            "--tshark",
            "/usr/local/bin/tshark",
            "--log-level",
            "debug",
            "--log-format",
            "json",
        ]);
        assert_eq!(
            stated.config,
            Some(PathBuf::from("config/development.toml"))
        );
        assert_eq!(stated.root.len(), 2, "roots are repeatable");
        assert_eq!(stated.log_format.as_deref(), Some("json"));
    }

    #[test]
    fn a_statement_carries_exactly_what_was_given() {
        let statement =
            parse(&["pcap-mcp-server", "--log-level", "warn", "--root", "/x"]).statement();
        assert_eq!(statement.log_level.as_deref(), Some("warn"));
        assert_eq!(statement.capture_roots, vec![PathBuf::from("/x")]);
        assert_eq!(statement.config_path, None);
        assert_eq!(statement.executable, None);
    }

    #[test]
    fn a_flag_beats_the_environment_and_the_file() {
        let mut path = std::env::temp_dir();
        path.push(format!("pcap-boot-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            "[filesystem]\nallowed_roots = [\"/from/file\"]\n[logging]\nlevel = \"error\"\n",
        )
        .expect("write configuration");
        let root = std::env::temp_dir();
        let config = configure(&parse(&[
            "pcap-mcp-server",
            "--config",
            path.to_str().expect("utf-8 path"),
            "--root",
            root.to_str().expect("utf-8 root"),
            "--log-level",
            "info",
        ]))
        .expect("layered startup");
        assert_eq!(config.filesystem.allowed_roots, vec![root]);
        assert_eq!(config.logging.level, "info", "the flag beat the file");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn an_unusable_configuration_stops_startup() {
        let mut path = std::env::temp_dir();
        path.push(format!("pcap-boot-bad-{}.toml", std::process::id()));
        std::fs::write(&path, "[resources]\nmax_execution_seconds = 0\n").expect("write file");
        let error = configure(&parse(&[
            "pcap-mcp-server",
            "--config",
            path.to_str().expect("utf-8 path"),
        ]))
        .expect_err("zero budget");
        assert!(matches!(error, BootstrapError::Configuration(_)), "{error}");
        std::fs::remove_file(path).ok();
    }
}
