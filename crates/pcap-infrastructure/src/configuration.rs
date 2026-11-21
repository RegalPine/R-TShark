//! Where an effective configuration comes from: defaults, then a TOML file,
//! then the environment, then the command line.
//!
//! The order is a contract: a deployment may rely on a checked-in file, an
//! operator on a variable, and a launcher on a flag that beats both. Each layer
//! only states what it actually knows, so a value nobody chose keeps the
//! documented default instead of an accidental one. Nothing here reaches into
//! the security policy to weaken it: a root named by the environment or a flag
//! is still a root the server canonicalizes and validates.
use crate::AppConfig;
use std::path::{Path, PathBuf};

/// Configuration file consulted when neither a flag nor a variable names one.
pub const DEFAULT_CONFIG_PATH: &str = "config/default.toml";
/// Names the environment may use, kept in one place so documentation matches.
pub const ENV_CONFIG: &str = "PCAP_CONFIG";
pub const ENV_CAPTURE_ROOT: &str = "PCAP_CAPTURE_ROOT";
pub const ENV_TSHARK_PATH: &str = "TSHARK_PATH";
pub const ENV_LOG_LEVEL: &str = "PCAP_LOG_LEVEL";
pub const ENV_LOG_FORMAT: &str = "PCAP_LOG_FORMAT";

/// Why an effective configuration could not be produced.
#[derive(Debug, thiserror::Error)]
pub enum ConfigurationError {
    #[error("configuration file {} could not be read: {source}", .path.display())]
    Unreadable {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("configuration file {} is not valid TOML: {source}", .path.display())]
    InvalidToml {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("configuration is invalid: {reason}")]
    InvalidValue { reason: String },
}

/// Everything a launcher or the environment may state about one run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    /// Configuration file to read, chosen by a flag or a variable.
    pub config_path: Option<PathBuf>,
    /// Authorized capture roots; a non-empty list replaces the configured ones.
    pub capture_roots: Vec<PathBuf>,
    /// Engine executable to run instead of discovering one.
    pub executable: Option<PathBuf>,
    /// Log level filter.
    pub log_level: Option<String>,
    /// Log renderer: `pretty`, `compact` or `json`.
    pub log_format: Option<String>,
}

/// Everything one layer stated, with each option absent unless it was given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Statement {
    pub config_path: Option<PathBuf>,
    pub capture_roots: Vec<PathBuf>,
    pub executable: Option<PathBuf>,
    pub log_level: Option<String>,
    pub log_format: Option<String>,
}

impl Overrides {
    /// Reads the environment layer, without inventing values it does not name.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        // A variable that exists but says nothing is not a statement: the
        // earlier layer keeps its value instead of being blanked out.
        let stated = Statement {
            config_path: non_empty(get(ENV_CONFIG).as_deref()).map(PathBuf::from),
            capture_roots: non_empty(get(ENV_CAPTURE_ROOT).as_deref())
                .map(|value| split_paths(&value))
                .unwrap_or_default(),
            executable: non_empty(get(ENV_TSHARK_PATH).as_deref()).map(PathBuf::from),
            log_level: non_empty(get(ENV_LOG_LEVEL).as_deref()),
            log_format: non_empty(get(ENV_LOG_FORMAT).as_deref()),
        };
        Overrides::default().layer(stated)
    }

    /// Layers one statement over what is already known: anything it leaves out
    /// keeps the earlier value, anything it names wins.
    pub fn layer(mut self, stated: Statement) -> Self {
        if stated.config_path.is_some() {
            self.config_path = stated.config_path;
        }
        if !stated.capture_roots.is_empty() {
            self.capture_roots = stated.capture_roots;
        }
        if stated.executable.is_some() {
            self.executable = stated.executable;
        }
        if stated.log_level.is_some() {
            self.log_level = stated.log_level;
        }
        if stated.log_format.is_some() {
            self.log_format = stated.log_format;
        }
        self
    }

    /// Produces the effective configuration: built-in defaults, the file, then
    /// every override, then validation. A missing default file is not an error;
    /// a missing file someone explicitly named is.
    pub fn load(&self) -> Result<AppConfig, ConfigurationError> {
        let path = self
            .config_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
        let mut config = if path.is_file() {
            AppConfig::from_file(&path)?
        } else if self.config_path.is_some() {
            return Err(ConfigurationError::Unreadable {
                path,
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such configuration file",
                ),
            });
        } else {
            AppConfig::default()
        };
        self.apply_to(&mut config);
        config
            .validate()
            .map_err(|reason| ConfigurationError::InvalidValue { reason })?;
        Ok(config)
    }

    /// Applies this layer to an already-read configuration.
    pub fn apply_to(&self, config: &mut AppConfig) {
        if !self.capture_roots.is_empty() {
            config.filesystem.allowed_roots = self.capture_roots.clone();
        }
        if let Some(executable) = &self.executable {
            config.tshark.executable = executable.clone();
        }
        if let Some(level) = &self.log_level {
            config.logging.level = level.clone();
        }
        if let Some(format) = &self.log_format {
            config.logging.format = format.clone();
        }
    }
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Colon- and semicolon-separated lists are accepted so several roots can be
/// named in one variable; the path separator itself is never a delimiter.
fn split_paths(value: &str) -> Vec<PathBuf> {
    value
        .split([';', ':'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(PathBuf::from)
        .collect()
}

impl AppConfig {
    /// Reads one file, stating which file failed when it does not parse.
    pub fn from_file(path: &Path) -> Result<Self, ConfigurationError> {
        let text =
            std::fs::read_to_string(path).map_err(|source| ConfigurationError::Unreadable {
                path: path.to_path_buf(),
                source,
            })?;
        toml::from_str(&text).map_err(|source| ConfigurationError::InvalidToml {
            path: path.to_path_buf(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config(tag: &str, body: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("pcap-config-{tag}-{}.toml", std::process::id()));
        std::fs::write(&path, body).expect("write configuration");
        path
    }

    fn root(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("pcap-root-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create root");
        path
    }

    #[test]
    fn a_named_missing_file_is_a_refusal_not_a_fallback() {
        let missing = PathBuf::from("config/does-not-exist-in-tests.toml");
        let probe = Overrides {
            config_path: Some(missing),
            ..Overrides::default()
        };
        let error = probe.load().expect_err("explicitly named file");
        assert!(matches!(error, ConfigurationError::Unreadable { .. }));
    }

    #[test]
    fn the_bundled_file_answers_the_default_layer() {
        let config = Overrides {
            // A temporary root keeps the test from creating directories in the
            // repository while it exercises the file layer.
            capture_roots: vec![root("default-layer")],
            ..Overrides::default()
        }
        .load()
        .expect("the repository ships a usable default configuration");
        assert_eq!(config.server.transport, "stdio");
        assert_eq!(config.logging.format, "pretty");
    }

    #[test]
    fn a_file_layer_reaches_the_configuration() {
        let root = root("file");
        let path = temp_config(
            "file",
            &format!(
                "[server]\nname = \"named\"\n[filesystem]\nallowed_roots = [\"{}\"]\n",
                root.display()
            ),
        );
        let config = Overrides {
            config_path: Some(path.clone()),
            ..Overrides::default()
        }
        .load()
        .expect("valid file");
        assert_eq!(config.server.name, "named");
        assert_eq!(config.filesystem.allowed_roots, vec![root]);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn a_later_layer_beats_an_earlier_one() {
        let file_root = root("file-wins-nothing");
        let cli_root = root("cli");
        let path = temp_config(
            "precedence",
            &format!(
                "[filesystem]\nallowed_roots = [\"{}\"]\n[logging]\nlevel = \"warn\"\n",
                file_root.display()
            ),
        );
        let overrides = Overrides {
            config_path: Some(path.clone()),
            capture_roots: vec![cli_root.clone()],
            log_level: Some("debug".into()),
            ..Overrides::default()
        };
        let config = overrides.load().expect("layered configuration");
        assert_eq!(config.filesystem.allowed_roots, vec![cli_root]);
        assert_eq!(config.logging.level, "debug", "the flag beat the file");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn an_empty_environment_value_changes_nothing() {
        let overrides = Overrides::from_lookup(|key| match key {
            ENV_LOG_LEVEL => Some("   ".into()),
            ENV_CAPTURE_ROOT => Some(format!("{}:   ", root("env").display())),
            ENV_TSHARK_PATH => Some("/opt/tshark".into()),
            _ => None,
        });
        assert_eq!(overrides.log_level, None, "blank is not a statement");
        assert_eq!(
            overrides.executable,
            Some(PathBuf::from("/opt/tshark")),
            "a named executable is kept as stated"
        );
    }

    #[test]
    fn several_roots_may_be_named_in_one_variable() {
        let overrides = Overrides::from_lookup(|key| {
            if key == ENV_CAPTURE_ROOT {
                Some(format!("{}:   ", root("env").display()))
            } else {
                None
            }
        });
        assert_eq!(overrides.capture_roots.len(), 1, "a blank entry is dropped");
        assert!(
            overrides.capture_roots[0].components().count() > 1,
            "the separator inside a path is not a delimiter"
        );
    }

    #[test]
    fn an_invalid_effective_configuration_is_refused_before_startup() {
        let path = temp_config("invalid", "[resources]\nchannel_capacity = 0\n");
        let error = Overrides {
            config_path: Some(path.clone()),
            ..Overrides::default()
        }
        .load()
        .expect_err("zero capacity");
        assert!(
            matches!(error, ConfigurationError::InvalidValue { .. }),
            "{error}"
        );
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn a_flag_layer_only_overrides_what_was_given() {
        let layered = Overrides {
            log_level: Some("info".into()),
            executable: Some(PathBuf::from("/env/tshark")),
            ..Overrides::default()
        }
        .layer(Statement {
            log_format: Some("json".into()),
            ..Statement::default()
        });
        assert_eq!(layered.log_level.as_deref(), Some("info"));
        assert_eq!(layered.log_format.as_deref(), Some("json"));
        assert_eq!(layered.executable, Some(PathBuf::from("/env/tshark")));
    }
}
