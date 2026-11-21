//! Engine capability detection.
//!
//! The version banner is read once at startup so the adapter can choose an
//! output format the installed engine actually supports instead of failing on
//! every request.
use crate::command::OutputFormat;
use pcap_ports::AnalysisError;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

/// Longest version banner accepted.
const MAX_BANNER_BYTES: usize = 64 * 1024;

/// What the installed TShark reported about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsharkCapability {
    /// First banner line, trimmed, for example `TShark (Wireshark) 4.2.6`.
    pub version: String,
    pub executable: std::path::PathBuf,
    /// Parsed release, absent when the banner did not look like a version.
    pub release: Option<(u32, u32, u32)>,
}

impl TsharkCapability {
    /// Parses a banner without running anything.
    pub fn parse(banner: &str, executable: impl Into<std::path::PathBuf>) -> Self {
        let version = banner.lines().next().unwrap_or_default().trim().to_owned();
        let release = version
            .split_whitespace()
            .find(|token| token.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .and_then(|token| {
                let mut parts = token.split(['.']);
                let major = parts.next()?.parse().ok()?;
                let minor = parts
                    .next()
                    .unwrap_or("0")
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .ok()?;
                let patch = parts
                    .next()
                    .unwrap_or("0")
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .ok()?;
                Some((major, minor, patch))
            });
        Self {
            version,
            executable: executable.into(),
            release,
        }
    }

    pub fn is_recognized(&self) -> bool {
        self.version.to_ascii_lowercase().starts_with("tshark") && self.version.len() <= 256
    }

    /// EK appeared with 2.6; anything older has to use columns.
    pub fn supports(&self, format: OutputFormat) -> bool {
        match format {
            OutputFormat::Fields | OutputFormat::Json => true,
            OutputFormat::Ek => self
                .release
                .is_none_or(|(major, minor, _)| major > 2 || (major == 2 && minor >= 6)),
        }
    }

    /// Requests the preferred format and degrades to the other record format
    /// when the engine cannot produce it. Unknown engines keep the request.
    pub fn resolve(&self, requested: OutputFormat) -> (OutputFormat, bool) {
        if self.supports(requested) {
            return (requested, false);
        }
        let fallback = match requested {
            OutputFormat::Fields => OutputFormat::Ek,
            OutputFormat::Ek => OutputFormat::Fields,
            OutputFormat::Json => OutputFormat::Json,
        };
        (fallback, self.supports(fallback))
    }
}

/// Runs `tshark --version` and records what the engine said.
pub async fn probe(
    executable: &Path,
    timeout: Duration,
) -> Result<TsharkCapability, AnalysisError> {
    let mut child = Command::new(executable)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            AnalysisError::TsharkUnavailable(format!("executable is unavailable: {error}"))
        })?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| AnalysisError::TsharkUnavailable("stdout pipe unavailable".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| AnalysisError::TsharkUnavailable("stderr pipe unavailable".into()))?;
    let read = async move {
        let mut banner = Vec::new();
        stdout.read_to_end(&mut banner).await.map_err(|error| {
            AnalysisError::TsharkUnavailable(format!("cannot read banner: {error}"))
        })?;
        let mut noise = Vec::new();
        let _ = stderr.read_to_end(&mut noise).await;
        Ok::<_, AnalysisError>(banner)
    };
    let banner = match tokio::time::timeout(timeout, read).await {
        Err(_) => {
            super::process::terminate_and_reap(&mut child).await;
            return Err(AnalysisError::Timeout);
        }
        Ok(result) => result?,
    };
    let status = child.wait().await.map_err(|error| {
        AnalysisError::TsharkUnavailable(format!("version check failed: {error}"))
    })?;
    if !status.success() {
        return Err(AnalysisError::TsharkUnavailable(
            "version check failed".into(),
        ));
    }
    if banner.len() > MAX_BANNER_BYTES {
        return Err(AnalysisError::ResourceLimit(
            "TShark version output exceeded limit".into(),
        ));
    }
    let capability =
        TsharkCapability::parse(&String::from_utf8_lossy(&banner), executable.to_path_buf());
    if !capability.is_recognized() {
        return Err(AnalysisError::Internal(
            "unexpected TShark version response".into(),
        ));
    }
    Ok(capability)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capability(banner: &str) -> TsharkCapability {
        TsharkCapability::parse(banner, "/usr/bin/tshark")
    }

    #[test]
    fn banners_are_parsed_into_releases() {
        let modern = capability("TShark (Wireshark) 4.2.6 (v4.2.6-0-g1234567)\n");
        assert_eq!(modern.release, Some((4, 2, 6)));
        assert!(modern.is_recognized());
        assert_eq!(
            capability("TShark (Wireshark) 2.6.0").release,
            Some((2, 6, 0))
        );
        assert_eq!(capability("TShark (Wireshark) 3").release, Some((3, 0, 0)));
        let unknown = capability("some other tool");
        assert_eq!(unknown.release, None);
        assert!(!unknown.is_recognized());
    }

    #[test]
    fn ek_requires_an_engine_that_invented_it() {
        assert!(capability("TShark (Wireshark) 4.2.6").supports(OutputFormat::Ek));
        assert!(capability("TShark (Wireshark) 2.6.0").supports(OutputFormat::Ek));
        assert!(!capability("TShark (Wireshark) 2.2.7").supports(OutputFormat::Ek));
        // An unparsable banner keeps the modern assumption rather than blocking work.
        assert!(capability("TShark (Wireshark)").supports(OutputFormat::Ek));
    }

    #[test]
    fn unsupported_formats_degrade_onto_the_other_record_format() {
        let old = capability("TShark (Wireshark) 2.2.7");
        assert_eq!(
            old.resolve(OutputFormat::Ek),
            (OutputFormat::Fields, true),
            "EK falls back to columns"
        );
        assert_eq!(
            old.resolve(OutputFormat::Fields),
            (OutputFormat::Fields, false),
            "columns need no fallback"
        );
        assert_eq!(old.resolve(OutputFormat::Json), (OutputFormat::Json, false));
    }
}
