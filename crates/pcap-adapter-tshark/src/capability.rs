//! Engine capability detection.
//!
//! The version banner is read once at startup so the adapter can choose an
//! output format the installed engine actually supports instead of failing on
//! every request. The field table answers the finer question the observation
//! pipeline needs: which protocol groups this installation dissects at all
//! (PCAP-SD-002 §4.3, §4.4).
use crate::command::OutputFormat;
use pcap_ports::AnalysisError;
use std::{collections::BTreeSet, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

/// Longest version banner accepted.
const MAX_BANNER_BYTES: usize = 64 * 1024;
/// Longest field table accepted; a real one is in the megabytes.
const MAX_FIELD_TABLE_BYTES: usize = 32 * 1024 * 1024;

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
        .env_clear()
        .envs(crate::process::minimal_environment())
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

/// Field groups the observation pipeline maps onto standardized layers, each
/// with the engine fields it needs (§4.3). A group counts as available only
/// when the installed engine's own table describes every field listed for it.
const FIELD_GROUPS: &[(&str, &[&str])] = &[
    (
        "frame",
        &[
            "frame.number",
            "frame.time_epoch",
            "frame.len",
            "frame.cap_len",
            "frame.protocols",
        ],
    ),
    ("ethernet", &["eth.src", "eth.dst"]),
    ("ipv4", &["ip.src", "ip.dst", "ip.proto", "ip.ttl"]),
    ("ipv6", &["ipv6.src", "ipv6.dst", "ipv6.nxt"]),
    (
        "tcp",
        &[
            "tcp.srcport",
            "tcp.dstport",
            "tcp.flags",
            "tcp.seq_raw",
            "tcp.ack_raw",
            "tcp.len",
            "tcp.window_size_value",
            "tcp.analysis.retransmission",
            "tcp.analysis.out_of_order",
        ],
    ),
    ("udp", &["udp.srcport", "udp.dstport", "udp.length"]),
    ("dns", &["dns.id", "dns.flags", "dns.qry.name"]),
    ("tls", &["tls.handshake.type"]),
    ("http", &["http.request.method", "http.response.code"]),
];

/// Which protocol groups the installed engine dissects. Missing groups degrade
/// the observation instead of failing it; only a missing `frame.number` stops
/// the analysis, because every other layer is keyed on the record (§4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldCapabilities {
    pub frame: bool,
    pub ethernet: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub tcp: bool,
    pub udp: bool,
    pub dns: bool,
    pub tls: bool,
    pub http: bool,
}

impl FieldCapabilities {
    /// The assumption made before an engine has been consulted: request
    /// everything, so an unknown engine is never silently narrowed.
    pub const fn assume_supported() -> Self {
        Self {
            frame: true,
            ethernet: true,
            ipv4: true,
            ipv6: true,
            tcp: true,
            udp: true,
            dns: true,
            tls: true,
            http: true,
        }
    }

    /// Reads the first column of a `tshark -G fields` table, where each line
    /// starts with the field's short name.
    pub fn from_field_table(table: &str) -> Self {
        let known = known_field_names(table);
        let available = |group: &str| {
            group_fields(group)
                .is_some_and(|fields| fields.iter().all(|field| known.contains(*field)))
        };
        Self {
            frame: available("frame"),
            ethernet: available("ethernet"),
            ipv4: available("ipv4"),
            ipv6: available("ipv6"),
            tcp: available("tcp"),
            udp: available("udp"),
            dns: available("dns"),
            tls: available("tls"),
            http: available("http"),
        }
    }

    pub fn supports_group(self, group: &str) -> bool {
        match group {
            "frame" => self.frame,
            "ethernet" => self.ethernet,
            "ipv4" => self.ipv4,
            "ipv6" => self.ipv6,
            "tcp" => self.tcp,
            "udp" => self.udp,
            "dns" => self.dns,
            "tls" => self.tls,
            "http" => self.http,
            // A column outside the grouped protocol table (the virtual info
            // column) is never the reason to narrow a request.
            _ => true,
        }
    }

    /// Whether one requested engine field should still be asked for.
    pub fn supports(self, field: &str) -> bool {
        self.supports_group(group_of_field(field))
    }

    /// Groups the engine does not describe, in table order, as the downgrade
    /// report §4.4 requires.
    pub fn missing_groups(self) -> Vec<&'static str> {
        FIELD_GROUPS
            .iter()
            .filter(|(group, _)| !self.supports_group(group))
            .map(|(group, _)| *group)
            .collect()
    }

    /// The one gap that makes standardized observation impossible.
    pub const fn blocks_analysis(self) -> bool {
        !self.frame
    }
}

/// The field names a `tshark -G fields` table describes.
fn known_field_names(table: &str) -> BTreeSet<String> {
    table
        .lines()
        .map(|line| line.split('\t').next().unwrap_or_default().trim())
        .filter(|name| name.contains('.'))
        .map(str::to_owned)
        .collect()
}

fn group_fields(group: &str) -> Option<&'static [&'static str]> {
    FIELD_GROUPS
        .iter()
        .find(|(name, _)| *name == group)
        .map(|(_, fields)| *fields)
}

fn group_of_field(field: &str) -> &'static str {
    FIELD_GROUPS
        .iter()
        .find(|(_, fields)| fields.contains(&field))
        .map(|(name, _)| *name)
        .unwrap_or("ungrouped")
}

/// Runs `tshark -G fields` and reports which protocol groups it describes.
/// A table that yields nothing usable is an error rather than a capability
/// report, because treating it as "the engine knows nothing" would block every
/// observation on an engine that merely printed an unexpected format.
pub async fn probe_fields(
    executable: &Path,
    timeout: Duration,
) -> Result<FieldCapabilities, AnalysisError> {
    let mut child = Command::new(executable)
        .args(crate::command::TsharkCommandSpec::fields_probe())
        .env_clear()
        .envs(crate::process::minimal_environment())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            AnalysisError::TsharkUnavailable(format!("executable is unavailable: {error}"))
        })?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| AnalysisError::TsharkUnavailable("stdout pipe unavailable".into()))?;
    let read = async move {
        let mut table = Vec::new();
        stdout.read_to_end(&mut table).await.map_err(|error| {
            AnalysisError::TsharkUnavailable(format!("cannot read field table: {error}"))
        })?;
        Ok::<_, AnalysisError>(table)
    };
    let table = match tokio::time::timeout(timeout, read).await {
        Err(_) => {
            super::process::terminate_and_reap(&mut child).await;
            return Err(AnalysisError::Timeout);
        }
        Ok(result) => result?,
    };
    let status = child.wait().await.map_err(|error| {
        AnalysisError::TsharkUnavailable(format!("field table request failed: {error}"))
    })?;
    if !status.success() {
        return Err(AnalysisError::TsharkUnavailable(
            "field table request failed".into(),
        ));
    }
    if table.len() > MAX_FIELD_TABLE_BYTES {
        return Err(AnalysisError::ResourceLimit(
            "engine field table exceeded limit".into(),
        ));
    }
    let capability = FieldCapabilities::from_field_table(&String::from_utf8_lossy(&table));
    if capability.missing_groups().len() == FIELD_GROUPS.len() {
        return Err(AnalysisError::Internal(
            "engine field table is unreadable".into(),
        ));
    }
    Ok(capability)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_table_marks_the_groups_it_describes() {
        let table = [
            "frame.number\tFrame number\tFT_UINT64\t0",
            "frame.time_epoch\tEpoch\tFT_DOUBLE\t0",
            "frame.len\tFrame length\tFT_UINT32\t0",
            "frame.cap_len\tCaptured length\tFT_UINT32\t0",
            "frame.protocols\tProtocol\tFT_STRING\t0",
            "eth.src\tSource\tFT_ETHER\t0",
            "eth.dst\tDestination\tFT_ETHER\t0",
            "ip.src\tSource\tFT_IPv4\t0",
            "ip.dst\tDestination\tFT_IPv4\t0",
            "ip.proto\tProtocol\tFT_UINT8\t0",
            "ip.ttl\tTime to live\tFT_UINT8\t0",
            "tcp.srcport\tSource port\tFT_UINT16\t0",
            "tcp.dstport\tDestination port\tFT_UINT16\t0",
            "tcp.flags\tFlags\tFT_UINT16\t0",
            "tcp.seq_raw\tSequence\tFT_UINT32\t0",
            "tcp.ack_raw\tAcknowledgement\tFT_UINT32\t0",
            "tcp.len\tLength\tFT_UINT32\t0",
            "tcp.window_size_value\tWindow\tFT_UINT16\t0",
            "tcp.analysis.retransmission\tRetransmission\tFT_NONE\t0",
            "tcp.analysis.out_of_order\tOut-of-order\tFT_NONE\t0",
            "udp.srcport\tSource port\tFT_UINT16\t0",
            "udp.dstport\tDestination port\tFT_UINT16\t0",
            "udp.length\tLength\tFT_UINT16\t0",
        ]
        .join("\n");
        let capability = FieldCapabilities::from_field_table(&table);
        assert!(capability.frame);
        assert!(capability.ethernet);
        assert!(capability.ipv4);
        assert!(capability.tcp);
        assert!(capability.udp);
        assert!(!capability.blocks_analysis());
        // An engine without IPv6, DNS, TLS or HTTP dissectors degrades those
        // groups instead of failing the whole observation.
        assert!(!capability.ipv6);
        assert!(!capability.dns);
        assert!(!capability.tls);
        assert!(!capability.http);
        let mut missing = capability.missing_groups();
        missing.sort_unstable();
        assert_eq!(missing, ["dns", "http", "ipv6", "tls"]);
    }

    #[test]
    fn a_partial_group_is_a_missing_group() {
        // `tcp.len` absent means the engine cannot state payload lengths, which
        // is enough to stop requesting the whole TCP group.
        let table = [
            "frame.number\tFrame number\tFT_UINT64\t0",
            "frame.time_epoch\tEpoch\tFT_DOUBLE\t0",
            "frame.len\tFrame length\tFT_UINT32\t0",
            "frame.cap_len\tCaptured length\tFT_UINT32\t0",
            "frame.protocols\tProtocol\tFT_STRING\t0",
            "tcp.srcport\tSource port\tFT_UINT16\t0",
        ]
        .join("\n");
        let capability = FieldCapabilities::from_field_table(&table);
        assert!(capability.frame);
        assert!(!capability.tcp);
        assert!(!capability.supports("tcp.len"));
        // A column outside the grouped protocol table is always kept.
        assert!(capability.supports("_ws.col.Info"));
        let mut missing = capability.missing_groups();
        missing.sort_unstable();
        assert_eq!(
            missing,
            ["dns", "ethernet", "http", "ipv4", "ipv6", "tcp", "tls", "udp"]
        );
    }

    #[test]
    fn a_table_without_frame_number_blocks_observation() {
        let capability = FieldCapabilities::from_field_table("ip.src\tSource\tFT_IPv4\t0\n");
        assert!(!capability.frame);
        assert!(capability.blocks_analysis());
        // Only `frame.number` is fatal; every other gap stays a downgrade (§4.4).
        let no_time = FieldCapabilities {
            frame: false,
            ..FieldCapabilities::assume_supported()
        };
        assert!(no_time.blocks_analysis());
    }

    #[test]
    fn an_unprobed_engine_is_assumed_capable() {
        let capability = FieldCapabilities::assume_supported();
        assert!(!capability.blocks_analysis());
        assert!(capability.missing_groups().is_empty());
        for group in FIELD_GROUPS {
            assert!(capability.supports_group(group.0));
        }
    }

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
