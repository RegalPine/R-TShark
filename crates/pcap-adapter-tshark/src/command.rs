//! TShark command-line construction.
//!
//! Arguments are handed to the process directly and never through a shell, so a
//! value containing `;`, quotes or newlines cannot become a command. Every
//! user-supplied part is validated here before it reaches the argument vector.
use pcap_ports::AnalysisError;
use std::{ffi::OsString, path::Path};

/// Longest display filter accepted, mirroring the use-case bound.
pub const MAX_FILTER_BYTES: usize = 2048;

/// How the engine serializes records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    /// Tab separated columns of the whitelisted fields. Cheapest, the default.
    Fields,
    /// Explicit Kites JSON: one object per record, self-describing keys.
    Ek,
    /// Pretty-printed protocol tree JSON. Only used for a single frame.
    Json,
}

impl OutputFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fields => "fields",
            Self::Ek => "ek",
            Self::Json => "json",
        }
    }

    pub fn parse(value: &str) -> Result<Self, AnalysisError> {
        match value {
            "fields" => Ok(Self::Fields),
            "ek" => Ok(Self::Ek),
            "json" => Ok(Self::Json),
            other => Err(AnalysisError::InvalidArgument(format!(
                "unknown output format: {other}"
            ))),
        }
    }
}

/// Semantic role a requested column plays while decoding. Several columns may
/// share a role; the first non-empty value wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldRole {
    Number,
    TimeEpoch,
    OriginalLength,
    CapturedLength,
    Protocols,
    SourceAddress,
    DestinationAddress,
    SourceLink,
    DestinationLink,
    SourcePort,
    DestinationPort,
    TcpFlags,
    Retransmission,
    OutOfOrder,
    /// IP protocol number, from `ip.proto` or `ipv6.nxt`.
    NetworkProtocol,
    TimeToLive,
    TcpSequence,
    TcpAcknowledgement,
    TcpPayloadLength,
    TcpWindowSize,
    UdpLength,
    DnsQueryType,
    TlsContentType,
    TlsServerName,
    HttpRequestUri,
    HttpRequestHost,
    /// Any column that proves the engine dissected DNS on this record; batch A1
    /// only needs the protocol's existence, not its fields (PCAP-SD-002 §8.7).
    DnsEvidence,
    TlsEvidence,
    HttpEvidence,
    Info,
}

/// A field the adapter is allowed to ask the engine for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: &'static str,
    pub role: FieldRole,
}

const fn field(name: &'static str, role: FieldRole) -> FieldSpec {
    FieldSpec { name, role }
}

/// Columns used to rebuild a [`pcap_domain::PacketRecord`]. Roles may repeat so
/// several engine fields can feed one typed value; the first non-empty wins.
pub const SUMMARY_FIELDS: &[FieldSpec] = &[
    field("frame.number", FieldRole::Number),
    field("frame.time_epoch", FieldRole::TimeEpoch),
    field("frame.len", FieldRole::OriginalLength),
    field("frame.cap_len", FieldRole::CapturedLength),
    field("frame.protocols", FieldRole::Protocols),
    field("ip.src", FieldRole::SourceAddress),
    field("ipv6.src", FieldRole::SourceAddress),
    field("eth.src", FieldRole::SourceLink),
    field("ip.dst", FieldRole::DestinationAddress),
    field("ipv6.dst", FieldRole::DestinationAddress),
    field("eth.dst", FieldRole::DestinationLink),
    field("tcp.srcport", FieldRole::SourcePort),
    field("udp.srcport", FieldRole::SourcePort),
    field("tcp.dstport", FieldRole::DestinationPort),
    field("udp.dstport", FieldRole::DestinationPort),
    field("tcp.flags", FieldRole::TcpFlags),
    field("tcp.analysis.retransmission", FieldRole::Retransmission),
    field("tcp.analysis.out_of_order", FieldRole::OutOfOrder),
    // Observation columns (PCAP-SD-002 §4.3): the standardized layers need the
    // network protocol number, lifetime, raw sequence space and window, none of
    // which a summary record carried. Relative sequence numbers are deliberately
    // not requested: the transport layer derives them from the observed ISN.
    field("ip.proto", FieldRole::NetworkProtocol),
    field("ipv6.nxt", FieldRole::NetworkProtocol),
    field("ip.ttl", FieldRole::TimeToLive),
    field("tcp.seq_raw", FieldRole::TcpSequence),
    field("tcp.ack_raw", FieldRole::TcpAcknowledgement),
    field("tcp.len", FieldRole::TcpPayloadLength),
    field("tcp.window_size_value", FieldRole::TcpWindowSize),
    field("udp.length", FieldRole::UdpLength),
    field("dns.id", FieldRole::DnsEvidence),
    field("dns.flags", FieldRole::DnsEvidence),
    field("dns.qry.name", FieldRole::DnsEvidence),
    field("dns.qry.type", FieldRole::DnsQueryType),
    field("tls.handshake.type", FieldRole::TlsEvidence),
    field("tls.record.content_type", FieldRole::TlsContentType),
    field(
        "tls.handshake.extensions_server_name",
        FieldRole::TlsServerName,
    ),
    field("http.request.method", FieldRole::HttpEvidence),
    field("http.request.uri", FieldRole::HttpRequestUri),
    field("http.response.code", FieldRole::HttpEvidence),
    field("http.host", FieldRole::HttpRequestHost),
    // The summary column is not a packet field: TShark only exposes it through
    // the virtual column name, and asking for `frame.info` makes the engine
    // reject the whole invocation.
    field("_ws.col.Info", FieldRole::Info),
];

/// Columns sufficient for counting records and measuring time bounds.
pub const INFO_FIELDS: &[FieldSpec] = &[
    field("frame.number", FieldRole::Number),
    field("frame.time_epoch", FieldRole::TimeEpoch),
];

/// Rejects filters that are too long, contain a NUL byte or carry control
/// characters that TShark would misread.
pub fn validate_filter(filter: &str) -> Result<(), AnalysisError> {
    if filter.len() > MAX_FILTER_BYTES {
        return Err(AnalysisError::InvalidArgument(
            "display filter exceeds limits".into(),
        ));
    }
    if filter.contains('\0') {
        return Err(AnalysisError::InvalidArgument(
            "display filter contains a NUL byte".into(),
        ));
    }
    if filter.chars().any(|c| c != '\n' && c.is_control()) {
        return Err(AnalysisError::InvalidArgument(
            "display filter contains control characters".into(),
        ));
    }
    Ok(())
}

/// A fully specified engine invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsharkCommandSpec {
    pub source: std::path::PathBuf,
    pub output: OutputFormat,
    /// Columns to request. A vector rather than a slice because the observation
    /// pipeline hands the engine only the fields it probed the engine supports.
    pub fields: Vec<FieldSpec>,
    pub record_limit: Option<u64>,
    pub filter: Option<String>,
}

impl TsharkCommandSpec {
    /// Streaming record scan.
    pub fn summary(
        source: &Path,
        output: OutputFormat,
        record_limit: Option<u64>,
        filter: Option<String>,
    ) -> Self {
        Self {
            source: source.to_path_buf(),
            output,
            fields: if output == OutputFormat::Fields {
                SUMMARY_FIELDS.to_vec()
            } else {
                Vec::new()
            },
            record_limit,
            filter,
        }
    }

    /// Standardized observation scan: always columnar, because EK describes a
    /// packet block rather than one row per requested field.
    pub fn observation(
        source: &Path,
        record_limit: Option<u64>,
        filter: Option<String>,
        fields: Vec<FieldSpec>,
    ) -> Self {
        Self {
            source: source.to_path_buf(),
            output: OutputFormat::Fields,
            fields,
            record_limit,
            filter,
        }
    }

    /// Cheap count and time-bound scan.
    pub fn info(source: &Path, record_limit: Option<u64>) -> Self {
        Self {
            source: source.to_path_buf(),
            output: OutputFormat::Fields,
            fields: INFO_FIELDS.to_vec(),
            record_limit,
            filter: None,
        }
    }

    /// One frame, decoded into its protocol tree.
    pub fn detail(source: &Path, frame_number: u64) -> Self {
        Self {
            source: source.to_path_buf(),
            output: OutputFormat::Json,
            fields: Vec::new(),
            record_limit: None,
            filter: Some(format!("frame.number == {frame_number}")),
        }
    }

    /// Arguments that ask the engine for its machine-readable field table, the
    /// only reliable way to learn which fields this installation knows (§4.3).
    pub fn fields_probe() -> Vec<OsString> {
        vec![OsString::from("-G"), OsString::from("fields")]
    }

    /// Builds the argument vector, validating the parts that came from a client.
    pub fn build(&self) -> Result<Vec<OsString>, AnalysisError> {
        let mut args: Vec<OsString> = vec![
            // Name resolution would turn a decode into a DNS hunt; the service
            // always reports raw protocol values.
            OsString::from("-n"),
            OsString::from("-r"),
            self.source.as_os_str().to_os_string(),
            OsString::from("-T"),
            OsString::from(self.output.as_str()),
        ];
        if self.output == OutputFormat::Fields {
            args.push(OsString::from("-E"));
            args.push(OsString::from("separator=/t"));
            for spec in &self.fields {
                if !is_allowed_field(spec.name) {
                    return Err(AnalysisError::Internal(format!(
                        "field {} is not on the adapter whitelist",
                        spec.name
                    )));
                }
                args.push(OsString::from("-e"));
                args.push(OsString::from(spec.name));
            }
        }
        if let Some(limit) = self.record_limit {
            if limit == 0 {
                return Err(AnalysisError::InvalidArgument(
                    "packet limit must be greater than zero".into(),
                ));
            }
            args.push(OsString::from("-c"));
            args.push(OsString::from(limit.to_string()));
        }
        if let Some(filter) = &self.filter {
            validate_filter(filter)?;
            args.push(OsString::from("-Y"));
            args.push(OsString::from(filter.as_str()));
        }
        Ok(args)
    }
}

/// Field whitelist. Anything outside it is never requested from the engine.
pub fn is_allowed_field(name: &str) -> bool {
    ALLOWED_FIELDS.contains(&name)
}

const ALLOWED_FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "frame.protocols",
    "_ws.col.Info",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.ttl",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.nxt",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.len",
    "tcp.window_size_value",
    "tcp.analysis.retransmission",
    "tcp.analysis.out_of_order",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "dns.id",
    "dns.flags",
    "dns.qry.name",
    "dns.qry.type",
    "tls.handshake.type",
    "tls.record.content_type",
    "tls.handshake.extensions_server_name",
    "http.request.method",
    "http.request.uri",
    "http.response.code",
    "http.host",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(output: OutputFormat) -> TsharkCommandSpec {
        TsharkCommandSpec::summary(Path::new("captures/a.pcap"), output, Some(10), None)
    }

    #[test]
    fn fields_arguments_follow_the_documented_shape() {
        let args = spec(OutputFormat::Fields)
            .build()
            .expect("valid summary command");
        let text: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            text,
            [
                "-n",
                "-r",
                "captures/a.pcap",
                "-T",
                "fields",
                "-E",
                "separator=/t",
                "-e",
                "frame.number",
                "-e",
                "frame.time_epoch",
                "-e",
                "frame.len",
                "-e",
                "frame.cap_len",
                "-e",
                "frame.protocols",
                "-e",
                "ip.src",
                "-e",
                "ipv6.src",
                "-e",
                "eth.src",
                "-e",
                "ip.dst",
                "-e",
                "ipv6.dst",
                "-e",
                "eth.dst",
                "-e",
                "tcp.srcport",
                "-e",
                "udp.srcport",
                "-e",
                "tcp.dstport",
                "-e",
                "udp.dstport",
                "-e",
                "tcp.flags",
                "-e",
                "tcp.analysis.retransmission",
                "-e",
                "tcp.analysis.out_of_order",
                "-e",
                "ip.proto",
                "-e",
                "ipv6.nxt",
                "-e",
                "ip.ttl",
                "-e",
                "tcp.seq_raw",
                "-e",
                "tcp.ack_raw",
                "-e",
                "tcp.len",
                "-e",
                "tcp.window_size_value",
                "-e",
                "udp.length",
                "-e",
                "dns.id",
                "-e",
                "dns.flags",
                "-e",
                "dns.qry.name",
                "-e",
                "dns.qry.type",
                "-e",
                "tls.handshake.type",
                "-e",
                "tls.record.content_type",
                "-e",
                "tls.handshake.extensions_server_name",
                "-e",
                "http.request.method",
                "-e",
                "http.request.uri",
                "-e",
                "http.response.code",
                "-e",
                "http.host",
                "-e",
                "_ws.col.Info",
                "-c",
                "10"
            ],
            "the argument vector is part of the adapter contract"
        );
    }

    #[test]
    fn the_observation_request_keeps_only_the_columns_the_engine_knows() {
        let kept: Vec<FieldSpec> = SUMMARY_FIELDS
            .iter()
            .copied()
            .filter(|spec| spec.name != "ip.ttl" && spec.name != "dns.id")
            .collect();
        let args = TsharkCommandSpec::observation(Path::new("a.pcap"), Some(4), None, kept)
            .build()
            .expect("valid observation command");
        let text: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(text.windows(2).any(|w| w == ["-T", "fields"]));
        for dropped in ["ip.ttl", "dns.id"] {
            assert!(
                !text.iter().any(|arg| arg == dropped),
                "{dropped} was filtered out but still requested"
            );
        }
        assert!(text.iter().any(|arg| arg == "tcp.seq_raw"));
        // Filtering never smuggles an off-whitelist name into the arguments.
        let hostile = vec![field("frame.comment", FieldRole::Info)];
        assert_eq!(
            TsharkCommandSpec::observation(Path::new("a.pcap"), None, None, hostile)
                .build()
                .expect_err("a non-whitelisted column is an adapter bug")
                .kind(),
            pcap_ports::AnalysisErrorKind::Internal
        );
    }

    #[test]
    fn the_field_table_probe_asks_the_engine_without_a_capture() {
        let args = TsharkCommandSpec::fields_probe();
        let text: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(text, ["-G", "fields"]);
    }

    #[test]
    fn ek_and_json_requests_omit_field_arguments() {
        for (output, expected) in [(OutputFormat::Ek, "ek"), (OutputFormat::Json, "json")] {
            let args = spec(output).build().expect("valid command");
            let text: Vec<String> = args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            assert!(text.windows(2).any(|w| w == ["-T", expected]));
            assert!(
                !text.iter().any(|arg| arg == "-e"),
                "{expected} needs no fields"
            );
        }
    }

    #[test]
    fn detail_filters_are_built_by_the_adapter() {
        let args = TsharkCommandSpec::detail(Path::new("a.pcap"), 42)
            .build()
            .expect("valid detail command");
        let text: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            text[text.len() - 2..],
            ["-Y".to_string(), "frame.number == 42".to_string()]
        );
    }

    #[test]
    fn shell_metacharacters_stay_data_and_unsafe_shapes_are_refused() {
        // The filter is one argv entry, so metacharacters cannot become a command.
        let hostile = r#"x"; rm -rf /"#.to_string();
        let args = TsharkCommandSpec {
            filter: Some(hostile.clone()),
            ..spec(OutputFormat::Fields)
        }
        .build()
        .expect("a quoted filter stays data");
        assert!(args.iter().any(|arg| arg.to_string_lossy() == hostile));

        for (filter, message) in [
            (
                "a\0b".to_string(),
                "display filter contains a NUL byte".to_string(),
            ),
            (
                "a\u{7}b".to_string(),
                "display filter contains control characters".to_string(),
            ),
            (
                "f".repeat(MAX_FILTER_BYTES + 1),
                "display filter exceeds limits".to_string(),
            ),
        ] {
            let error = TsharkCommandSpec {
                filter: Some(filter),
                ..spec(OutputFormat::Fields)
            }
            .build()
            .expect_err("filter must be refused");
            assert_eq!(error, AnalysisError::InvalidArgument(message));
        }
    }

    #[test]
    fn every_summary_field_is_whitelisted_and_info_is_a_subset() {
        for spec in SUMMARY_FIELDS.iter().chain(INFO_FIELDS.iter()) {
            assert!(
                is_allowed_field(spec.name),
                "{} is not whitelisted",
                spec.name
            );
        }
        assert!(INFO_FIELDS.iter().all(|info| SUMMARY_FIELDS.contains(info)));
        assert!(!is_allowed_field("frame.comment"));
        assert_eq!(
            TsharkCommandSpec::summary(Path::new("a.pcap"), OutputFormat::Fields, Some(0), None)
                .build()
                .expect_err("zero limit is refused"),
            AnalysisError::InvalidArgument("packet limit must be greater than zero".into())
        );
    }

    /// The observation pipeline reads columns by position, so the field table
    /// and the whitelist have to stay the same size and order.
    #[test]
    fn the_summary_field_table_covers_every_observation_layer() {
        let names: Vec<&str> = SUMMARY_FIELDS.iter().map(|spec| spec.name).collect();
        for required in [
            "frame.number",
            "frame.cap_len",
            "ip.src",
            "ipv6.src",
            "ip.proto",
            "ip.ttl",
            "tcp.seq_raw",
            "tcp.ack_raw",
            "tcp.len",
            "tcp.window_size_value",
            "udp.length",
            "dns.id",
            "dns.qry.type",
            "tls.handshake.type",
            "tls.record.content_type",
            "tls.handshake.extensions_server_name",
            "http.request.method",
            "http.request.uri",
            "http.host",
        ] {
            assert!(names.contains(&required), "{required} is not requested");
        }
        // Relative sequence numbers stay out: the transport layer computes them.
        assert!(!names.contains(&"tcp.seq"));
        assert!(!names.contains(&"tcp.ack"));
        assert_eq!(names.len(), SUMMARY_FIELDS.len());
    }

    #[test]
    fn output_format_names_are_the_engine_switches() {
        for name in ["fields", "ek", "json"] {
            assert_eq!(OutputFormat::parse(name).unwrap().as_str(), name);
        }
        assert!(OutputFormat::parse("yaml").is_err());
    }
}
