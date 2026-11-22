//! Standardized per-record observations (PCAP-SD-002 §8).
//!
//! Every engine output mode has to map onto these types so that analysis never
//! sees one shape per decode path (§8.1). Absent values stay absent: an
//! `Option`::None means the source did not report the quantity, never that it
//! measured zero (§8.6, PCAP-PLAN-001 R-03). The validator here grades a record
//! the way §9.1 states, and §9.2 warns that `Partial` never means invalid:
//! a partial observation keeps travelling with its findings attached.
use crate::shared::value_objects::Timestamp;
use crate::DomainError;
use std::fmt;
use std::net::IpAddr;

/// Protocol segments that never carry an application-layer observation. A
/// `frame.protocols` chain ending in one of these needs no application fields.
pub const BASE_PROTOCOLS: &[&str] = &[
    "frame", "eth", "vlan", "ip", "ipv6", "arp", "tcp", "udp", "sctp", "icmp", "icmp6",
];

/// Fractional epoch time kept at the precision the engine reported (§8.6).
/// Digits are converted directly; no float ever touches the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketTimestamp {
    pub seconds: i64,
    /// Sub-second digits in nanoseconds, in floor convention: a pre-epoch
    /// time of -1.5s is stored as `seconds: -2, nanoseconds: 500_000_000`.
    pub nanoseconds: u32,
}

impl PacketTimestamp {
    /// Parses the fractional epoch seconds an engine prints for a timestamp
    /// field. Digits beyond nanosecond precision are dropped, never rounded,
    /// so a coarser source is never dressed up as a finer one.
    pub fn from_epoch_str(value: &str) -> Result<Self, DomainError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(DomainError::invalid_timestamp(value.to_owned()));
        }
        let negative = value.starts_with('-');
        let digits = value.trim_start_matches(['+', '-']);
        let (seconds, fraction) = match digits.split_once('.') {
            Some((seconds, fraction)) => (seconds, fraction),
            None => (digits, ""),
        };
        let invalid = || DomainError::invalid_timestamp(value.to_owned());
        if (seconds.is_empty() && fraction.is_empty())
            || (digits.contains('.') && fraction.is_empty())
            || !seconds.bytes().all(|b| b.is_ascii_digit())
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid());
        }
        let seconds: i64 = seconds.parse().map_err(|_| invalid())?;
        let nanoseconds: u32 = format!("{fraction:0<9}")
            .chars()
            .take(9)
            .collect::<String>()
            .parse()
            .map_err(|_| invalid())?;
        if negative {
            // Floor convention: the whole seconds round down, so a fraction
            // pushes the second count one further negative.
            let (seconds, nanoseconds) = if nanoseconds == 0 {
                (-seconds, 0)
            } else {
                (-seconds - 1, 1_000_000_000 - nanoseconds)
            };
            Ok(Self {
                seconds,
                nanoseconds,
            })
        } else {
            Ok(Self {
                seconds,
                nanoseconds,
            })
        }
    }

    /// Microsecond view onto the shared timestamp. Truncation is lossless for
    /// sources that report at most six fractional digits.
    pub const fn to_timestamp(self) -> Timestamp {
        let micros = self
            .seconds
            .saturating_mul(1_000_000)
            .saturating_add(self.nanoseconds as i64 / 1_000);
        Timestamp::micros(micros)
    }

    /// The inverse of [`Self::to_timestamp`]: a microsecond reading of a
    /// analysis-measured instant turned back into a frame stamp. Floor
    /// division keeps the fractional part non-negative, so a pre-epoch reading
    /// round-trips exactly as the parser's does.
    pub const fn from_micros(micros: i64) -> Self {
        Self {
            seconds: micros.div_euclid(1_000_000),
            nanoseconds: (micros.rem_euclid(1_000_000) * 1_000) as u32,
        }
    }
}

/// Frame-level lengths (§8.3). Stored and on-wire length are separate measured
/// quantities and are never substituted for one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameObservation {
    /// Bytes stored in the capture.
    pub captured_length: u32,
    /// Bytes on the wire, only when the source reports them reliably.
    pub original_length: Option<u32>,
    /// Capture interface id, when the file format records one.
    pub interface_id: Option<u32>,
}

impl FrameObservation {
    /// True when the stored record is shorter than what was on the wire.
    pub const fn is_truncated(&self) -> bool {
        match self.original_length {
            Some(original) => original > self.captured_length,
            None => false,
        }
    }

    /// True when the reported lengths contradict each other: stored bytes
    /// cannot exceed the frame that was on the wire (§9.1 capture length).
    pub const fn length_anomaly(&self) -> bool {
        match self.original_length {
            Some(original) => self.captured_length > original,
            None => false,
        }
    }
}

/// Link-layer addresses, kept as the strings the engine printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkObservation {
    pub source: String,
    pub destination: String,
}

/// Network-layer endpoints and the quantities that group a transport segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkObservation {
    pub source: IpAddr,
    pub destination: IpAddr,
    /// `ip.proto` / `ipv6.nxt`: the carried protocol number.
    pub protocol_number: Option<u8>,
    /// `ip.ttl` / IPv6 hop limit, when the engine reported it.
    pub ttl_or_hop_limit: Option<u8>,
}

/// One TCP segment as observed (§8.5). Header quantities are optional because
/// a truncated stored frame may simply not contain them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpObservation {
    pub source_port: u16,
    pub destination_port: u16,
    /// Raw sequence number, not the engine's relative one: ISN normalization
    /// is the transport layer's own computation (PCAP-SD-003 §8).
    pub sequence_number: Option<u32>,
    pub acknowledgement_number: Option<u32>,
    pub flags: Option<u16>,
    pub window_size: Option<u32>,
    pub payload_length: Option<u32>,
}

impl TcpObservation {
    /// Header fields the engine was asked for but did not report.
    pub fn missing_header_fields(&self) -> u8 {
        u8::from(self.sequence_number.is_none())
            + u8::from(self.acknowledgement_number.is_none())
            + u8::from(self.flags.is_none())
            + u8::from(self.window_size.is_none())
            + u8::from(self.payload_length.is_none())
    }
}

/// One UDP datagram as observed (§8.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpObservation {
    pub source_port: u16,
    pub destination_port: u16,
    /// Declared datagram length, absent when the frame was truncated.
    pub length: Option<u16>,
}

impl UdpObservation {
    /// Bytes a UDP header occupies, subtracted to reach the payload.
    const HEADER_BYTES: u64 = 8;

    /// Payload the datagram carried, `None` when the declared length is
    /// missing or smaller than the header it is supposed to include: a
    /// negative payload is not a measurement of zero (§9.1).
    pub fn payload_length(&self) -> Option<u64> {
        let declared = u64::from(self.length?);
        if declared < Self::HEADER_BYTES {
            // A length below the header it must contain states nothing about
            // this datagram: the payload is unmeasured, not zero (§9.1).
            return None;
        }
        Some(declared - Self::HEADER_BYTES)
    }
}

/// Transport segment carried by a record (§8.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportObservation {
    Tcp(TcpObservation),
    Udp(UdpObservation),
    Other {
        /// IP protocol number of an unclassified transport.
        protocol_number: Option<u8>,
    },
}

impl TransportObservation {
    /// Service ports in observed direction, when the transport names them.
    pub const fn ports(&self) -> Option<(u16, u16)> {
        match self {
            Self::Tcp(tcp) => Some((tcp.source_port, tcp.destination_port)),
            Self::Udp(udp) => Some((udp.source_port, udp.destination_port)),
            Self::Other { .. } => None,
        }
    }
}

/// SD-004 §5.2 DNS transaction correlation fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsFields {
    /// `dns.id` transaction identifier.
    pub transaction_id: u16,
    /// DNS flags response bit (0x8000): true when this is a response.
    pub is_response: bool,
    /// `dns.qry.name` queried name.
    pub query_name: Option<String>,
    /// `dns.qry.type` query type number (A=1, AAAA=28).
    pub query_type: Option<u16>,
    /// `dns.flags` RCODE bits 0-3, only meaningful when `is_response`.
    pub response_code: Option<u8>,
}

/// SD-004 §6.2, §6.8 TLS visible fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFields {
    /// `tls.record.content_type`: 20=CCS, 21=Alert, 22=Handshake, 23=AppData.
    pub content_type: Option<u8>,
    /// `tls.handshake.type`: 1=ClientHello, 2=ServerHello.
    pub handshake_type: Option<u8>,
    /// `tls.handshake.extensions_server_name` (SNI).
    pub server_name: Option<String>,
}

/// SD-004 §7.2 HTTP/1.x visible fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpFields {
    /// `http.request.method` (non-empty on request).
    pub request_method: Option<String>,
    /// `http.request.uri`.
    pub request_uri: Option<String>,
    /// `http.response.code` (non-empty on response).
    pub status_code: Option<u16>,
    /// `http.host`.
    pub host: Option<String>,
}

/// Application-layer protocol seen on a record (§8.7, SD-004 §2).
/// Structured variants carry the fields needed by the exchange engine (A2).
/// Missing application fields never invalidate the record (§8.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplicationObservation {
    Dns(DnsFields),
    Tls(TlsFields),
    Http(HttpFields),
    Other { protocol_name: String },
}

/// One packet standardized from whatever engine output mode produced it (§8.2).
///
/// The specification sketch keeps `timestamp` non-optional; it is optional here
/// because a record without a readable `frame.time_epoch` must stay a record
/// with a finding, and inventing a zero time would fake a measurement (§9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketObservation {
    pub packet_number: u64,
    pub timestamp: Option<PacketTimestamp>,
    pub frame: FrameObservation,
    pub link: Option<LinkObservation>,
    pub network: Option<NetworkObservation>,
    pub transport: Option<TransportObservation>,
    pub application: Vec<ApplicationObservation>,
    /// `frame.protocols` split into segments, in engine order.
    pub raw_protocols: Vec<String>,
}

impl PacketObservation {
    /// Last named protocol segment: the deepest one the engine dissected.
    pub fn top_protocol(&self) -> Option<&str> {
        self.raw_protocols.iter().rev().map(String::as_str).next()
    }

    /// Grades the record against the basic constraints of §9.1. Every failed
    /// check is reported; none of them silently discards the record except a
    /// missing frame number, which §9.1 drops outright.
    pub fn validate(&self) -> ObservationIssues {
        let mut issues = ObservationIssues::default();
        if self.packet_number == 0 {
            issues.malformed("frame number missing");
        }
        if self.timestamp.is_none() {
            issues.partial("capture timestamp missing");
        }
        if self.frame.captured_length == 0 {
            issues.partial("captured length missing");
        } else if self.frame.length_anomaly() {
            issues.partial("captured length exceeds on-wire length");
        }
        if self.network.is_none() && self.link.is_none() {
            issues.partial("no addressing layer observed");
        }
        let top = self.top_protocol();
        if self.transport.is_none() && matches!(top, Some("tcp") | Some("udp")) {
            issues.partial("transport fields missing");
        }
        if let Some(TransportObservation::Tcp(tcp)) = &self.transport {
            let missing = tcp.missing_header_fields();
            if missing > 0 {
                issues.partial(format!("tcp header fields incomplete ({missing} missing)"));
            }
        }
        if let Some(top) = top {
            let application_layer = !BASE_PROTOCOLS.contains(&top);
            if application_layer && self.application.is_empty() {
                issues.partial("application fields missing");
            }
        }
        issues
    }
}

/// How much of a record survived standardization (§9.2). `Partial` is a normal
/// grade for real captures and never marks a record invalid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PacketQuality {
    #[default]
    Valid,
    Partial,
    Malformed,
}

impl PacketQuality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Partial => "partial",
            Self::Malformed => "malformed",
        }
    }
}

impl fmt::Display for PacketQuality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The outcome of [`PacketObservation::validate`]: a grade plus the findings
/// that explain it. §9.3 requires the reasons to be recorded, never swallowed.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ObservationIssues {
    pub quality: PacketQuality,
    pub findings: Vec<String>,
}

impl ObservationIssues {
    pub fn is_clean(&self) -> bool {
        self.quality == PacketQuality::Valid
    }

    fn partial(&mut self, finding: impl Into<String>) {
        self.findings.push(finding.into());
        if self.quality == PacketQuality::Valid {
            self.quality = PacketQuality::Partial;
        }
    }

    fn malformed(&mut self, finding: impl Into<String>) {
        self.findings.push(finding.into());
        self.quality = PacketQuality::Malformed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(captured: u32, original: Option<u32>) -> FrameObservation {
        FrameObservation {
            captured_length: captured,
            original_length: original,
            interface_id: None,
        }
    }

    fn observation() -> PacketObservation {
        PacketObservation {
            packet_number: 1,
            timestamp: Some(PacketTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 123_456_000,
            }),
            frame: frame(100, Some(100)),
            link: None,
            network: None,
            transport: None,
            application: Vec::new(),
            raw_protocols: Vec::new(),
        }
    }

    #[test]
    fn epoch_digits_become_a_timestamp_without_float_drift() {
        let parsed = PacketTimestamp::from_epoch_str("1700000000.123456").expect("parses");
        assert_eq!(
            parsed,
            PacketTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 123_456_000
            }
        );
        assert_eq!(
            parsed.to_timestamp(),
            Timestamp::micros(1_700_000_000_123_456)
        );
        // A whole second carries no fraction and no fake nanoseconds.
        assert_eq!(
            PacketTimestamp::from_epoch_str("1700000000").expect("parses"),
            PacketTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 0
            }
        );
    }

    #[test]
    fn sub_nanosecond_digits_are_dropped_not_rounded_up() {
        let parsed = PacketTimestamp::from_epoch_str("1.1234567899").expect("parses");
        assert_eq!(parsed.nanoseconds, 123_456_789);
    }

    #[test]
    fn pre_epoch_times_round_down_into_floor_convention() {
        let parsed = PacketTimestamp::from_epoch_str("-1.5").expect("parses");
        assert_eq!(
            parsed,
            PacketTimestamp {
                seconds: -2,
                nanoseconds: 500_000_000
            }
        );
        assert_eq!(parsed.to_timestamp(), Timestamp::micros(-1_500_000));
        let whole = PacketTimestamp::from_epoch_str("-1700000000").expect("parses");
        assert_eq!(whole.seconds, -1_700_000_000);
        assert_eq!(whole.nanoseconds, 0);
    }

    #[test]
    fn unreadable_timestamps_are_rejected_not_guessed() {
        for value in ["", "  ", "abc", "1.2.3", "1e9", "1700000000."] {
            assert!(
                PacketTimestamp::from_epoch_str(value).is_err(),
                "{value:?} must not parse"
            );
        }
    }

    #[test]
    fn a_complete_record_validates_without_findings() {
        let mut record = observation();
        record.network = Some(NetworkObservation {
            source: "10.0.0.1".parse().expect("ipv4"),
            destination: "10.0.0.2".parse().expect("ipv4"),
            protocol_number: Some(6),
            ttl_or_hop_limit: Some(64),
        });
        record.transport = Some(TransportObservation::Tcp(TcpObservation {
            source_port: 1234,
            destination_port: 443,
            sequence_number: Some(7),
            acknowledgement_number: Some(1),
            flags: Some(0x18),
            window_size: Some(64_240),
            payload_length: Some(20),
        }));
        record.raw_protocols = ["eth", "ip", "tcp"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert!(record.validate().is_clean());
        assert_eq!(record.top_protocol(), Some("tcp"));
        assert_eq!(
            record.transport.as_ref().and_then(|t| t.ports()),
            Some((1234, 443))
        );
    }

    #[test]
    fn a_missing_frame_number_is_malformed_and_reports_why() {
        let mut record = observation();
        record.packet_number = 0;
        let issues = record.validate();
        assert_eq!(issues.quality, PacketQuality::Malformed);
        assert_eq!(issues.findings.first().unwrap(), "frame number missing");
    }

    #[test]
    fn absent_measurements_demote_the_record_to_partial() {
        let mut record = observation();
        record.timestamp = None;
        record.frame = frame(0, None);
        let issues = record.validate();
        assert_eq!(issues.quality, PacketQuality::Partial);
        assert_eq!(issues.findings.len(), 3);
        assert!(!record.frame.is_truncated());
    }

    #[test]
    fn truncation_is_a_normal_grade_but_a_long_record_is_a_finding() {
        let stored_short = FrameObservation {
            captured_length: 60,
            original_length: Some(100),
            interface_id: None,
        };
        assert!(stored_short.is_truncated());
        assert!(!stored_short.length_anomaly());
        let impossible = FrameObservation {
            captured_length: 101,
            original_length: Some(100),
            interface_id: None,
        };
        assert!(impossible.length_anomaly());
        let mut record = observation();
        record.frame = impossible;
        assert_eq!(record.validate().quality, PacketQuality::Partial);
    }

    #[test]
    fn an_incomplete_tcp_header_reports_how_many_fields_are_missing() {
        let mut record = observation();
        record.transport = Some(TransportObservation::Tcp(TcpObservation {
            source_port: 1,
            destination_port: 2,
            sequence_number: None,
            acknowledgement_number: None,
            flags: Some(0x10),
            window_size: None,
            payload_length: Some(0),
        }));
        let issues = record.validate();
        assert_eq!(issues.quality, PacketQuality::Partial);
        assert_eq!(
            issues.findings.last().unwrap(),
            "tcp header fields incomplete (3 missing)"
        );
    }

    #[test]
    fn application_layers_only_exist_when_the_engine_named_one() {
        let mut record = observation();
        record.raw_protocols = ["eth", "ip", "tcp", "http"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let issues = record.validate();
        assert_eq!(issues.quality, PacketQuality::Partial);
        assert_eq!(
            issues.findings.last().unwrap(),
            "application fields missing"
        );
        record.application = vec![ApplicationObservation::Other {
            protocol_name: "http".to_string(),
        }];
        assert_eq!(record.validate().quality, PacketQuality::Partial);
        // A bare transport chain asks for no application layer at all: the
        // remaining finding is the missing addressing of the sample record.
        record.raw_protocols = ["eth", "ip", "tcp"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(record.validate().quality, PacketQuality::Partial);
    }

    fn udp(length: Option<u16>) -> UdpObservation {
        UdpObservation {
            source_port: 53,
            destination_port: 5353,
            length,
        }
    }

    #[test]
    fn udp_payload_is_the_declared_span_without_its_header() {
        assert_eq!(udp(Some(8)).payload_length(), Some(0));
        assert_eq!(udp(Some(36)).payload_length(), Some(28));
        // A truncated frame that never reached the length field states nothing.
        assert_eq!(udp(None).payload_length(), None);
        // A declared length below the header it must contain is not a
        // measurement of zero payload (§9.1).
        assert_eq!(udp(Some(4)).payload_length(), None);
        assert_eq!(udp(Some(0)).payload_length(), None);
    }
}
