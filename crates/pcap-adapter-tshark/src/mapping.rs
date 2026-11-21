//! Standardization of engine columns into [`PacketObservation`] records.
//!
//! The engine prints one tab separated row per record; this module turns that
//! row into the layered shape of PCAP-SD-002 §8 and grades it against §9. One
//! rule governs every branch below: a value that the engine did not print stays
//! absent. It is never replaced by a plausible default, because a fabricated
//! zero is indistinguishable from a measurement downstream (R-03).
//!
//! §4.3 distinguishes four states per field, and the mapping reports each
//! differently:
//! - the field was not requested, because this engine does not know it;
//! - the field was requested but this packet carries no value;
//! - a value is present but unreadable, which is a mapping failure;
//! - a value is present and usable.
use crate::command::{FieldRole, FieldSpec};
use crate::decode::fields;
use pcap_domain::{
    ApplicationObservation, DnsFields, FrameObservation, HttpFields, LinkObservation,
    NetworkObservation, ObservationIssues, PacketObservation, PacketQuality, PacketTimestamp,
    TcpObservation, TlsFields, TransportObservation, UdpObservation, BASE_PROTOCOLS,
};
use pcap_ports::{IssueKind, ObservationEvent, PacketIssue};
use std::net::IpAddr;

/// How one requested column presented itself in this record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cell<'a> {
    /// No column carries this field: the engine was never asked for it, because
    /// its own field table does not describe it (§4.4 downgrade).
    NotRequested,
    /// The column exists but this packet left it empty (§4.3 absent value).
    Absent,
    /// The engine printed something for this record.
    Value(&'a str),
}

impl<'a> Cell<'a> {
    /// Usable text, if there is any.
    pub const fn text(self) -> Option<&'a str> {
        match self {
            Self::Value(text) => Some(text),
            Self::NotRequested | Self::Absent => None,
        }
    }
}

/// One engine row resolved against the requested columns.
pub struct FieldRow<'a> {
    specs: &'a [FieldSpec],
    cells: Vec<&'a str>,
}

impl<'a> FieldRow<'a> {
    /// Reuses a caller's column vector, for the observation stream that keeps
    /// the requested field list alive across records.
    pub fn with_specs(specs: &'a [FieldSpec], mut cells: Vec<&'a str>) -> Self {
        // Short rows behave like empty trailing columns, exactly as the record
        // decoder treats them.
        cells.resize(specs.len(), "");
        Self { specs, cells }
    }

    /// The state of one engine field named `name`.
    pub fn cell(&self, name: &str) -> Cell<'_> {
        let mut found = Cell::NotRequested;
        for (spec, cell) in self.specs.iter().zip(self.cells.iter()) {
            if spec.name != name {
                continue;
            }
            if let Some(text) = fields::split_value(cell) {
                return Cell::Value(text);
            }
            found = Cell::Absent;
        }
        found
    }

    /// The first usable value among the columns sharing a semantic role. Used
    /// where one observation field has several engine spellings, such as the
    /// source address of IPv4 and IPv6.
    pub fn role(&self, role: FieldRole) -> Cell<'_> {
        // A role is requested as soon as one column carries it; the value then
        // comes from the shared first-non-empty rule of the record decoder.
        let requested = self.specs.iter().any(|spec| spec.role == role);
        match fields::value(self.specs, &self.cells, role) {
            Some(text) => Cell::Value(text),
            None if requested => Cell::Absent,
            None => Cell::NotRequested,
        }
    }

    /// The frame number column, which every other statement is keyed on.
    pub fn frame_number(&self) -> Cell<'_> {
        self.cell("frame.number")
    }
}

/// The issues one record accumulated while being standardized, plus the grade
/// they add up to (§9.2).
#[derive(Default)]
struct MappingReport {
    issues: Vec<PacketIssue>,
    quality: PacketQuality,
}

impl MappingReport {
    /// Records why a record is worse than clean. The grade only ever moves
    /// downwards, so a later finding cannot erase an earlier one.
    fn degrade(
        &mut self,
        packet_number: Option<u64>,
        kind: IssueKind,
        quality: PacketQuality,
        detail: impl Into<String>,
    ) {
        self.issues.push(PacketIssue {
            packet_number,
            kind,
            quality,
            detail: detail.into(),
        });
        if quality > self.quality {
            self.quality = quality;
        }
    }

    /// Quarantines a record that cannot be placed at all: §9.1 drops it, so no
    /// observation is emitted, only the report of why.
    fn dropped(mut self, issue: PacketIssue) -> Vec<ObservationEvent> {
        self.issues.push(issue);
        self.into_events()
    }

    /// Emits the standardized record first, then every reason it is incomplete:
    /// a partial record keeps travelling while its gaps stay visible (§9.2).
    fn finish(
        mut self,
        observation: PacketObservation,
        graded: ObservationIssues,
    ) -> Vec<ObservationEvent> {
        if !graded.is_clean() {
            self.issues.push(PacketIssue {
                packet_number: Some(observation.packet_number),
                kind: IssueKind::Validation,
                quality: graded.quality,
                detail: graded.findings.join("; "),
            });
        }
        let dropped =
            self.quality == PacketQuality::Malformed || graded.quality == PacketQuality::Malformed;
        let mut events = Vec::new();
        if !dropped {
            events.push(ObservationEvent::Packet(Box::new(observation)));
        }
        events.extend(self.issues.into_iter().map(ObservationEvent::Issue));
        events
    }

    fn into_events(self) -> Vec<ObservationEvent> {
        self.issues
            .into_iter()
            .map(ObservationEvent::Issue)
            .collect()
    }
}

/// Standardizes one `-T fields` record into observation events.
///
/// Nothing here fails the stream: §9.3 keeps a broken record to its own event,
/// and only engine-level problems reach the caller as a trailing `Err`. A row
/// whose frame number is unreadable reports no number either: the position of a
/// row is not the number of the packet, and guessing one would fabricate the
/// very identity the record lost.
pub fn observation_from_fields(line: &[u8], specs: &[FieldSpec]) -> Vec<ObservationEvent> {
    let cells = match fields::columns(line) {
        Ok(cells) => cells,
        Err(_) => {
            return vec![ObservationEvent::issue(
                None,
                IssueKind::RecordParse,
                PacketQuality::Malformed,
                "engine record is not valid UTF-8",
            )];
        }
    };
    let row = FieldRow::with_specs(specs, cells);
    standardize(&row)
}

/// Turns one resolved row into events. Split out so tests can build a row
/// directly from cells instead of re-encoding a line.
fn standardize(row: &FieldRow<'_>) -> Vec<ObservationEvent> {
    let mut report = MappingReport::default();

    // Every statement is keyed on the frame number: without it a record cannot
    // be placed, ordered or re-verified, so it is dropped and reported (§9.1).
    let number = match row.frame_number() {
        Cell::NotRequested => {
            return report.dropped(PacketIssue {
                packet_number: None,
                kind: IssueKind::Mapping,
                quality: PacketQuality::Malformed,
                detail: "frame.number was not requested from this engine".into(),
            })
        }
        Cell::Absent => {
            return report.dropped(PacketIssue {
                packet_number: None,
                kind: IssueKind::Validation,
                quality: PacketQuality::Malformed,
                detail: "frame.number is missing".into(),
            })
        }
        Cell::Value(raw) => match fields::parse_number(raw).filter(|value| *value > 0) {
            Some(value) => value,
            None => {
                return report.dropped(PacketIssue {
                    packet_number: None,
                    kind: IssueKind::Validation,
                    quality: PacketQuality::Malformed,
                    detail: format!("frame.number '{raw}' is not a positive packet number"),
                })
            }
        },
    };

    let timestamp = timestamp_of(row, number, &mut report);
    let frame = frame_of(row, number, &mut report);
    let link = link_of(row);
    let protocol_number = octet_of(
        row,
        FieldRole::NetworkProtocol,
        "network protocol",
        number,
        &mut report,
    );
    let ttl = octet_of(row, FieldRole::TimeToLive, "ip.ttl", number, &mut report);
    let network = network_of(row, protocol_number, ttl, number, &mut report);
    let transport = transport_of(row, protocol_number, number, &mut report);
    let raw_protocols = protocols_of(row);
    let application = application_of(row, &raw_protocols);

    let observation = PacketObservation {
        packet_number: number,
        timestamp,
        frame,
        link,
        network,
        transport,
        application,
        raw_protocols,
    };
    let graded = observation.validate();
    report.finish(observation, graded)
}

/// Fractional epoch seconds, kept at the precision the engine printed (§8.6).
fn timestamp_of(
    row: &FieldRow<'_>,
    number: u64,
    report: &mut MappingReport,
) -> Option<PacketTimestamp> {
    match row.cell("frame.time_epoch") {
        Cell::Value(raw) => match PacketTimestamp::from_epoch_str(raw) {
            Ok(timestamp) => Some(timestamp),
            Err(_) => {
                report.degrade(
                    Some(number),
                    IssueKind::Mapping,
                    PacketQuality::Partial,
                    format!("frame.time_epoch '{raw}' is not a fractional epoch time"),
                );
                None
            }
        },
        // A record without a timestamp is graded by the domain validator; the
        // mapping only adds why, so an engine gap is never blamed on the
        // capture (§4.4).
        Cell::NotRequested => {
            report.degrade(
                Some(number),
                IssueKind::Mapping,
                PacketQuality::Partial,
                "frame.time_epoch was not requested from this engine",
            );
            None
        }
        Cell::Absent => None,
    }
}

/// Stored and on-wire lengths stay separate quantities (§8.3).
fn frame_of(row: &FieldRow<'_>, number: u64, report: &mut MappingReport) -> FrameObservation {
    let captured = length_of(row, "frame.cap_len", number, report);
    let original = length_of(row, "frame.len", number, report);
    FrameObservation {
        captured_length: captured.unwrap_or(0),
        original_length: original,
        // No requested column carries an interface id, so the observation says
        // so instead of inventing one.
        interface_id: None,
    }
}

/// A frame length column read as bytes; an unreadable one is reported, not zeroed.
fn length_of(
    row: &FieldRow<'_>,
    name: &str,
    number: u64,
    report: &mut MappingReport,
) -> Option<u32> {
    match row.cell(name) {
        Cell::Value(raw) => {
            match fields::parse_number(raw).and_then(|value| u32::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    report.degrade(
                        Some(number),
                        IssueKind::Mapping,
                        PacketQuality::Partial,
                        format!("{name} '{raw}' is not a frame length"),
                    );
                    None
                }
            }
        }
        _ => None,
    }
}

/// Link-layer addresses, only when the engine printed both ends.
fn link_of(row: &FieldRow<'_>) -> Option<LinkObservation> {
    let source = row.cell("eth.src").text()?;
    let destination = row.cell("eth.dst").text()?;
    Some(LinkObservation {
        source: source.to_owned(),
        destination: destination.to_owned(),
    })
}

/// One small unsigned engine value read by semantic role, accepting both
/// decimal and hexadecimal spellings. Roles are used rather than field names
/// because one observation value can come from either spelling (`ip.proto` and
/// `ipv6.nxt` both give a protocol number).
fn octet_of(
    row: &FieldRow<'_>,
    role: FieldRole,
    label: &str,
    number: u64,
    report: &mut MappingReport,
) -> Option<u8> {
    match row.role(role) {
        Cell::Value(raw) => {
            match fields::parse_number(raw).and_then(|value| u8::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    report.degrade(
                        Some(number),
                        IssueKind::Mapping,
                        PacketQuality::Partial,
                        format!("{label} '{raw}' is not a number"),
                    );
                    None
                }
            }
        }
        _ => None,
    }
}

/// Network endpoints, dropped as a layer when an address is unreadable: the
/// observation then says what is missing instead of carrying a wrong address.
fn network_of(
    row: &FieldRow<'_>,
    protocol_number: Option<u8>,
    ttl: Option<u8>,
    number: u64,
    report: &mut MappingReport,
) -> Option<NetworkObservation> {
    let source = address_of(
        row,
        FieldRole::SourceAddress,
        "source address",
        number,
        report,
    )?;
    let destination = address_of(
        row,
        FieldRole::DestinationAddress,
        "destination address",
        number,
        report,
    )?;
    Some(NetworkObservation {
        source,
        destination,
        protocol_number,
        ttl_or_hop_limit: ttl,
    })
}

fn address_of(
    row: &FieldRow<'_>,
    role: FieldRole,
    label: &str,
    number: u64,
    report: &mut MappingReport,
) -> Option<IpAddr> {
    // IPv4 and IPv6 spellings share a role, so whichever the engine printed wins.
    match row.role(role) {
        Cell::Value(raw) => match raw.parse::<IpAddr>() {
            Ok(address) => Some(address),
            Err(_) => {
                report.degrade(
                    Some(number),
                    IssueKind::Mapping,
                    PacketQuality::Partial,
                    format!("{label} '{raw}' is not an IP address"),
                );
                None
            }
        },
        _ => None,
    }
}

/// The transport segment, classified by which ports the engine dissected.
fn transport_of(
    row: &FieldRow<'_>,
    protocol_number: Option<u8>,
    number: u64,
    report: &mut MappingReport,
) -> Option<TransportObservation> {
    let tcp_source = port_of(row, "tcp.srcport", number, report);
    let tcp_destination = port_of(row, "tcp.dstport", number, report);
    if tcp_source.is_some() || tcp_destination.is_some() {
        return match (tcp_source, tcp_destination) {
            (Some(source_port), Some(destination_port)) => {
                Some(TransportObservation::Tcp(TcpObservation {
                    source_port,
                    destination_port,
                    sequence_number: dword_of(row, "tcp.seq_raw", number, report),
                    acknowledgement_number: dword_of(row, "tcp.ack_raw", number, report),
                    flags: dword_of(row, "tcp.flags", number, report)
                        .and_then(|value| u16::try_from(value).ok()),
                    window_size: dword_of(row, "tcp.window_size_value", number, report),
                    payload_length: dword_of(row, "tcp.len", number, report),
                }))
            }
            _ => {
                report.degrade(
                    Some(number),
                    IssueKind::Mapping,
                    PacketQuality::Partial,
                    "tcp ports are incomplete",
                );
                Some(TransportObservation::Other { protocol_number })
            }
        };
    }
    let udp_source = port_of(row, "udp.srcport", number, report);
    let udp_destination = port_of(row, "udp.dstport", number, report);
    if udp_source.is_some() || udp_destination.is_some() {
        return match (udp_source, udp_destination) {
            (Some(source_port), Some(destination_port)) => {
                Some(TransportObservation::Udp(UdpObservation {
                    source_port,
                    destination_port,
                    length: port_of(row, "udp.length", number, report),
                }))
            }
            _ => {
                report.degrade(
                    Some(number),
                    IssueKind::Mapping,
                    PacketQuality::Partial,
                    "udp ports are incomplete",
                );
                Some(TransportObservation::Other { protocol_number })
            }
        };
    }
    // Neither transport was dissected: the protocol number is still a fact.
    protocol_number.map(|protocol_number| TransportObservation::Other {
        protocol_number: Some(protocol_number),
    })
}

fn port_of(row: &FieldRow<'_>, name: &str, number: u64, report: &mut MappingReport) -> Option<u16> {
    wide_of(row, name, number, report).and_then(|value| u16::try_from(value).ok())
}

/// A column the engine prints as a (possibly hexadecimal) whole number.
fn wide_of(row: &FieldRow<'_>, name: &str, number: u64, report: &mut MappingReport) -> Option<u64> {
    match row.cell(name) {
        Cell::Value(raw) => match fields::parse_number(raw) {
            Some(value) => Some(value),
            None => {
                report.degrade(
                    Some(number),
                    IssueKind::Mapping,
                    PacketQuality::Partial,
                    format!("{name} '{raw}' is not a number"),
                );
                None
            }
        },
        _ => None,
    }
}

fn dword_of(
    row: &FieldRow<'_>,
    name: &str,
    number: u64,
    report: &mut MappingReport,
) -> Option<u32> {
    wide_of(row, name, number, report).and_then(|value| u32::try_from(value).ok())
}

/// `frame.protocols` split in engine order.
fn protocols_of(row: &FieldRow<'_>) -> Vec<String> {
    row.cell("frame.protocols")
        .text()
        .map(|protocols| {
            protocols
                .split(':')
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Which application protocol the engine dissected, producing structured
/// observations when DNS/TLS/HTTP fields are present (§8.7, SD-004 §2).
/// Falls back to protocol-name-only for unrecognized stacks.
fn application_of(row: &FieldRow<'_>, raw_protocols: &[String]) -> Vec<ApplicationObservation> {
    let mut result = Vec::new();
    if let Some(dns) = dns_fields_of(row) {
        result.push(ApplicationObservation::Dns(dns));
    }
    if let Some(tls) = tls_fields_of(row) {
        result.push(ApplicationObservation::Tls(tls));
    }
    if let Some(http) = http_fields_of(row) {
        result.push(ApplicationObservation::Http(http));
    }
    if result.is_empty() {
        if let Some(name) = raw_protocols
            .iter()
            .rev()
            .map(String::as_str)
            .find(|name| !BASE_PROTOCOLS.contains(name))
        {
            result.push(ApplicationObservation::Other {
                protocol_name: name.to_owned(),
            });
        } else {
            // Without a protocol stack, the application columns still name the protocol.
            let named = [
                (
                    "dns",
                    row.cell("dns.id").text().is_some()
                        || row.cell("dns.qry.name").text().is_some(),
                ),
                ("tls", row.cell("tls.handshake.type").text().is_some()),
                (
                    "http",
                    row.cell("http.request.method").text().is_some()
                        || row.cell("http.response.code").text().is_some(),
                ),
            ];
            result.extend(
                named
                    .into_iter()
                    .filter(|(_, present)| *present)
                    .map(|(name, _)| ApplicationObservation::Other {
                        protocol_name: name.to_owned(),
                    }),
            );
        }
    }
    result
}

/// Parse DNS fields from the row. Returns None if dns.id is absent.
fn dns_fields_of(row: &FieldRow<'_>) -> Option<DnsFields> {
    let id_raw = row.cell("dns.id").text()?;
    let transaction_id = fields::parse_number(id_raw).and_then(|v| u16::try_from(v).ok())?;
    let flags_raw = row.cell("dns.flags").text();
    let (is_response, response_code) = match flags_raw {
        Some(raw) => {
            let flags = fields::parse_number(raw)? as u16;
            (
                (flags & 0x8000) != 0,
                if (flags & 0x8000) != 0 {
                    Some((flags & 0xF) as u8)
                } else {
                    None
                },
            )
        }
        None => (false, None),
    };
    let query_name = row.cell("dns.qry.name").text().map(str::to_owned);
    let query_type = row
        .cell("dns.qry.type")
        .text()
        .and_then(fields::parse_number)
        .and_then(|v| u16::try_from(v).ok());
    Some(DnsFields {
        transaction_id,
        is_response,
        query_name,
        query_type,
        response_code,
    })
}

/// Parse TLS fields from the row. Returns None if tls.handshake.type is absent.
fn tls_fields_of(row: &FieldRow<'_>) -> Option<TlsFields> {
    let hs_raw = row.cell("tls.handshake.type").text()?;
    let handshake_type = fields::parse_number(hs_raw).and_then(|v| u8::try_from(v).ok())?;
    let content_type = row
        .cell("tls.record.content_type")
        .text()
        .and_then(fields::parse_number)
        .and_then(|v| u8::try_from(v).ok());
    let server_name = row
        .cell("tls.handshake.extensions_server_name")
        .text()
        .map(str::to_owned);
    Some(TlsFields {
        content_type,
        handshake_type: Some(handshake_type),
        server_name,
    })
}

/// Parse HTTP fields from the row. Returns None if neither method nor status present.
fn http_fields_of(row: &FieldRow<'_>) -> Option<HttpFields> {
    let request_method = row.cell("http.request.method").text().map(str::to_owned);
    let status_code_raw = row.cell("http.response.code").text();
    let status_code = status_code_raw
        .and_then(fields::parse_number)
        .and_then(|v| u16::try_from(v).ok());
    if request_method.is_none() && status_code.is_none() {
        return None;
    }
    let request_uri = row.cell("http.request.uri").text().map(str::to_owned);
    let host = row.cell("http.host").text().map(str::to_owned);
    Some(HttpFields {
        request_method,
        request_uri,
        status_code,
        host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::SUMMARY_FIELDS;

    /// Builds an engine row from named values, leaving every other requested
    /// column empty the way the engine does for a packet that lacks it.
    fn row(values: &[(&str, &str)]) -> Vec<u8> {
        let mut cells = vec![String::new(); SUMMARY_FIELDS.len()];
        for (name, value) in values {
            let index = SUMMARY_FIELDS
                .iter()
                .position(|spec| spec.name == *name)
                .unwrap_or_else(|| panic!("{name} is not on the field table"));
            cells[index] = (*value).to_owned();
        }
        let mut text = cells.join("\t");
        text.push('\n');
        text.into_bytes()
    }

    fn map(values: &[(&str, &str)]) -> Vec<ObservationEvent> {
        observation_from_fields(&row(values), SUMMARY_FIELDS)
    }

    /// The one record a clean row must produce, or a panic naming the issues.
    fn packet(values: &[(&str, &str)]) -> PacketObservation {
        let events = map(values);
        let issues: Vec<&PacketIssue> = events
            .iter()
            .filter_map(|event| match event {
                ObservationEvent::Issue(issue) => Some(issue),
                ObservationEvent::Packet(_) => None,
            })
            .collect();
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        events
            .iter()
            .find_map(|event| match event {
                ObservationEvent::Packet(observation) => Some((**observation).clone()),
                ObservationEvent::Issue(_) => None,
            })
            .expect("a valid record is standardized")
    }

    fn issues(values: &[(&str, &str)]) -> Vec<PacketIssue> {
        map(values)
            .into_iter()
            .filter_map(|event| match event {
                ObservationEvent::Issue(issue) => Some(issue),
                ObservationEvent::Packet(_) => None,
            })
            .collect()
    }

    fn tcp_row<'a>(extra: &'a [(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut values = vec![
            ("frame.number", "7"),
            ("frame.time_epoch", "1700000000.123456"),
            ("frame.len", "100"),
            ("frame.cap_len", "60"),
            ("frame.protocols", "eth:ip:tcp"),
            ("ip.src", "10.0.0.1"),
            ("ip.dst", "10.0.0.2"),
            ("eth.src", "aa:bb:cc:dd:ee:ff"),
            ("eth.dst", "00:11:22:33:44:55"),
            ("tcp.srcport", "1234"),
            ("tcp.dstport", "443"),
            ("tcp.flags", "0x00000012"),
            ("ip.proto", "0x0006"),
            ("ip.ttl", "64"),
            ("tcp.seq_raw", "0x00000001"),
            ("tcp.ack_raw", "0x00000002"),
            ("tcp.len", "0"),
            ("tcp.window_size_value", "64240"),
        ];
        values.extend_from_slice(extra);
        values
    }

    #[test]
    fn an_ipv4_tcp_row_is_standardized_layer_by_layer() {
        let observation = packet(&tcp_row(&[]));
        assert_eq!(observation.packet_number, 7);
        assert_eq!(
            observation.timestamp,
            Some(PacketTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 123_456_000
            })
        );
        assert_eq!(observation.frame.captured_length, 60);
        assert_eq!(observation.frame.original_length, Some(100));
        // A stored record shorter than the wire record is a measured truncation,
        // not a defect: the lengths stay separate quantities (§8.3).
        assert!(observation.frame.is_truncated());
        assert_eq!(
            observation.link.as_ref().expect("link layer").source,
            "aa:bb:cc:dd:ee:ff"
        );
        let network = observation.network.as_ref().expect("network layer");
        assert_eq!(network.source.to_string(), "10.0.0.1");
        assert_eq!(network.destination.to_string(), "10.0.0.2");
        assert_eq!(network.protocol_number, Some(6));
        assert_eq!(network.ttl_or_hop_limit, Some(64));
        let TransportObservation::Tcp(tcp) = observation.transport.as_ref().expect("tcp") else {
            panic!("a tcp row maps onto the tcp observation")
        };
        assert_eq!(tcp.source_port, 1234);
        assert_eq!(tcp.destination_port, 443);
        // Raw sequence numbers are kept raw: relative numbering is derived, not
        // requested (PCAP-SD-003 §8).
        assert_eq!(tcp.sequence_number, Some(1));
        assert_eq!(tcp.acknowledgement_number, Some(2));
        assert_eq!(tcp.flags, Some(0x12));
        assert_eq!(tcp.window_size, Some(64_240));
        assert_eq!(tcp.payload_length, Some(0));
        assert_eq!(tcp.missing_header_fields(), 0);
        assert_eq!(observation.raw_protocols, ["eth", "ip", "tcp"]);
        assert!(observation.application.is_empty());
    }

    #[test]
    fn an_ipv6_row_uses_the_next_header_as_protocol_number() {
        let observation = packet(&[
            ("frame.number", "1"),
            ("frame.time_epoch", "1700000000.5"),
            ("frame.len", "80"),
            ("frame.cap_len", "80"),
            ("frame.protocols", "eth:ipv6:udp"),
            ("ipv6.src", "2001:db8::1"),
            ("ipv6.dst", "2001:db8::2"),
            ("ipv6.nxt", "17"),
            ("udp.srcport", "5353"),
            ("udp.dstport", "53"),
            ("udp.length", "42"),
        ]);
        let network = observation.network.as_ref().expect("ipv6 layer");
        assert_eq!(network.source.to_string(), "2001:db8::1");
        assert_eq!(network.protocol_number, Some(17));
        // No hop limit column is requested, so the observation reports no value
        // rather than borrowing the IPv4 one.
        assert_eq!(network.ttl_or_hop_limit, None);
        let TransportObservation::Udp(udp) = observation.transport.as_ref().expect("udp") else {
            panic!("a udp row maps onto the udp observation")
        };
        assert_eq!((udp.source_port, udp.destination_port), (5353, 53));
        assert_eq!(udp.length, Some(42));
        assert_eq!(
            observation.top_protocol(),
            Some("udp"),
            "the stack order is preserved"
        );
    }

    #[test]
    fn a_transport_the_engine_did_not_classify_keeps_the_protocol_number() {
        let observation = packet(&[
            ("frame.number", "3"),
            ("frame.time_epoch", "1700000000.000001"),
            ("frame.len", "60"),
            ("frame.cap_len", "60"),
            ("frame.protocols", "eth:ip:icmp"),
            ("ip.src", "10.0.0.1"),
            ("ip.dst", "10.0.0.9"),
            ("ip.proto", "0x0001"),
        ]);
        let TransportObservation::Other { protocol_number } =
            observation.transport.as_ref().expect("other transport")
        else {
            panic!("icmp is neither tcp nor udp")
        };
        assert_eq!(*protocol_number, Some(1));
        assert!(
            observation.link.is_none(),
            "no link columns were printed, so no link layer is claimed"
        );
    }

    #[test]
    fn an_unreadable_address_quarantines_the_layer_it_belongs_to() {
        // A later value for the same column replaces the one the helper seeds,
        // which is how a broken engine field is simulated.
        let values = tcp_row(&[("ip.src", "not-an-address")]);
        let events = map(&values);
        let observation = events
            .iter()
            .find_map(|event| match event {
                ObservationEvent::Packet(observation) => Some((**observation).clone()),
                ObservationEvent::Issue(_) => None,
            })
            .expect("a partial record still travels");
        assert!(
            observation.network.is_none(),
            "a wrong address is never guessed into a layer"
        );
        let reported = issues(&values);
        assert!(
            reported
                .iter()
                .any(|issue| issue.kind == IssueKind::Mapping
                    && issue.detail.contains("not-an-address")),
            "the unreadable value is named: {reported:?}"
        );
        assert!(reported
            .iter()
            .any(|issue| issue.quality == PacketQuality::Partial));
    }

    #[test]
    fn a_record_without_a_frame_number_is_dropped_and_reported() {
        let mut values = tcp_row(&[]);
        values.retain(|(name, _)| *name != "frame.number");
        let events = map(&values);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, ObservationEvent::Packet(_))),
            "§9.1 drops a record that cannot be placed"
        );
        let reported = issues(&values);
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].packet_number, None);
        assert_eq!(reported[0].quality, PacketQuality::Malformed);
        assert_eq!(reported[0].kind, IssueKind::Validation);
    }

    #[test]
    fn a_zero_frame_number_is_not_a_position() {
        let reported = issues(&tcp_row(&[("frame.number", "0")]));
        assert_eq!(reported.len(), 1, "the duplicate value is one issue");
        assert!(reported[0].detail.contains("positive"), "{:?}", reported[0]);
    }

    #[test]
    fn a_field_the_engine_was_not_asked_for_is_an_engine_gap() {
        // Drop the timestamp column the way the capability filter would.
        let specs: Vec<FieldSpec> = SUMMARY_FIELDS
            .iter()
            .copied()
            .filter(|spec| spec.name != "frame.time_epoch")
            .collect();
        let events = observation_from_fields(&row(&tcp_row(&[])), &specs);
        let reported: Vec<PacketIssue> = events
            .iter()
            .filter_map(|event| match event {
                ObservationEvent::Issue(issue) => Some(issue.clone()),
                ObservationEvent::Packet(_) => None,
            })
            .collect();
        assert!(
            reported
                .iter()
                .any(|issue| issue.detail.contains("not requested from this engine")),
            "an engine gap is reported as one: {reported:?}"
        );
        let observation = events
            .iter()
            .find_map(|event| match event {
                ObservationEvent::Packet(observation) => Some((**observation).clone()),
                ObservationEvent::Issue(_) => None,
            })
            .expect("the record is still standardized");
        assert_eq!(
            observation.timestamp, None,
            "a missing timestamp is never faked as the epoch"
        );
    }

    #[test]
    fn application_protocols_are_named_from_the_stack_or_from_their_columns() {
        let http = packet(&tcp_row(&[
            ("frame.protocols", "eth:ip:tcp:http"),
            ("tcp.len", "300"),
        ]));
        // No http.request.method or http.response.code present → fallback to Other.
        assert_eq!(
            http.application,
            vec![ApplicationObservation::Other {
                protocol_name: "http".into()
            }]
        );
        // DNS structured observation: dns.id present → Dns(DnsFields).
        let dns = packet(&[
            ("frame.number", "9"),
            ("frame.time_epoch", "1700000000.000000"),
            ("frame.len", "70"),
            ("frame.cap_len", "70"),
            ("ip.src", "10.0.0.1"),
            ("ip.dst", "10.0.0.53"),
            ("udp.srcport", "51111"),
            ("udp.dstport", "53"),
            ("dns.id", "0x1a2b"),
        ]);
        assert_eq!(
            dns.application,
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1a2b,
                is_response: false,
                query_name: None,
                query_type: None,
                response_code: None,
            })]
        );
        assert!(dns.raw_protocols.is_empty());
        // DNS response with flags: is_response=true, rcode=0.
        let dns_resp = packet(&[
            ("frame.number", "10"),
            ("frame.time_epoch", "1700000000.050000"),
            ("frame.len", "100"),
            ("frame.cap_len", "100"),
            ("ip.src", "10.0.0.53"),
            ("ip.dst", "10.0.0.1"),
            ("udp.srcport", "53"),
            ("udp.dstport", "51111"),
            ("dns.id", "0x1a2b"),
            ("dns.flags", "0x8180"),
            ("dns.qry.name", "example.com"),
            ("dns.qry.type", "1"),
        ]);
        assert_eq!(
            dns_resp.application,
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1a2b,
                is_response: true,
                query_name: Some("example.com".into()),
                query_type: Some(1),
                response_code: Some(0),
            })]
        );
    }

    #[test]
    fn a_non_utf8_record_is_quarantined_instead_of_failing_the_stream() {
        let events = observation_from_fields(&[0xff, 0xfe, b'\t', b'1'], SUMMARY_FIELDS);
        assert_eq!(events.len(), 1);
        let ObservationEvent::Issue(issue) = &events[0] else {
            panic!("a broken line cannot become a record")
        };
        assert_eq!(issue.kind, IssueKind::RecordParse);
        assert_eq!(issue.quality, PacketQuality::Malformed);
    }

    #[test]
    fn incomplete_tcp_headers_degrade_the_record_but_keep_it_flowing() {
        let mut values = tcp_row(&[]);
        values.retain(|(name, _)| !["tcp.seq_raw", "tcp.window_size_value"].contains(name));
        let events = map(&values);
        let observation = events
            .iter()
            .find_map(|event| match event {
                ObservationEvent::Packet(observation) => Some((**observation).clone()),
                ObservationEvent::Issue(_) => None,
            })
            .expect("an incomplete header is still a record");
        let TransportObservation::Tcp(tcp) = observation.transport.as_ref().expect("tcp") else {
            panic!("tcp ports were present")
        };
        assert_eq!(tcp.sequence_number, None);
        assert_eq!(tcp.window_size, None);
        assert_eq!(tcp.missing_header_fields(), 2);
        let reported = issues(&values);
        assert!(reported.iter().any(|issue| {
            issue.kind == IssueKind::Validation
                && issue.quality == PacketQuality::Partial
                && issue.detail.contains("2 missing")
        }));
    }

    #[test]
    fn a_row_shorter_than_the_field_table_behaves_like_empty_columns() {
        let events = observation_from_fields(b"12\t1700000000.0\n", SUMMARY_FIELDS);
        let observation = events
            .iter()
            .find_map(|event| match event {
                ObservationEvent::Packet(observation) => Some((**observation).clone()),
                ObservationEvent::Issue(_) => None,
            })
            .expect("a short row is standardized");
        assert_eq!(observation.packet_number, 12);
        assert_eq!(observation.frame.captured_length, 0);
        let finding = observation
            .validate()
            .findings
            .iter()
            .any(|finding| finding.contains("captured length missing"));
        assert!(finding, "the missing length is a finding");
    }
}
