//! `-T fields` decoding: tab separated columns mapped onto a typed record.
use crate::command::FieldRole;
use crate::command::FieldSpec;
use pcap_domain::{ByteCount, DissectionStatus, Endpoint, PacketNumber, PacketRecord, Timestamp};
use pcap_ports::AnalysisError;
use std::str;

/// Separates columns within a record.
const COLUMN_SEPARATOR: u8 = b'\t';
/// Separates the occurrences of one field inside a column.
const VALUE_SEPARATOR: char = ',';

/// Splits a record line into columns, keeping the requested field order.
pub(crate) fn columns(line: &[u8]) -> Result<Vec<&str>, AnalysisError> {
    let text = strip_record_break(line);
    str::from_utf8(text)
        .map_err(|_| AnalysisError::ParseFailed("TShark emitted a field that is not UTF-8".into()))
        .map(|text| text.split(COLUMN_SEPARATOR as char).collect())
}

fn strip_record_break(line: &[u8]) -> &[u8] {
    let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
    trimmed.strip_suffix(b"\r").unwrap_or(trimmed)
}

/// First non-empty value of the columns that share a role.
pub(crate) fn value<'a>(
    specs: &'a [FieldSpec],
    row: &'a [&'a str],
    role: FieldRole,
) -> Option<&'a str> {
    specs
        .iter()
        .zip(row.iter())
        .filter(|(spec, _)| spec.role == role)
        .find_map(|(_, cell)| split_value(cell))
}

/// A column may carry several occurrences; the first one describes the record.
pub(crate) fn split_value(cell: &str) -> Option<&str> {
    cell.split(VALUE_SEPARATOR)
        .map(str::trim)
        .find(|part| !part.is_empty())
}

pub(crate) fn parse_number(raw: &str) -> Option<u64> {
    raw.strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .or_else(|| raw.parse::<u64>().ok())
}

pub(crate) fn parse_u16(raw: &str) -> Option<u16> {
    parse_number(raw).and_then(|value| u16::try_from(value).ok())
}

pub(crate) fn parse_flags(raw: &str) -> Option<u16> {
    raw.strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .and_then(|hex| u16::from_str_radix(hex, 16).ok())
}

/// Timestamps are measured values: an unparseable one is a broken record, not a
/// field to be quietly dropped.
fn parse_timestamp(raw: &str) -> Result<Timestamp, AnalysisError> {
    Timestamp::from_epoch_seconds(raw)
        .map_err(|error| AnalysisError::ParseFailed(format!("invalid frame.time_epoch: {error}")))
}

/// Decodes one `-T fields` record. Absent columns stay absent; the record number
/// falls back to the position the engine emitted so ordering is still meaningful.
pub fn decode_record(
    line: &[u8],
    specs: &[FieldSpec],
    sequence: u64,
) -> Result<PacketRecord, AnalysisError> {
    let mut cells = columns(line)?;
    // TShark prints every requested column, but a shorter record is not an error:
    // missing cells behave exactly like empty ones.
    cells.resize(specs.len(), "");

    let number = value(specs, &cells, FieldRole::Number)
        .and_then(parse_number)
        .and_then(|value| PacketNumber::new(value).ok())
        .unwrap_or_else(|| {
            PacketNumber::new(sequence.saturating_add(1))
                .expect("a sequence-derived frame number is never zero")
        });
    let timestamp = match value(specs, &cells, FieldRole::TimeEpoch) {
        Some(raw) => parse_timestamp(raw)?,
        None => Timestamp::Unknown,
    };
    let protocols = value(specs, &cells, FieldRole::Protocols).map(str::to_owned);

    let original = value(specs, &cells, FieldRole::OriginalLength).and_then(parse_number);
    let captured = value(specs, &cells, FieldRole::CapturedLength).and_then(parse_number);
    let original_length = ByteCount(original.or(captured).unwrap_or(0));
    let captured_length = ByteCount(captured.or(original).unwrap_or(0));

    let source_port = value(specs, &cells, FieldRole::SourcePort).and_then(parse_u16);
    let destination_port = value(specs, &cells, FieldRole::DestinationPort).and_then(parse_u16);
    let network_endpoint =
        |role, port| value(specs, &cells, role).map(|address| Endpoint::network(address, port));
    let link_endpoint = |role| {
        value(specs, &cells, role).map(|address| {
            let mut endpoint = Endpoint::link(address);
            endpoint.port = None;
            endpoint
        })
    };
    let source = network_endpoint(FieldRole::SourceAddress, source_port)
        .or_else(|| link_endpoint(FieldRole::SourceLink))
        .unwrap_or_else(Endpoint::unknown);
    let destination = network_endpoint(FieldRole::DestinationAddress, destination_port)
        .or_else(|| link_endpoint(FieldRole::DestinationLink))
        .unwrap_or_else(Endpoint::unknown);

    let tcp_flags = value(specs, &cells, FieldRole::TcpFlags).and_then(parse_flags);
    let retransmission = value(specs, &cells, FieldRole::Retransmission).is_some();
    let out_of_order = value(specs, &cells, FieldRole::OutOfOrder).is_some();

    let dissection = if protocols.is_none() {
        DissectionStatus::Unknown
    } else if captured_length.get() < original_length.get() {
        DissectionStatus::Truncated
    } else {
        DissectionStatus::Dissected
    };
    // The engine renders the info column itself; an empty one means it said
    // nothing, which is different from a record without a summary.
    let info = value(specs, &cells, FieldRole::Info).map(str::to_owned);

    Ok(PacketRecord {
        number,
        timestamp,
        source,
        destination,
        protocols,
        captured_length,
        original_length,
        tcp_flags,
        retransmission,
        out_of_order,
        dissection,
        info,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::FieldRole::*;
    use crate::command::{FieldSpec, SUMMARY_FIELDS};
    use pcap_domain::EndpointKind;

    const F: &[FieldSpec] = SUMMARY_FIELDS;

    /// Builds a line whose columns match `SUMMARY_FIELDS`, filling gaps with "".
    fn line(values: &[&str]) -> Vec<u8> {
        let mut cells: Vec<&str> = values.to_vec();
        cells.resize(F.len(), "");
        let mut text = cells.join("\t");
        text.push('\n');
        text.into_bytes()
    }

    fn decode(values: &[&str]) -> PacketRecord {
        super::decode_record(&line(values), F, 0).expect("decodes")
    }

    #[test]
    fn an_ipv4_tcp_record_maps_onto_every_typed_field() {
        let record = decode(&[
            "7",
            "1700000000.123456",
            "100",
            "60",
            "eth:ip:tcp",
            "10.0.0.1",
            "",
            "",
            "10.0.0.2",
            "",
            "",
            "1234",
            "",
            "443",
            "",
            "0x00000012",
            "",
            "",
        ]);
        assert_eq!(record.number, PacketNumber::new(7).unwrap());
        assert_eq!(record.timestamp, Timestamp::micros(1_700_000_000_123_456));
        assert_eq!(record.original_length, ByteCount(100));
        assert_eq!(record.captured_length, ByteCount(60));
        assert_eq!(record.protocols.as_deref(), Some("eth:ip:tcp"));
        assert_eq!(record.source.address, "10.0.0.1");
        assert_eq!(record.source.port, Some(1234));
        assert_eq!(record.destination.port, Some(443));
        assert_eq!(record.tcp_flags, Some(0x12));
        assert_eq!(record.dissection, DissectionStatus::Truncated);
        assert!(record.is_truncated());
    }

    #[test]
    fn duplicate_occurrences_use_the_first_value() {
        let record = decode(&["1", "", "", "", "", "10.0.0.1,10.0.0.9"]);
        assert_eq!(record.source.address, "10.0.0.1");
    }

    #[test]
    fn ipv6_and_link_layers_fall_back_in_order() {
        let record = decode(&[
            "1",
            "",
            "",
            "",
            "eth:ipv6:udp",
            "",
            "2001:db8::1",
            "",
            "",
            "",
            "",
        ]);
        assert_eq!(record.source.kind, EndpointKind::Network);
        assert_eq!(record.source.address, "2001:db8::1");
        let link_only = decode(&["1", "", "", "", "eth", "", "", "aa:bb:cc:dd:ee:ff"]);
        assert_eq!(link_only.source.kind, EndpointKind::Link);
        assert_eq!(link_only.source.port, None);
        assert_eq!(link_only.destination.kind, EndpointKind::Unknown);
    }

    #[test]
    fn tcp_analysis_flags_are_presence_not_text() {
        let record = decode(&[
            "1", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "1", "yes",
        ]);
        assert!(record.retransmission);
        assert!(record.out_of_order);
    }

    #[test]
    fn a_missing_cap_len_inherits_the_on_wire_length() {
        let record = decode(&["1", "", "68"]);
        assert_eq!(record.captured_length, ByteCount(68));
        assert_eq!(record.original_length, ByteCount(68));
        assert_eq!(record.dissection, DissectionStatus::Unknown);
    }

    #[test]
    fn unreadable_values_never_become_a_silent_zero() {
        let record = decode(&["not-a-number", "", "abc"]);
        assert_eq!(
            record.number,
            PacketNumber::new(1).unwrap(),
            "sequence fallback"
        );
        assert_eq!(record.timestamp, Timestamp::Unknown);
        assert_eq!(record.original_length, ByteCount(0));
        assert_eq!(record.tcp_flags, None);
        assert!(matches!(
            super::decode_record(&line(&["1", "-.-"]), F, 0),
            Err(AnalysisError::ParseFailed(_))
        ));
    }

    #[test]
    fn a_record_without_a_trailing_newline_still_decodes() {
        let raw = b"3\t1700000000\t64";
        let record = super::decode_record(raw, F, 0).expect("decodes");
        assert_eq!(record.number, PacketNumber::new(3).unwrap());
        assert_eq!(record.timestamp, Timestamp::micros(1_700_000_000_000_000));
        assert_eq!(record.original_length, ByteCount(64));
    }

    #[test]
    fn non_utf8_columns_are_reported_as_a_parse_failure() {
        let error = super::decode_record(&[0xff, 0xfe], F, 0)
            .expect_err("invalid encoding must not be guessed");
        assert_eq!(
            error,
            AnalysisError::ParseFailed("TShark emitted a field that is not UTF-8".into())
        );
    }

    #[test]
    fn hex_ports_and_flags_accept_both_spellings() {
        assert_eq!(parse_number("0x00000007"), Some(7));
        assert_eq!(parse_number("7"), Some(7));
        assert_eq!(parse_flags("0x00000012"), Some(0x12));
        assert_eq!(parse_flags("12"), None);
        assert_eq!(parse_u16("65535"), Some(65535));
        assert_eq!(parse_u16("65536"), None);
    }

    #[test]
    fn value_helper_ignores_empty_cells_before_a_match() {
        // One column per spec, in the order the engine emitted them.
        let cells = ["", "", "10.0.0.1", ""];
        let specs = [
            FieldSpec {
                name: "frame.number",
                role: Number,
            },
            FieldSpec {
                name: "ip.src",
                role: SourceAddress,
            },
            FieldSpec {
                name: "ip6.src",
                role: SourceAddress,
            },
            FieldSpec {
                name: "ip.dst",
                role: DestinationAddress,
            },
        ];
        assert_eq!(value(&specs, &cells, SourceAddress), Some("10.0.0.1"));
        assert_eq!(value(&specs, &cells, DestinationAddress), None);
    }
}
