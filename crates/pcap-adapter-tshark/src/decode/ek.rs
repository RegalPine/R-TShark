//! `-T ek` decoding: Explicit Kites JSON objects onto typed records.
//!
//! EK prefixes every key with its protocol and stores occurrences as arrays, so
//! the same first-value rules as the column decoder apply here.
use pcap_domain::{ByteCount, DissectionStatus, Endpoint, PacketNumber, PacketRecord, Timestamp};
use pcap_ports::AnalysisError;
use serde_json::Value;

/// Extracts the first string value stored under any of the candidate keys.
fn pick(layers: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        layers[*key]
            .as_array()
            .and_then(|values| values.first())
            .and_then(Value::as_str)
            .or_else(|| layers[*key].as_str())
            .map(str::to_owned)
    })
}

fn parse_number(raw: Option<String>) -> Option<u64> {
    raw.and_then(|value| {
        value
            .strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .or_else(|| value.trim().parse().ok())
    })
}

fn parse_u16(raw: Option<String>) -> Option<u16> {
    parse_number(raw).and_then(|value| u16::try_from(value).ok())
}

fn endpoint(layers: &Value, address_keys: &[&str], port: Option<u16>) -> Option<Endpoint> {
    pick(layers, address_keys).map(|address| Endpoint::network(address, port))
}

/// Decodes one EK record. `None` is returned for the index record that starts a
/// new packet block, which carries no fields of its own.
pub fn decode_record(line: &[u8], sequence: u64) -> Result<Option<PacketRecord>, AnalysisError> {
    let value: Value = serde_json::from_slice(line).map_err(|error| {
        AnalysisError::ParseFailed(format!(
            "invalid TShark EK JSON at output record {}: {error}",
            sequence + 1
        ))
    })?;
    if value.get("index").is_some() {
        return Ok(None);
    }
    let layers = value.get("layers").unwrap_or(&Value::Null);
    let timestamp = match pick(layers, &["frame_frame_time_epoch"]) {
        Some(raw) => Timestamp::from_epoch_seconds(&raw).map_err(|error| {
            AnalysisError::ParseFailed(format!("invalid frame.time_epoch: {error}"))
        })?,
        None => Timestamp::Unknown,
    };
    let original = parse_number(pick(layers, &["frame_frame_len"]));
    let captured = parse_number(pick(layers, &["frame_frame_cap_len"]));
    let original_length = ByteCount(original.or(captured).unwrap_or(0));
    let captured_length = ByteCount(captured.or(original).unwrap_or(0));
    let protocols = pick(layers, &["frame_frame_protocols"]);
    let info = pick(layers, &["_ws_col_Info", "frame_frame_info"]);
    let source_port = parse_u16(pick(layers, &["tcp_tcp_srcport", "udp_udp_srcport"]));
    let destination_port = parse_u16(pick(layers, &["tcp_tcp_dstport", "udp_udp_dstport"]));
    let flags = pick(layers, &["tcp_tcp_flags"])
        .as_deref()
        .and_then(|raw| u16::from_str_radix(raw.trim_start_matches("0x"), 16).ok());
    let marked = |key: &str| layers[key].is_string() || layers[key].is_array();

    let number = parse_number(pick(layers, &["frame_frame_number"]))
        .and_then(|value| PacketNumber::new(value).ok())
        .unwrap_or_else(|| {
            PacketNumber::new(sequence.saturating_add(1))
                .expect("a sequence-derived frame number is never zero")
        });
    let source = endpoint(layers, &["ip_ip_src", "ipv6_ipv6_src"], source_port)
        .or_else(|| pick(layers, &["eth_eth_src"]).map(Endpoint::link))
        .unwrap_or_else(Endpoint::unknown);
    let destination = endpoint(layers, &["ip_ip_dst", "ipv6_ipv6_dst"], destination_port)
        .or_else(|| pick(layers, &["eth_eth_dst"]).map(Endpoint::link))
        .unwrap_or_else(Endpoint::unknown);

    let dissection = if protocols.is_none() {
        DissectionStatus::Unknown
    } else if captured_length.get() < original_length.get() {
        DissectionStatus::Truncated
    } else {
        DissectionStatus::Dissected
    };

    Ok(Some(PacketRecord {
        number,
        timestamp,
        source,
        destination,
        protocols,
        captured_length,
        original_length,
        tcp_flags: flags,
        retransmission: marked("tcp_analysis_retransmission"),
        out_of_order: marked("tcp_analysis_out_of_order"),
        dissection,
        info,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ek(layers: Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "layers": layers })).expect("encodes")
    }

    #[test]
    fn the_index_record_carries_no_packet() {
        let index = serde_json::to_vec(&serde_json::json!({"index": {"frame_number": 1}}))
            .expect("encodes");
        assert_eq!(decode_record(&index, 0).expect("decodes"), None);
    }

    #[test]
    fn array_occurrences_use_the_first_value_and_scalars_still_work() {
        let record = decode_record(
            &ek(serde_json::json!({
                "frame_frame_number": ["12"],
                "frame_frame_time_epoch": "1700000000.5",
                "frame_frame_len": ["200"],
                "frame_frame_cap_len": ["96"],
                "frame_frame_protocols": ["eth:ip:tcp"],
                "ip_ip_src": ["10.0.0.1", "10.0.0.2"],
                "tcp_tcp_srcport": ["80"],
                "tcp_tcp_flags": ["0x00000010"],
                "tcp_analysis_retransmission": ["1"]
            })),
            0,
        )
        .expect("decodes")
        .expect("record");
        assert_eq!(record.number.get(), 12);
        assert_eq!(record.timestamp, Timestamp::micros(1_700_000_000_500_000));
        assert_eq!(record.source.address, "10.0.0.1");
        assert_eq!(record.source.port, Some(80));
        assert_eq!(record.original_length, ByteCount(200));
        assert_eq!(record.captured_length, ByteCount(96));
        assert_eq!(record.tcp_flags, Some(0x10));
        assert!(record.retransmission);
        assert!(!record.out_of_order);
        assert_eq!(record.dissection, DissectionStatus::Truncated);
    }

    #[test]
    fn malformed_json_names_the_offending_record() {
        let error = decode_record(b"{not json", 3).expect_err("must fail");
        assert!(
            matches!(error, AnalysisError::ParseFailed(message) if message.contains("output record 4"))
        );
    }

    #[test]
    fn a_missing_layers_object_stays_unknown() {
        let record = decode_record(&ek(serde_json::json!({})), 4)
            .expect("decodes")
            .expect("record");
        assert_eq!(
            record.number.get(),
            5,
            "the sequence keeps ordering meaningful"
        );
        assert_eq!(record.timestamp, Timestamp::Unknown);
        assert!(record.source.is_unknown());
        assert_eq!(record.dissection, DissectionStatus::Unknown);
        assert_eq!(record.captured_length, ByteCount(0));
    }
}
