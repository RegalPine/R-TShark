//! The shared sample-decoding chain (SD-014 §4.4, A6 批次 4).
//!
//! `sample_anomalies.rs` and `e2e_scenarios.rs` both read committed sample
//! bytes back into observations, so the decoder lives here once and each
//! target includes it with `#[path = "capture_reader.rs"] mod capture_reader;`
//! followed by `use capture_reader::*;`. Everything here is deliberately
//! local: `synth.rs` writes these bytes, so reading them back needs no
//! engine; the tshark-conditional chain over the same files lives in
//! `crates/pcap-adapter-tshark/tests/engine.rs`. A decoding step asserts
//! instead of guessing — a sample this reader cannot bound is a bug in the
//! sample, not an invitation to invent records.
//!
//! The module refers to `crate::synth`, so a target that includes this file
//! must also include `tests/fixtures/synth.rs` as `mod synth`.

use crate::synth;
use futures::stream::BoxStream;
use pcap_domain::{
    ApplicationObservation, DnsFields, FrameObservation, HttpFields, NetworkObservation,
    PacketObservation, PacketTimestamp, TcpObservation, TlsFields, TransportObservation,
    UdpObservation,
};
use pcap_ports::{AnalysisError, ObservationEvent};
use std::net::IpAddr;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Reading a sample back into observations
// ---------------------------------------------------------------------------

/// One stored record: its stamp and the bytes the file keeps for it.
pub(crate) struct Record {
    pub(crate) seconds: u32,
    pub(crate) micros: u32,
    /// Declared length on the wire.
    original: u32,
    pub(crate) data: Vec<u8>,
}

/// A whole capture, or what of it the file actually stored.
pub(crate) struct Container {
    pub(crate) records: Vec<Record>,
    /// True when the file stopped inside a record header or body, which is the
    /// container's own statement that the reading did not reach the end.
    pub(crate) truncated: bool,
}

pub(crate) fn u32_at(data: &[u8], offset: usize, swapped: bool) -> u32 {
    let raw = [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ];
    if swapped {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    }
}

pub(crate) fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

/// Reads a classic-pcap container. The samples are all written by `synth.rs`
/// with the microsecond magic, in either byte order; anything else this reader
/// declines to interpret, because inventing records for an unrecognised
/// container would fabricate evidence.
pub(crate) fn read_container(bytes: &[u8]) -> Container {
    const MAGIC_LE: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
    const MAGIC_BE: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
    let swapped = match bytes.get(..4) {
        Some(head) if *head == MAGIC_LE => false,
        Some(head) if *head == MAGIC_BE => true,
        _ => {
            return Container {
                records: Vec::new(),
                truncated: !bytes.is_empty(),
            }
        }
    };
    let mut records = Vec::new();
    let mut offset = 24usize;
    loop {
        if offset == bytes.len() {
            return Container {
                records,
                truncated: false,
            };
        }
        if bytes.len() - offset < 16 {
            // A header that did not make it into the file.
            return Container {
                records,
                truncated: true,
            };
        }
        let seconds = u32_at(bytes, offset, swapped);
        let micros = u32_at(bytes, offset + 4, swapped);
        let stored = u32_at(bytes, offset + 8, swapped);
        let original = u32_at(bytes, offset + 12, swapped);
        let body = offset + 16;
        let Some(end) = body.checked_add(usize::try_from(stored).expect("a bounded length")) else {
            return Container {
                records,
                truncated: true,
            };
        };
        if end > bytes.len() {
            return Container {
                records,
                truncated: true,
            };
        }
        records.push(Record {
            seconds,
            micros,
            original,
            data: bytes[body..end].to_vec(),
        });
        offset = end;
    }
}

/// Turns one frame into the observation the engine would have reported for the
/// same bytes: Ethernet + IPv4 + TCP or UDP, with the application fields the
/// payload visibly carries.
pub(crate) fn observe(number: u64, record: &Record) -> PacketObservation {
    let data = &record.data;
    assert!(
        data.len() >= 14,
        "sample frame {number} is shorter than an Ethernet header: {} bytes",
        data.len()
    );
    let ether_type = u16_at(data, 12);
    assert_eq!(ether_type, 0x0800, "sample frame {number} is not IPv4");
    let ip = &data[14..];
    assert_eq!(
        ip[0] >> 4,
        4,
        "sample frame {number} is not IPv4 but version {}",
        ip[0] >> 4
    );
    let header = usize::from(ip[0] & 0x0f) * 4;
    let protocol = ip[9];
    let source = IpAddr::from([ip[12], ip[13], ip[14], ip[15]]);
    let destination = IpAddr::from([ip[16], ip[17], ip[18], ip[19]]);
    let ttl = ip[8];
    let body = &ip[header..];

    let (transport, application, deepest) = match protocol {
        6 => tcp_observation(body, number),
        17 => udp_observation(body, number),
        other => {
            panic!(
                "sample frame {number} carries IP protocol {other}, which no synth sample writes"
            )
        }
    };
    PacketObservation {
        packet_number: number,
        timestamp: Some(PacketTimestamp {
            seconds: i64::from(record.seconds),
            nanoseconds: record.micros * 1_000,
        }),
        frame: FrameObservation {
            captured_length: u32::try_from(data.len()).expect("a bounded frame"),
            original_length: Some(record.original),
            interface_id: None,
        },
        link: None,
        network: Some(NetworkObservation {
            source,
            destination,
            protocol_number: Some(protocol),
            ttl_or_hop_limit: Some(ttl),
        }),
        transport: Some(transport),
        application,
        raw_protocols: vec![
            "frame".into(),
            "eth".into(),
            "ip".into(),
            if protocol == 17 {
                "udp".into()
            } else {
                "tcp".into()
            },
            deepest,
        ],
    }
}

/// The TCP segment, plus whatever application protocol its payload spells out.
#[allow(clippy::type_complexity)]
pub(crate) fn tcp_observation(
    body: &[u8],
    number: u64,
) -> (TransportObservation, Vec<ApplicationObservation>, String) {
    assert!(
        body.len() >= 20,
        "sample segment {number} is shorter than a TCP header"
    );
    let source_port = u16_at(body, 0);
    let destination_port = u16_at(body, 2);
    let sequence = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let acknowledge = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
    let data_offset = usize::from(body[12] >> 4) * 4;
    let flags = body[13];
    let window = u16_at(body, 14);
    let payload = &body[data_offset..];
    let application = match (source_port, destination_port) {
        (443, _) | (_, 443) if !payload.is_empty() => {
            vec![ApplicationObservation::Tls(tls_fields(payload))]
        }
        (80, _) | (_, 80) if !payload.is_empty() => {
            vec![ApplicationObservation::Http(http_fields(payload))]
        }
        _ => Vec::new(),
    };
    let deepest = match application.first() {
        Some(ApplicationObservation::Tls(_)) => "tls",
        Some(ApplicationObservation::Http(_)) => "http",
        _ => "tcp",
    }
    .to_owned();
    (
        TransportObservation::Tcp(TcpObservation {
            source_port,
            destination_port,
            sequence_number: Some(sequence),
            acknowledgement_number: Some(acknowledge),
            flags: Some(u16::from(flags)),
            window_size: Some(u32::from(window)),
            payload_length: Some(u32::try_from(payload.len()).expect("a bounded payload")),
        }),
        application,
        deepest,
    )
}

/// The UDP datagram and its DNS payload, which is the only UDP protocol synth
/// samples carry.
#[allow(clippy::type_complexity)]
pub(crate) fn udp_observation(
    body: &[u8],
    number: u64,
) -> (TransportObservation, Vec<ApplicationObservation>, String) {
    assert!(
        body.len() >= 8,
        "sample datagram {number} is shorter than a UDP header"
    );
    let source_port = u16_at(body, 0);
    let destination_port = u16_at(body, 2);
    let length = u16_at(body, 4);
    let payload = &body[8..];
    let application = match (source_port, destination_port) {
        (53, _) | (_, 53) => vec![ApplicationObservation::Dns(dns_fields(payload))],
        _ => Vec::new(),
    };
    let deepest = if application.is_empty() { "udp" } else { "dns" };
    (
        TransportObservation::Udp(UdpObservation {
            source_port,
            destination_port,
            length: Some(length),
        }),
        application,
        deepest.to_owned(),
    )
}

/// `dns.id`, the response bit, `dns.qry.name`, `dns.qry.type` and the RCODE,
/// exactly as SD-004 §5.2 states them.
pub(crate) fn dns_fields(payload: &[u8]) -> DnsFields {
    assert!(
        payload.len() >= 12,
        "a DNS message is shorter than its header"
    );
    let flags = u16_at(payload, 2);
    let mut offset = 12usize;
    let mut name = String::new();
    loop {
        let length = usize::from(payload[offset]);
        offset += 1;
        if length == 0 {
            break;
        }
        assert!(
            length < 64 && payload.len() >= offset + length + 4,
            "a DNS label this reader cannot bound: length {length}"
        );
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(
            std::str::from_utf8(&payload[offset..offset + length])
                .expect("a DNS label is printable text"),
        );
        offset += length;
    }
    let query_type = u16_at(payload, offset);
    DnsFields {
        transaction_id: u16_at(payload, 0),
        is_response: flags & 0x8000 != 0,
        query_name: Some(name),
        query_type: Some(query_type),
        response_code: (flags & 0x8000 != 0).then_some((flags & 0x000f) as u8),
    }
}

/// `tls.record.content_type`, `tls.handshake.type` and the ClientHello's SNI.
/// The alert level and description are deliberately absent: A2's observation
/// type has no field for them, which is why `PCAP-RULE-TLS-004` sits in
/// `sample_anomalies.rs`'s `GAPS`.
pub(crate) fn tls_fields(payload: &[u8]) -> TlsFields {
    if payload.len() < 5 {
        return TlsFields {
            content_type: None,
            handshake_type: None,
            server_name: None,
        };
    }
    let content_type = payload[0];
    let body = &payload[5..];
    let handshake_type = if content_type == 22 {
        body.first().copied()
    } else {
        None
    };
    // A ClientHello is handshake type 1 and its message content starts after the
    // four-byte handshake header.
    let server_name = if content_type == 22 && body.first() == Some(&1) && body.len() > 4 {
        sni(&body[4..])
    } else {
        None
    };
    TlsFields {
        content_type: Some(content_type),
        handshake_type,
        server_name,
    }
}

/// Two big-endian bytes, `None` when the payload stops before they do: a
/// truncated handshake record states less, and this reader does not invent the
/// rest.
pub(crate) fn be16(data: &[u8], offset: usize) -> Option<u16> {
    let pair = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([pair[0], pair[1]]))
}

/// Walks a ClientHello body to `extension_server_name`, the way the payload
/// announces it: version, random, session id, cipher suites, compression, then
/// the extension block.
pub(crate) fn sni(body: &[u8]) -> Option<String> {
    let mut offset = 2usize + 32; // version and random
    offset += 1 + usize::from(*body.get(offset)?); // session id
    offset += 2 + usize::from(be16(body, offset)?); // cipher suites
    offset += 1 + usize::from(*body.get(offset)?); // compression methods
    let mut remaining = usize::from(be16(body, offset)?); // extension block length
    offset += 2;
    while remaining >= 4 {
        let kind = be16(body, offset)?;
        let length = usize::from(be16(body, offset + 2)?);
        if kind == 0 {
            // server_name: list length(2), entry type(1), entry length(2), name.
            let name = usize::from(be16(body, offset + 7)?);
            let start = offset + 9;
            let bytes = body.get(start..start + name)?;
            return String::from_utf8(bytes.to_vec()).ok();
        }
        let step = 4 + length;
        offset += step;
        remaining = remaining.saturating_sub(step);
    }
    None
}

/// `http.request.method`, `http.request.uri`, `http.host` and
/// `http.response.code` from the request line or status line and its headers.
pub(crate) fn http_fields(payload: &[u8]) -> HttpFields {
    let text = String::from_utf8_lossy(payload);
    let (request, status_code, host) = if text.starts_with("HTTP/") {
        let code = text
            .split_whitespace()
            .nth(1)
            .and_then(|digits| digits.parse::<u16>().ok());
        (None, code, header_value(&text, "host"))
    } else {
        let mut words = text.split_whitespace();
        let method = words.next().map(str::to_owned);
        let uri = words.next().map(str::to_owned);
        (
            method.map(|method| (method, uri.unwrap_or_default())),
            None,
            header_value(&text, "host"),
        )
    };
    HttpFields {
        request_method: request.as_ref().map(|(method, _)| method.clone()),
        request_uri: request.map(|(_, uri)| uri),
        status_code,
        host,
    }
}

/// One header line's value, case-insensitively, as the first line of the block.
pub(crate) fn header_value(text: &str, name: &str) -> Option<String> {
    text.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

// ---------------------------------------------------------------------------
// From bytes to the streams the pipelines consume
// ---------------------------------------------------------------------------

/// The observation stream one pipeline consumes. Each pipeline owns its read,
/// so the same records are handed to A1 and A2 as separate streams.
pub(crate) fn stream_of(
    observations: Vec<PacketObservation>,
) -> BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
    Box::pin(futures::stream::iter(observations.into_iter().map(
        |observation| Ok(ObservationEvent::Packet(Box::new(observation))),
    )))
}

/// Decodes a whole container into observations, numbered as the file stores
/// them.
pub(crate) fn decode(records: &[Record]) -> Vec<PacketObservation> {
    records
        .iter()
        .enumerate()
        .map(|(index, record)| observe(u64::try_from(index).expect("a bounded count") + 1, record))
        .collect()
}

/// The repository root, which is where the shipped configuration sits.
pub(crate) fn workspace_root() -> PathBuf {
    synth::directory()
        .parent()
        .and_then(std::path::Path::parent)
        .expect("tests/fixtures sits two levels below the repository root")
        .to_path_buf()
}
