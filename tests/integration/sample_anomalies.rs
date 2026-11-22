//! What the committed samples make the detection layer report (PCAP-PLAN-001
//! §4-A3.13, PCAP-SD-005 §23, PCAP-SD-014 §4.4).
//!
//! `anomaly_expected.rs` fixes what each of the 31 frozen rules does to the
//! facts it reads. This file closes the other half of M3's criterion: the
//! promise a manifest makes about a *sample*. Every document under
//! `tests/fixtures/manifests/` states `expected_anomalies`, and until this
//! target nothing read that list — a manifest could have promised anything and
//! no test would have noticed. Here the bytes are decoded, folded by the same
//! `analyse_transport` and `analyse_exchanges` the shipped server runs, and
//! judged by `analyse_anomalies` with the thresholds `config/default.toml`
//! ships, so the assertion is the whole chain and not a stand-in for it.
//!
//! Three properties are checked:
//! - **agreement**: the anomaly types a run reports for a sample are exactly the
//!   ones its manifest names, in both directions (§23's "every rule has a
//!   sample and an expectation" only means something if the expectation is the
//!   run's own output, held to it).
//! - **vocabulary**: every promised name is an `AnomalyType` the domain
//!   defines, so a manifest cannot go stale when the vocabulary is frozen
//!   (SD-005 §4.3).
//! - **coverage**: every one of the 31 rules is either seen working on some
//!   sample, or named in `GAPS` with the reason it cannot be. §18.2's red line
//!   is obeyed by the third test: a rule in a gap state is never allowed to
//!   look like a judged-clean absence.
//!
//! The decoder is local on purpose. `synth.rs` writes these bytes, so reading
//! them back needs no engine; the tshark-conditional chain over the same files
//! lives in `crates/pcap-adapter-tshark/tests/engine.rs`.

use futures::stream::BoxStream;
use pcap_application::{
    analyse_anomalies, analyse_exchanges, analyse_transport, DetectionOutcome, DetectionRequest,
    ExchangeConfig, TransportAnalysisConfig,
};
use pcap_domain::{
    AnalysisResult, AnalysisScope, AnomalyType, ApplicationObservation, DnsFields,
    FrameObservation, HttpFields, NetworkObservation, ObservationWindow, PacketCount,
    PacketObservation, PacketTimestamp, RuleId, TcpObservation, TerminationReason, TimeBucketWidth,
    TlsFields, TransportObservation, UdpObservation, UdpSessionPolicy,
};
use pcap_infrastructure::{flow_registry::FlowRegistryLimits, AppConfig, RuleRegistry};
use pcap_ports::{AnalysisError, ObservationEvent};
use serde_json::Value;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

// The samples this target decodes are the ones `synth.rs` writes.
#[allow(unused_imports)]
use crate::synth;

/// The factory configuration, resolved once per process. Reading the shipped
/// file rather than restating thresholds is the point: the promise a manifest
/// makes is about the product's default tuning.
const CONFIG: &str = "config/default.toml";
/// The 31 frozen rules of SD-005 §5.2, each of which has to be either seen
/// working on a sample or explained away below.
const RULE_COUNT: usize = 31;

/// A rule that no sample can make report, and why. Adding an entry here is a
/// stated narrowing of M3; removing one is the fix of a gap.
struct Gap {
    rule: &'static str,
    reason: &'static str,
}

/// The seven gaps, all of them grounded in an input the observation layer does
/// not carry or a threshold the product deliberately does not invent.
const GAPS: &[Gap] = &[
    Gap {
        rule: "PCAP-RULE-TLS-004",
        reason: "a negotiation failure needs the alert description (SD-005 §9.4), and A2's \
                 `TlsFields` carries record and handshake types only, so no sample can supply \
                 the positive evidence; judging it from an unanswered ClientHello is forbidden",
    },
    Gap {
        rule: "PCAP-RULE-HTTP-002",
        reason: "an incomplete response needs the end of the response message \
                 (SD-005 §10.2, PCAP-PLAN-001 §11 gap G-01), which the observation layer does \
                 not record, so the rule reports insufficient data on every sample",
    },
    Gap {
        rule: "PCAP-RULE-PERF-001",
        reason: "REQ-005 §11 states no number for the performance group, so the shipped \
                 `[detection]` block leaves the threshold unset and the rule refuses to guess \
                 one; `anomaly_expected.rs` judges it under a stated tuning instead",
    },
    Gap {
        rule: "PCAP-RULE-PERF-002",
        reason: "as PERF-001: no configured high-RTT threshold to compare a sample against",
    },
    Gap {
        rule: "PCAP-RULE-PERF-003",
        reason: "as PERF-001: no configured low-throughput threshold to compare a sample against",
    },
    Gap {
        rule: "PCAP-RULE-PERF-004",
        reason: "as PERF-001: no configured idle bound, so a quiet flow stays unjudged",
    },
    Gap {
        rule: "PCAP-RULE-PERF-005",
        reason: "as PERF-001: no configured persistence bound for a zero window",
    },
];

// ---------------------------------------------------------------------------
// Reading a sample back into observations
// ---------------------------------------------------------------------------

/// One stored record: its stamp and the bytes the file keeps for it.
struct Record {
    seconds: u32,
    micros: u32,
    /// Declared length on the wire.
    original: u32,
    data: Vec<u8>,
}

/// A whole capture, or what of it the file actually stored.
struct Container {
    records: Vec<Record>,
    /// True when the file stopped inside a record header or body, which is the
    /// container's own statement that the reading did not reach the end.
    truncated: bool,
}

fn u32_at(data: &[u8], offset: usize, swapped: bool) -> u32 {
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

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

/// Reads a classic-pcap container. The samples are all written by `synth.rs`
/// with the microsecond magic, in either byte order; anything else this reader
/// declines to interpret, because inventing records for an unrecognised
/// container would fabricate evidence.
fn read_container(bytes: &[u8]) -> Container {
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
fn observe(number: u64, record: &Record) -> PacketObservation {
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
fn tcp_observation(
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
fn udp_observation(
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
fn dns_fields(payload: &[u8]) -> DnsFields {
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
/// type has no field for them, which is why `PCAP-RULE-TLS-004` sits in `GAPS`.
fn tls_fields(payload: &[u8]) -> TlsFields {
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
fn be16(data: &[u8], offset: usize) -> Option<u16> {
    let pair = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([pair[0], pair[1]]))
}

/// Walks a ClientHello body to `extension_server_name`, the way the payload
/// announces it: version, random, session id, cipher suites, compression, then
/// the extension block.
fn sni(body: &[u8]) -> Option<String> {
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
fn http_fields(payload: &[u8]) -> HttpFields {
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
fn header_value(text: &str, name: &str) -> Option<String> {
    text.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

// ---------------------------------------------------------------------------
// The pipeline over one sample
// ---------------------------------------------------------------------------

/// The observation stream one pipeline consumes. Each pipeline owns its read,
/// so the same records are handed to A1 and A2 as separate streams.
fn stream_of(
    observations: Vec<PacketObservation>,
) -> BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
    Box::pin(futures::stream::iter(observations.into_iter().map(
        |observation| Ok(ObservationEvent::Packet(Box::new(observation))),
    )))
}

/// Decodes a whole container into observations, numbered as the file stores
/// them.
fn decode(records: &[Record]) -> Vec<PacketObservation> {
    records
        .iter()
        .enumerate()
        .map(|(index, record)| observe(u64::try_from(index).expect("a bounded count") + 1, record))
        .collect()
}

/// Runs A1, A2 and A3 over one committed file with the shipped configuration.
async fn run(file: &str) -> (DetectionOutcome, Vec<String>) {
    let path = synth::directory().join(file);
    let bytes =
        std::fs::read(&path).unwrap_or_else(|failure| panic!("read {}: {failure}", path.display()));
    let container = read_container(&bytes);
    let records = container.records.len();

    let transport = analyse_transport(
        stream_of(decode(&container.records)),
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits::default(),
            udp_policy: UdpSessionPolicy::default(),
        },
    )
    .await;
    let exchanges = analyse_exchanges(
        stream_of(decode(&container.records)),
        &ExchangeConfig::default(),
    )
    .await;

    let config = AppConfig::from_file(&workspace_root().join(CONFIG))
        .unwrap_or_else(|failure| panic!("the shipped {CONFIG} must parse: {failure}"));
    let rules = RuleRegistry::builtin()
        .resolve(&config.detection)
        .unwrap_or_else(|failure| {
            panic!("the shipped `[detection]` block must resolve: {failure}")
        });

    // The reach of the reading: the last stamp the file carried, and whether
    // the container stopped inside a record (§8.1 keeps those two statements
    // apart from a peer that never answered).
    let last_seen = container.records.last().map(|record| PacketTimestamp {
        seconds: i64::from(record.seconds),
        nanoseconds: record.micros * 1_000,
    });
    let outcome = analyse_anomalies(
        &rules,
        file,
        Some(&transport),
        Some(&exchanges),
        ObservationWindow::new(last_seen, container.truncated),
        &DetectionRequest::new(file),
        TimeBucketWidth::seconds(1),
        AnalysisResult::new(
            AnalysisScope::new(file),
            PacketCount(u64::try_from(records).expect("a bounded count")),
            PacketCount(0),
            TerminationReason::Exhausted,
        ),
    );
    let mut types: Vec<String> = outcome
        .anomalies
        .iter()
        .map(|anomaly| anomaly.anomaly_type.as_str().to_owned())
        .collect();
    types.sort();
    types.dedup();
    (outcome, types)
}

/// The repository root, which is where the shipped configuration sits.
fn workspace_root() -> PathBuf {
    synth::directory()
        .parent()
        .and_then(Path::parent)
        .expect("tests/fixtures sits two levels below the repository root")
        .to_path_buf()
}

/// One manifest's promise about the anomaly side of a sample.
struct Manifest {
    id: String,
    file: String,
    expected: Vec<String>,
}

fn manifests() -> Vec<Manifest> {
    let directory = synth::directory().join("manifests");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&directory)
        .unwrap_or_else(|failure| panic!("read {}: {failure}", directory.display()))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    let mut found = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        if name == "schema.json" || !name.ends_with(".json") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|failure| panic!("read {}: {failure}", path.display()));
        let value: Value =
            serde_json::from_str(&text).unwrap_or_else(|failure| panic!("{name}: {failure}"));
        let expected = value["expected_anomalies"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: expected_anomalies is not a list"))
            .iter()
            .map(|item| {
                item.as_str()
                    .unwrap_or_else(|| panic!("{name}: an expected anomaly is not a string"))
                    .to_owned()
            })
            .collect();
        found.push(Manifest {
            id: string(&value, "sample_id", &name),
            file: string(&value, "file_name", &name),
            expected,
        });
    }
    found.sort_by(|left, right| left.id.cmp(&right.id));
    found
}

fn string(value: &Value, key: &str, name: &str) -> String {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{name}: {key} is not a string"))
        .to_owned()
}

/// The names a run reported, formatted for a failure message.
fn listed(types: &[String]) -> String {
    if types.is_empty() {
        "nothing".to_owned()
    } else {
        types.join(", ")
    }
}

fn rule(text: &str) -> RuleId {
    RuleId::parse(text).unwrap_or_else(|failure| panic!("{text} is not a rule id: {failure}"))
}

// ---------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------

#[test]
/// SD-014 §4.4 makes a manifest a statement about bytes, so a name in it has to
/// be a name the domain can resolve. A label the vocabulary does not carry is a
/// promise nothing can keep.
fn every_promised_anomaly_is_a_name_the_domain_defines() {
    let vocabulary: Vec<&str> = AnomalyType::ALL
        .iter()
        .copied()
        .map(AnomalyType::as_str)
        .collect();
    let mut unknown = Vec::new();
    for manifest in manifests() {
        for name in &manifest.expected {
            if !vocabulary.contains(&name.as_str()) {
                unknown.push(format!("{}: {name}", manifest.id));
            }
        }
    }
    assert!(
        unknown.is_empty(),
        "manifests name anomaly types the domain does not define: {unknown:?}"
    );
}

#[test]
/// Every committed sample is promised by exactly one manifest: an unlisted
/// sample is a hole in the acceptance matrix, not an absence of anomalies.
fn every_sample_is_promise_by_exactly_one_manifest() {
    let mut files: Vec<String> = synth::fixtures()
        .iter()
        .map(|fixture| fixture.file.to_owned())
        .collect();
    files.sort();
    let mut promised: Vec<String> = manifests()
        .into_iter()
        .map(|manifest| manifest.file)
        .collect();
    promised.sort();
    assert_eq!(
        promised, files,
        "each committed sample has one manifest and each manifest names a committed sample"
    );
}

#[tokio::test]
/// The centre of this target: the run's anomaly types are exactly the manifest's
/// list. Drift in either direction fails, because a missing anomaly means a rule
/// stopped working and an extra one means a sample carries a phenomenon nobody
/// promised.
async fn the_run_reports_exactly_the_anomalies_the_manifest_promises() {
    let mut drift = Vec::new();
    for manifest in manifests() {
        let (outcome, reported) = run(&manifest.file).await;
        let mut promised = manifest.expected.clone();
        promised.sort();
        promised.dedup();
        if promised != reported {
            let coverage: Vec<String> = outcome
                .coverage
                .rules
                .iter()
                .filter(|row| !row.proved_absent())
                .map(|row| format!("{} {}", row.rule_id, row.status.as_str()))
                .collect();
            drift.push(format!(
                "{} ({}): promised [{}], reported [{}]; not-clean rules: {}",
                manifest.id,
                manifest.file,
                listed(&promised),
                listed(&reported),
                coverage.join("; ")
            ));
        }
    }
    assert!(
        drift.is_empty(),
        "manifest promises and detection runs disagree:\n{}",
        drift.join("\n")
    );
}

#[tokio::test]
/// M3's criterion is that all 31 rules are covered. Either some sample makes a
/// rule report, or the rule is in `GAPS` with a reason, and no more than the
/// listed gaps are tolerated.
async fn every_frozen_rule_is_shown_by_a_sample_or_declared_a_gap() {
    let table: Vec<RuleId> = RuleRegistry::builtin()
        .definitions()
        .iter()
        .map(|definition| definition.rule_id.clone())
        .collect();
    assert_eq!(
        table.len(),
        RULE_COUNT,
        "the registry is frozen at the 31 rules of SD-005 §5.2"
    );
    let shown: Vec<RuleId> = rules_shown_by_a_sample().await;
    let declared: Vec<RuleId> = GAPS.iter().map(|gap| rule(gap.rule)).collect();
    let mut unexplained: Vec<String> = table
        .iter()
        .filter(|id| !shown.contains(id) && !declared.contains(id))
        .map(|id| id.to_string())
        .collect();
    unexplained.sort();
    assert!(
        unexplained.is_empty(),
        "rules no sample shows and no gap explains: {unexplained:?}"
    );
    let stale: Vec<String> = declared
        .iter()
        .filter(|id| shown.contains(id))
        .map(|id| format!("{id} is listed as a gap but a sample reports it"))
        .collect();
    assert!(stale.is_empty(), "the gap list is out of date: {stale:?}");
}

/// Every rule that reported at least one anomaly on at least one sample.
async fn rules_shown_by_a_sample() -> Vec<RuleId> {
    let mut shown = Vec::new();
    for manifest in manifests() {
        let (outcome, _) = run(&manifest.file).await;
        for row in &outcome.coverage.rules {
            if matches!(
                row.status,
                pcap_application::RuleStatus::Detected { .. }
                    | pcap_application::RuleStatus::PartiallyJudged { .. }
            ) && !shown.contains(&row.rule_id)
            {
                shown.push(row.rule_id.clone());
            }
        }
    }
    shown
}

#[tokio::test]
/// §18.2's red line, checked on the gap rules themselves: on the sample that
/// carries their phenomenon, a gap has to read as *not judgeable*, never as a
/// judged-clean absence. A quiet TLS-004 would otherwise look like evidence
/// that no negotiation failed.
async fn a_gap_is_never_presented_as_normality() {
    // One sample per gap that has a phenomenon to carry it.
    let cases = [
        ("PCAP-RULE-TLS-004", "tls-alert.pcap"),
        ("PCAP-RULE-HTTP-002", "http-normal.pcap"),
        ("PCAP-RULE-PERF-002", "tcp-basic.pcap"),
    ];
    for (text, file) in cases {
        let id = rule(text);
        let (outcome, _) = run(file).await;
        let row = outcome
            .coverage
            .rules
            .iter()
            .find(|row| row.rule_id == id)
            .unwrap_or_else(|| panic!("{id} is missing from {file}'s coverage report"));
        assert!(
            !row.proved_absent(),
            "{id} on {file} claims its anomaly was ruled out, which §18.2 forbids while its \
             input is missing: {}",
            row.status.detail()
        );
        let gap = GAPS
            .iter()
            .find(|gap| gap.rule == text)
            .unwrap_or_else(|| panic!("{id} is checked but not declared as a gap"));
        assert!(
            gap.reason.len() > 40,
            "the gap for {id} has to state a reason a reader can act on"
        );
    }
}

#[tokio::test]
/// SD-005 §19.2 over the real chain: the same bytes, the same rule versions and
/// the same configuration give the same report, and a reader can tell which
/// sample proved it.
async fn the_same_sample_twice_reports_the_same_anomalies() {
    for file in [
        "tcp-fast-retransmission.pcap",
        "dns-retry.pcap",
        "http-slow-over-budget.pcap",
    ] {
        let (_, first) = run(file).await;
        let (_, second) = run(file).await;
        assert_eq!(
            first, second,
            "{file} reported differently on the second run of identical bytes"
        );
    }
}

#[tokio::test]
/// Maintenance aid for SD-014 §4.4's "verify before writing it down": prints
/// what each sample's run reports beside what its manifest promises, so a
/// manifest can be checked against the bytes instead of the file name. Silent
/// unless asked for, so a normal run stays silent.
async fn the_expectations_can_be_read_against_the_bytes() {
    if std::env::var("R_TSHARK_DUMP_ANOMALIES").is_err() {
        return;
    }
    for manifest in manifests() {
        let (outcome, reported) = run(&manifest.file).await;
        let findings: Vec<String> = outcome
            .findings
            .iter()
            .map(|finding| {
                format!(
                    "{}={} ({}) [{}]",
                    finding.rule_id,
                    finding.anomaly_type.as_str(),
                    finding.quality,
                    finding.description
                )
            })
            .collect();
        println!(
            "{} ({}): promised [{}] reported [{}]\n    findings: {}",
            manifest.id,
            manifest.file,
            listed(&manifest.expected),
            listed(&reported),
            findings.join("\n    ")
        );
    }
}
