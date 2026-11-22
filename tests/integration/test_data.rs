//! Test data engineering (PCAP-SD-014 §4).
//!
//! The acceptance phases read two things about every sample: the manifest that
//! states what it contains, and the bytes themselves. This target keeps them
//! from drifting apart, because a manifest whose numbers were guessed from the
//! file name would make every later acceptance test measure nothing
//! (PCAP-SD-014 §4.4).
//!
//! The check is a Rust test rather than a shell script on purpose: the fixtures
//! are already read by Rust code, the digest comes from the generator's own
//! `synth::sha256_hex`, and a script would have to re-implement both.

use crate::synth;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The eight sample directories of PCAP-SD-014 §4.2.
const PCAP_CATEGORIES: [&str; 8] = [
    "basic",
    "tcp",
    "dns",
    "tls",
    "http",
    "performance",
    "malformed",
    "large",
];
/// The seven expectation directories of the same layout.
const EXPECTED_KINDS: [&str; 7] = [
    "packet",
    "flow",
    "session",
    "exchange",
    "anomaly",
    "diagnostic",
    "report",
];

fn fixtures() -> PathBuf {
    synth::directory()
}

fn manifests() -> PathBuf {
    fixtures().join("manifests")
}

fn schema() -> Value {
    let path = manifests().join("schema.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|failure| panic!("read {}: {failure}", path.display()));
    serde_json::from_str(&text).expect("schema.json must be valid JSON")
}

/// Every manifest document, keyed by the file it came from.
fn manifests_read() -> Vec<(PathBuf, Value)> {
    let mut found = Vec::new();
    for path in files_in(&manifests()) {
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
        found.push((path, value));
    }
    assert!(
        !found.is_empty(),
        "the manifest directory must not be empty"
    );
    found
}

fn files_in(directory: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap_or_else(|failure| panic!("read {}: {failure}", directory.display()))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    paths
}

fn string_list(schema: &Value, pointer: &str) -> Vec<String> {
    schema
        .pointer(pointer)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{pointer} is missing from schema.json"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("{pointer} holds non-strings"))
                .to_owned()
        })
        .collect()
}

fn object<'a>(value: &'a Value, key: &str, id: &str) -> &'a Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("{id}: {key} is missing"))
}

/// Whether a vocabulary read out of the schema holds a stated value.
fn holds(list: &[String], value: &str) -> bool {
    list.iter().any(|item| item == value)
}

/// The keys one JSON object declares, in the order they appear.
fn keys(value: &Value) -> Vec<String> {
    value
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect()
}

/// The committed bytes of the sample a manifest describes.
fn sample_bytes(manifest: &Value) -> (String, Vec<u8>) {
    let id = manifest["sample_id"]
        .as_str()
        .expect("a sample id")
        .to_owned();
    let file = manifest["file_name"].as_str().expect("a file name");
    let path = fixtures().join(file);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|failure| panic!("{id}: read {}: {failure}", path.display()));
    (id, bytes)
}

#[test]
fn every_manifest_states_the_keys_the_schema_requires() {
    let schema = schema();
    let required = string_list(&schema, "/required");
    let declared = keys(object(&schema, "properties", "schema.json"));
    assert!(required.iter().all(|key| holds(&declared, key)));
    for (path, manifest) in manifests_read() {
        let id = manifest
            .get("sample_id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{} states no sample_id", path.display()));
        for key in &required {
            assert!(
                manifest.get(key).is_some(),
                "{id}: required key {key} is missing"
            );
        }
        let map = manifest.as_object().expect("a manifest is an object");
        for key in map.keys() {
            assert!(
                holds(&declared, key) || key.starts_with('$'),
                "{id}: {key} is not declared by schema.json"
            );
        }
    }
}

#[test]
fn sample_ids_are_unique_and_shaped_like_the_specification_list() {
    let mut seen: Vec<String> = Vec::new();
    for (_, manifest) in manifests_read() {
        let id = manifest["sample_id"]
            .as_str()
            .expect("a sample id")
            .to_owned();
        let digits = id
            .strip_prefix("PCAP-TEST-")
            .unwrap_or_else(|| panic!("{id} does not look like PCAP-TEST-NNN"));
        assert_eq!(digits.len(), 3, "{id}: the number is three digits");
        assert!(
            digits.chars().all(|digit| digit.is_ascii_digit()),
            "{id}: the number is digits only"
        );
        assert!(!seen.contains(&id), "{id} is described twice");
        seen.push(id);
    }
}

#[test]
fn categories_formats_and_statuses_stay_inside_their_vocabulary() {
    let schema = schema();
    let categories = string_list(&schema, "/properties/category/enum");
    let formats = string_list(&schema, "/properties/format/enum");
    let statuses = string_list(&schema, "/properties/expected_diagnostic_status/enum");
    assert_eq!(
        categories,
        PCAP_CATEGORIES
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "the schema mirrors §4.2"
    );
    for (_, manifest) in manifests_read() {
        let id = manifest["sample_id"]
            .as_str()
            .expect("a sample id")
            .to_owned();
        assert!(
            holds(
                &categories,
                manifest["category"].as_str().expect("a category")
            ),
            "{id}: category outside the taxonomy"
        );
        assert!(
            holds(&formats, manifest["format"].as_str().expect("a format")),
            "{id}: format outside the vocabulary"
        );
        assert!(
            holds(
                &statuses,
                manifest["expected_diagnostic_status"]
                    .as_str()
                    .expect("a status"),
            ),
            "{id}: status outside PCAP-SD-006 §13.2"
        );
        let tolerances = object(&manifest, "tolerances", &id);
        for key in ["packets", "flows", "sessions"] {
            assert!(
                object(tolerances, key, &id).as_u64().is_some(),
                "{id}: tolerance {key} must be a count"
            );
        }
    }
}

#[test]
fn a_manifest_never_points_outside_the_fixtures_directory() {
    for (path, manifest) in manifests_read() {
        let file = manifest["file_name"].as_str().expect("a file name");
        let candidate = Path::new(file);
        assert!(
            !candidate.is_absolute(),
            "{} states an absolute path",
            path.display()
        );
        assert!(
            !candidate
                .components()
                .any(|part| part == std::path::Component::ParentDir),
            "{} escapes the fixtures directory",
            path.display()
        );
        assert!(
            manifest["sha256"]
                .as_str()
                .expect("a digest")
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && manifest["sha256"].as_str().expect("a digest").len() == 64,
            "{}: a digest is 64 lowercase hex digits",
            path.display()
        );
    }
}

#[test]
fn the_recorded_digest_is_the_committed_sample() {
    for (_, manifest) in manifests_read() {
        let (id, bytes) = sample_bytes(&manifest);
        assert_eq!(
            manifest["sha256"].as_str().expect("a digest"),
            synth::sha256_hex(&bytes),
            "{id}: the bytes are not the bytes the manifest describes"
        );
    }
}

#[test]
fn the_expected_packet_count_is_read_out_of_the_container() {
    for (_, manifest) in manifests_read() {
        let (id, bytes) = sample_bytes(&manifest);
        let expected = manifest["expected_packets"].as_u64().expect("a count");
        let (frames, truncated) = synth::scan(&bytes);
        if manifest["format"].as_str() == Some("UNKNOWN") {
            assert!(
                !synth::known_signature(&bytes),
                "{id}: a manifest calling the container unknown cannot carry a known signature"
            );
            assert_eq!(frames.len(), 0, "{id}: nothing is readable");
            assert!(!truncated, "{id}: no record header was even reached");
        } else {
            assert!(synth::known_signature(&bytes), "{id}: container readable");
            assert_eq!(
                frames.len() as u64,
                expected,
                "{id}: records the container actually holds"
            );
        }
    }
}

#[test]
fn the_expected_protocols_are_read_out_of_the_frames() {
    for (_, manifest) in manifests_read() {
        let (id, bytes) = sample_bytes(&manifest);
        let protocols: Vec<&str> = manifest["protocols"]
            .as_array()
            .expect("a protocol list")
            .iter()
            .map(|value| value.as_str().expect("a protocol name"))
            .collect();
        let (frames, _) = synth::scan(&bytes);
        assert_eq!(
            frames.is_empty(),
            protocols.is_empty(),
            "{id}: protocols and records agree about emptiness"
        );
        if !protocols.contains(&"Ethernet") {
            continue;
        }
        // The same bytes-level claim `samples.rs` makes: Ethernet carrying IPv4
        // carrying one of the declared transports, read out of the frame rather
        // than trusted from a name. A mixed sample declares both, so the set —
        // not a single guess — decides what a frame may carry.
        let mut transports: Vec<u8> = Vec::new();
        if protocols.contains(&"TCP") {
            transports.push(6);
        }
        if protocols.contains(&"UDP") {
            transports.push(17);
        }
        assert!(
            !transports.is_empty(),
            "{id}: a non-empty sample declares a transport"
        );
        for frame in &frames {
            assert_eq!(frame[12..14], [0x08, 0x00], "{id}: ethertype is IPv4");
            assert_eq!(frame[14], 0x45, "{id}: IPv4 with a 20 byte header");
            assert!(
                transports.contains(&frame[14 + 9]),
                "{id}: next protocol matches a declared transport",
            );
        }
    }
}

#[test]
fn the_expected_flow_and_session_counts_match_one_conversation() {
    for (_, manifest) in manifests_read() {
        let id = manifest["sample_id"]
            .as_str()
            .expect("a sample id")
            .to_owned();
        let flows = manifest["expected_flows"].as_u64().expect("a flow count");
        let sessions = manifest["expected_sessions"]
            .as_u64()
            .expect("a session count");
        let packets = manifest["expected_packets"].as_u64().expect("a count");
        // A sample holding records carries exactly one conversation here; a
        // multi-flow sample has to state more and will arrive with A1.
        assert_eq!(flows, sessions, "{id}: one TCP session per flow");
        assert_eq!(
            flows > 0,
            packets > 0,
            "{id}: records without a flow, or a flow without records"
        );
        assert!(
            manifest["expected_anomalies"].is_array(),
            "{id}: the anomaly expectation is a list, even when empty"
        );
    }
}

#[test]
fn the_sample_directories_exist_for_the_phases_that_fill_them() {
    for category in PCAP_CATEGORIES {
        assert_directory(&fixtures().join("pcap").join(category), category);
    }
    for kind in EXPECTED_KINDS {
        assert_directory(&fixtures().join("expected").join(kind), kind);
    }
    assert!(manifests().is_dir(), "the manifest directory exists");
    assert!(
        synth::fixtures()
            .iter()
            .all(|fixture| fixtures().join(fixture.file).is_file()),
        "the committed samples stay where the manifests point"
    );
}

fn assert_directory(path: &Path, label: &str) {
    assert!(
        path.is_dir(),
        "tests/fixtures/{label} must exist for PCAP-SD-014 §4.2"
    );
}
