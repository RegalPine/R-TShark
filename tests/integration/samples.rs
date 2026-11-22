//! Committed sample integrity (TECH-004 §10).
//!
//! Three facts have to agree at all times: the bytes in `tests/fixtures`, the
//! generator in `synth.rs` and the metadata in `sample.yaml`. This target proves
//! it, because a silent drift between them would make every test that reads a
//! sample lie about what it covered.
//!
//! Run with `R_TSHARK_REGENERATE_FIXTURES=1` to rewrite the samples from the
//! generator after an intentional change; the metadata then still has to be
//! updated by hand, which is the point.

use crate::synth::{self, Fixture};

/// One `sample.yaml` document, reduced to the fields tests assert on.
#[derive(Default)]
struct Sample {
    sample_id: String,
    file: String,
    format: String,
    sha256: String,
    size_bytes: u64,
    packet_count: u64,
    protocols: Vec<String>,
}

/// Reads and splits the metadata file into documents.
///
/// The file is written one key per line precisely so that this stays a handful
/// of lines instead of a YAML dependency in a test target.
fn metadata() -> Vec<Sample> {
    let text = std::fs::read_to_string(synth::directory().join("sample.yaml"))
        .expect("sample.yaml is committed next to the samples");
    let mut samples = Vec::new();
    let mut current: Option<Sample> = None;
    // Tracks whether the last key opened the `expected:` block, whose scalars
    // belong to the sample but sit one indent level deeper.
    let mut inside_expected = false;
    let mut pending_list: Option<&str> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed.is_empty() || trimmed.starts_with('#') {
            if trimmed == "---" {
                if let Some(sample) = current.take() {
                    samples.push(sample);
                }
                inside_expected = false;
                pending_list = None;
            }
            continue;
        }
        let indented = line.starts_with(' ');
        if let Some(item) = trimmed.strip_prefix("- ") {
            if let Some(key) = pending_list {
                let sample = current.as_mut().expect("a list follows a key");
                match key {
                    "protocols" => sample.protocols.push(item.trim().to_owned()),
                    other => panic!("unexpected list for {other}"),
                }
            }
            continue;
        }
        pending_list = None;
        let Some((key, value)) = trimmed.split_once(':') else {
            panic!("unparsable metadata line: {line:?}");
        };
        let value = value.trim();
        if !indented {
            inside_expected = key == "expected";
        }
        let sample = current.get_or_insert_with(Sample::default);
        match (inside_expected, key) {
            (false, "sample_id") => sample.sample_id = value.to_owned(),
            (false, "file") => sample.file = value.to_owned(),
            (false, "format") => sample.format = value.to_owned(),
            (false, "sha256") => sample.sha256 = value.to_owned(),
            (false, "size_bytes") => sample.size_bytes = value.parse().expect("a size"),
            (true, "packet_count") => sample.packet_count = value.parse().expect("a count"),
            (true, "protocols") if value.is_empty() => pending_list = Some("protocols"),
            (true, _) | (false, _) => {}
        }
    }
    if let Some(sample) = current {
        samples.push(sample);
    }
    samples
}

fn committed(sample: &Sample) -> Vec<u8> {
    std::fs::read(synth::directory().join(&sample.file))
        .unwrap_or_else(|failure| panic!("read {}: {failure}", sample.file))
}

fn find<'a>(samples: &'a [Sample], id: &str) -> &'a Sample {
    samples
        .iter()
        .find(|sample| sample.sample_id == id)
        .unwrap_or_else(|| panic!("sample {id} is not described in sample.yaml"))
}

/// Regenerates the committed bytes when the operator asked for it.
fn maybe_write(fixtures: &[Fixture]) {
    if std::env::var("R_TSHARK_REGENERATE_FIXTURES").is_ok() {
        for fixture in fixtures {
            std::fs::write(synth::directory().join(fixture.file), &fixture.bytes)
                .expect("rewrite sample");
        }
    }
}

#[test]
fn every_committed_sample_matches_its_generator_byte_for_byte() {
    let fixtures = synth::fixtures();
    maybe_write(&fixtures);
    let samples = metadata();
    assert_eq!(
        samples.len(),
        fixtures.len(),
        "every sample has exactly one metadata document"
    );
    for fixture in &fixtures {
        let sample = find(&samples, fixture.id);
        assert_eq!(sample.file, fixture.file, "{}", fixture.id);
        assert_eq!(
            committed(sample),
            fixture.bytes,
            "{} drifted from what synth.rs generates; regenerate deliberately",
            fixture.id
        );
    }
}

#[test]
fn the_recorded_digest_and_size_are_the_committed_bytes() {
    let samples = metadata();
    for sample in &samples {
        let bytes = committed(sample);
        assert_eq!(
            sample.size_bytes as usize,
            bytes.len(),
            "{}: size_bytes",
            sample.sample_id
        );
        assert_eq!(
            sample.sha256,
            synth::sha256_hex(&bytes),
            "{}: sha256",
            sample.sample_id
        );
    }
}

#[test]
fn the_expected_record_counts_are_read_back_out_of_the_container() {
    let samples = metadata();
    for sample in &samples {
        let bytes = committed(sample);
        let counted = count_records(&bytes);
        // Both containers count through the same scanner: a pcapng sample
        // walks the blocks, an unknown format has nothing to count.
        if sample.format == "pcap" || sample.format == "pcapng" {
            assert_eq!(
                counted.complete, sample.packet_count,
                "{}: records the container actually holds",
                sample.sample_id
            );
        } else {
            assert_eq!(counted.complete, 0, "{}", sample.sample_id);
        }
        if sample.file == "tcp-truncated.pcap" {
            assert_eq!(
                counted.truncated, 1,
                "the truncation is the one the metadata promises"
            );
        }
    }
}

#[test]
fn the_basic_sample_carries_the_documented_protocol_stack() {
    let samples = metadata();
    let basic = find(&samples, "tcp-basic-001");
    assert_eq!(basic.protocols, ["Ethernet", "IPv4", "TCP"]);
    assert_eq!(basic.packet_count, 6);
    assert_eq!(basic.format, "pcap");
    let bytes = committed(basic);
    // Every record is Ethernet + IPv4 + TCP with a verifiable header: the frame
    // type and the IP protocol number are read out of the bytes, not trusted.
    for frame in frames(&bytes) {
        assert_eq!(frame[12..14], [0x08, 0x00], "ethertype is IPv4");
        assert_eq!(frame[14], 0x45, "IPv4 with a 20 byte header");
        assert_eq!(frame[14 + 9], 6, "next protocol is TCP");
    }
    assert_eq!(frames(&bytes).len(), 6);
}

#[test]
fn the_malformed_sample_promises_no_container_at_all() {
    let samples = metadata();
    let malformed = find(&samples, "malformed-container-001");
    assert_eq!(malformed.format, "unknown");
    assert_eq!(malformed.packet_count, 0);
    assert!(
        !synth::known_signature(&committed(malformed)),
        "the bytes must not parse as any known container"
    );
    let empty = find(&samples, "empty-capture-001");
    assert!(
        synth::known_signature(&committed(empty)),
        "the empty sample is a valid container with nothing inside"
    );
    assert_eq!(
        frames(&committed(empty)).len(),
        0,
        "and it really holds no records"
    );
}

/// Complete and truncated record counts read from a pcap container.
struct Counts {
    complete: u64,
    truncated: u64,
}

/// Walks the container with the generator's own reader, so the metadata, the
/// committed bytes and the bytes the generator produces are checked against one
/// implementation of the pcap record layout instead of two that can disagree.
fn scan(bytes: &[u8]) -> (Vec<Vec<u8>>, bool) {
    synth::scan(bytes)
}

fn count_records(bytes: &[u8]) -> Counts {
    let (frames, truncated) = scan(bytes);
    Counts {
        complete: frames.len() as u64,
        truncated: u64::from(truncated),
    }
}

fn frames(bytes: &[u8]) -> Vec<Vec<u8>> {
    scan(bytes).0
}
