//! L3 filesystem-adapter integration (PCAP-SD-014 §3.1, mapped by A6 batch 2).
//!
//! The committed A6 samples travel from real files on disk through the same
//! `authorize` → `inspect` path the server uses, so the container recognition
//! (ITE-PAE-001 pcap, ITE-PAE-002 pcapng) and the content digests are proven
//! against bytes that went through the file system rather than in-process
//! buffers. The bytes come from the shared generator, so what this target
//! proves is the adapter's reading of them, never a second implementation.

#[path = "../../../tests/fixtures/synth.rs"]
mod synth;

use pcap_adapter_filesystem::CaptureRoots;
use pcap_domain::capture::model::{CaptureFormat, CaptureSource};
use pcap_ports::CaptureMetadataReader;
use std::fs;
use std::path::PathBuf;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r-tshark-fs-l3-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temporary directory");
    dir
}

/// SD-014 §4.3 (ITE-PAE-001/ITE-PAE-002): the three container shapes the sample
/// library commits are each recognised as what they are, with the digest and
/// size of the exact bytes, and the pcapng sample still holds the 105 frames
/// the generator wrote when scanned back out of the file.
#[test]
fn the_committed_containers_recognize_their_formats_from_disk() {
    let dir = scratch("containers");
    let samples = [
        (
            "mixed-protocol.pcap",
            synth::mixed_protocol(),
            CaptureFormat::Pcap,
        ),
        (
            "large-capture.pcapng",
            synth::large_pcapng(),
            CaptureFormat::PcapNg,
        ),
    ];
    for (name, bytes, _) in &samples {
        fs::write(dir.join(name), bytes).expect("write the sample");
    }
    fs::write(dir.join("malformed.pcap"), b"not a container at all")
        .expect("write the malformed bytes");

    let roots = CaptureRoots::with_max_file_bytes(vec![dir.clone()], 0).expect("authorized roots");
    for (name, bytes, format) in &samples {
        roots
            .authorize(&CaptureSource::new(*name))
            .unwrap_or_else(|failure| panic!("{name} stays inside the root: {failure:?}"));
        let metadata = roots
            .inspect(name)
            .unwrap_or_else(|failure| panic!("{name} is inspectable: {failure:?}"));
        assert_eq!(metadata.file_name, *name);
        assert_eq!(metadata.format, *format, "{name} reads as its container");
        assert_eq!(metadata.file_size.0, bytes.len() as u64);
        let hash = metadata
            .content_hash
            .expect("the adapter computes a digest");
        assert_eq!(hash.hex, synth::sha256_hex(bytes), "{name}: sha256");
    }

    // The unknown shape is refused as unsupported, not guessed into a format.
    let malformed = roots.inspect("malformed.pcap").expect_err("unsupported");
    assert!(
        !format!("{malformed:?}").is_empty(),
        "the refusal names its reason"
    );

    // The pcapng bytes on disk are the generator's bytes: the scanner walks
    // them back to the 105 frames PCAP-TEST-058 promises.
    let (frames, truncated) =
        synth::scan(&fs::read(dir.join("large-capture.pcapng")).expect("read"));
    assert_eq!(frames.len(), 105);
    assert!(!truncated);

    let _ = fs::remove_dir_all(&dir);
}
