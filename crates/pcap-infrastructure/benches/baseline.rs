//! The record skeleton PCAP-SD-012 §15.3 demands (A5.13, DR-024): a run
//! states its hardware, its build and its analysis scope before any rate it
//! reports, because "packets per second" without the machine it ran on is
//! not a measurement. The timing loop is plain `std`, no third-party
//! harness; PCAP-BENCH-001~010 measure through this skeleton, and filling
//! the datasets and publishing the full rows is A6 work.
//!
//! Rows the process can answer truthfully it answers; rows only the run's
//! operator knows stay named placeholders, never invented values.
use std::time::Instant;

fn main() {
    println!("PCAP-BENCH record skeleton (PCAP-SD-012 section 15.3; A6 fills the datasets)");
    for row in environment() {
        println!("{row}");
    }
    // A smoke timing loop: the skeleton runs everywhere `cargo bench` runs,
    // so a broken build or a missing row is caught without a dataset.
    let started = Instant::now();
    let mut checksum = 0u64;
    for step in 1..=100_000u64 {
        checksum = checksum.wrapping_add(step);
    }
    let elapsed = started.elapsed();
    println!(
        "timing_loop: {checksum} checksum, {} ns/step",
        elapsed.as_nanos() / 100_000
    );
}

/// The rows section 15.3 requires before any rate is meaningful. The
/// hardware rows the OS does not hand over stay `<stated by the operator>`:
/// a placeholder a reader must fill beats a number the process guessed.
fn environment() -> Vec<String> {
    let cores = std::thread::available_parallelism()
        .map(|available| available.get())
        .unwrap_or_default();
    vec![
        format!("os: {}", std::env::consts::OS),
        format!("arch: {}", std::env::consts::ARCH),
        format!("cores: {cores}"),
        "cpu_model: <stated by the operator>".to_owned(),
        "memory_capacity: <stated by the operator>".to_owned(),
        "storage_media: <stated by the operator>".to_owned(),
        "rust_version: <stated by the operator>".to_owned(),
        "tshark_version: <stated by the operator>".to_owned(),
        "dataset_size_bytes: <stated by the operator>".to_owned(),
        "packet_count: <stated by the operator>".to_owned(),
        "protocol_distribution: <stated by the operator>".to_owned(),
        "analysis_profile: <stated by the operator>".to_owned(),
        "concurrent_tasks: <stated by the operator>".to_owned(),
    ]
}
