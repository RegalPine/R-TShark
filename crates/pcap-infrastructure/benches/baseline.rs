//! The PCAP-BENCH-001~010 record rows (PCAP-SD-012 §15, A6.5; DR-025): one
//! run per dataset, each stating its hardware and build before any rate it
//! reports, because "packets per second" without the machine it ran on is
//! not a measurement (§15.3). The datasets are generated on demand by
//! `synth.rs` and staged into a temporary file only to be measured — nothing
//! is committed, and each staged file is removed when its pass ends.
//!
//! The rates come from the one chain the shipped server runs: the shared
//! decode, `analyse_transport`, `analyse_exchanges` and `analyse_anomalies`
//! under the factory `[detection]` tuning. The transport pass measures
//! §15.2's normalization, flow and session rows together — one pipeline
//! stage reconstructs all three — and the run says so instead of inventing
//! three separate stopwatches. Rows only the operator knows stay named
//! placeholders, never invented values.
use pcap_application::{
    analyse_anomalies, analyse_exchanges, analyse_transport, DetectionRequest, ExchangeConfig,
    TransportAnalysisConfig,
};
use pcap_domain::{
    AnalysisResult, AnalysisScope, ObservationWindow, PacketCount, PacketTimestamp,
    TerminationReason, TimeBucketWidth,
};
use pcap_infrastructure::{flow_registry::FlowRegistryLimits, AppConfig, RuleRegistry};
use std::time::{Duration, Instant};

// The decode the test targets share, over the datasets the generator writes.
// The generator carries its own `#[cfg(test)]` block, which a bench binary
// compiles without a harness to run it in; the allow keeps that harmless.
#[path = "../../../tests/integration/capture_reader.rs"]
mod capture_reader;
#[allow(unused_imports)]
#[path = "../../../tests/fixtures/synth.rs"]
mod synth;
use capture_reader::*;

fn main() {
    let runtime =
        tokio::runtime::Runtime::new().expect("the multi-thread runtime the analysis futures need");
    println!("PCAP-BENCH record (PCAP-SD-012 section 15; A6.5)");
    for row in environment() {
        println!("{row}");
    }
    for dataset in datasets() {
        measure(&runtime, dataset);
    }
}

/// The scale one full run multiplies the dataset sizes by: `1` keeps every
/// pass inside a benchmark-friendly minute, and a manual full run states a
/// larger value together with the machine it ran on (§15.3).
fn scale() -> u32 {
    std::env::var("R_TSHARK_BENCH_SCALE")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
        .max(1)
}

/// The hardware and build rows §15.3 demands before any rate is meaningful.
/// The rows the OS hands over are answered; the rest stay placeholders a
/// reader must fill.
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
        "tshark_version: <not used; the chain is the in-process decoder>".to_owned(),
        format!("dataset_scale: {}", scale()),
    ]
}

/// One dataset of §15.1: its name and the generator call whose argument is
/// the size the default run measures.
type Dataset = (&'static str, Box<dyn Fn(u32) -> Vec<u8>>);

fn datasets() -> Vec<Dataset> {
    vec![
        (
            "PCAP-BENCH-001 small-tcp",
            Box::new(|scale| synth::bench_small_tcp(64 * scale)),
        ),
        (
            "PCAP-BENCH-002 short-connections",
            Box::new(|scale| synth::bench_short_connections(256 * scale)),
        ),
        (
            "PCAP-BENCH-003 long-lived-flow",
            Box::new(|scale| synth::bench_long_lived_flow(512 * scale)),
        ),
        (
            "PCAP-BENCH-004 dns-flood",
            Box::new(|scale| synth::bench_dns_flood(512 * scale)),
        ),
        (
            "PCAP-BENCH-005 tls-handshakes",
            Box::new(|scale| synth::bench_tls_handshakes(128 * scale)),
        ),
        (
            "PCAP-BENCH-006 http-dense",
            Box::new(|scale| synth::bench_http_dense(256 * scale)),
        ),
        (
            "PCAP-BENCH-007 retransmission-window",
            Box::new(|scale| synth::bench_retransmission_window(64 * scale)),
        ),
        (
            "PCAP-BENCH-008 mixed-large",
            Box::new(|scale| synth::bench_mixed_large(64 * scale)),
        ),
        (
            "PCAP-BENCH-009 one-way",
            Box::new(|scale| synth::bench_one_way(256 * scale)),
        ),
        (
            "PCAP-BENCH-010 high-cardinality",
            Box::new(|scale| synth::bench_high_cardinality(256 * scale)),
        ),
    ]
}

/// One full pass over one dataset: generate, stage, measure every §15.2 row
/// and remove the staged file.
fn measure(runtime: &tokio::runtime::Runtime, dataset: Dataset) {
    let (name, generate) = dataset;
    let bytes = generate(scale());
    let frames = synth::scan(&bytes).0;
    let packets = frames.len();
    let tcp = frames.iter().filter(|frame| frame[14 + 9] == 6).count();
    let udp = frames.iter().filter(|frame| frame[14 + 9] == 17).count();
    let held = frames.iter().map(|frame| frame.len()).sum::<usize>();

    // The dataset as staged (DR-025): a temporary file the pass reads, so the
    // disk row is the bytes a real deployment would hold, not the Vec's own
    // footprint. It is removed before the function returns.
    let staged = std::env::temp_dir().join(format!(
        "r-tshark-bench-{}.pcap",
        name.replace([' ', '.'], "-")
    ));
    std::fs::write(&staged, &bytes).expect("stage the dataset");
    let staged_bytes = std::fs::metadata(&staged)
        .expect("stat the staged file")
        .len();
    let _ = std::fs::remove_file(&staged);

    println!("== {name}");
    println!(
        "packets: {packets}  size_bytes: {}  protocol_distribution: tcp={tcp} udp={udp}",
        bytes.len()
    );
    println!(
        "analysis_profile: A1 read + transport + exchange + detection under the shipped [detection]"
    );
    println!("concurrent_tasks: 1");

    // Parse: the shared decode, from container to observations.
    let started = Instant::now();
    let container = read_container(&bytes);
    let records = decode(&container.records);
    let parse_elapsed = started.elapsed();
    let parse_rate = rate(records.len(), parse_elapsed);

    // Normalization, flow and session reconstruction: the one transport pass
    // §15.2 names as three rows; the run measures them together and says so.
    let started = Instant::now();
    let transport = runtime.block_on(analyse_transport(
        stream_of(records.clone()),
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits::default(),
            udp_policy: pcap_domain::UdpSessionPolicy::default(),
        },
    ));
    let transport_elapsed = started.elapsed();
    let transport_rate = rate(records.len(), transport_elapsed);

    // Protocol exchanges.
    let started = Instant::now();
    let exchanges = runtime.block_on(analyse_exchanges(
        stream_of(records.clone()),
        &ExchangeConfig::default(),
    ));
    let exchange_elapsed = started.elapsed();
    let exchange_rate = rate(records.len(), exchange_elapsed);

    // Detection under the factory tuning.
    let config = AppConfig::from_file(&workspace_root().join("config/default.toml"))
        .expect("the shipped configuration parses");
    let rules = RuleRegistry::builtin()
        .resolve(&config.detection)
        .expect("the built-in rule table resolves");
    let last_seen = container.records.last().map(|record| PacketTimestamp {
        seconds: i64::from(record.seconds),
        nanoseconds: record.micros * 1_000,
    });
    let analysis = AnalysisResult::new(
        AnalysisScope::new(name),
        PacketCount(u64::try_from(records.len()).expect("a bounded count")),
        PacketCount(0),
        TerminationReason::Exhausted,
    );
    let started = Instant::now();
    let _detection = analyse_anomalies(
        &rules,
        name,
        Some(&transport),
        Some(&exchanges),
        ObservationWindow::new(last_seen, container.truncated),
        &DetectionRequest::new(name),
        TimeBucketWidth::seconds(1),
        analysis,
    );
    let detection_elapsed = started.elapsed();
    let detection_rate = rate(records.len(), detection_elapsed);

    let end_to_end = parse_elapsed + transport_elapsed + exchange_elapsed + detection_elapsed;

    // §15.2's cancellation latency: the same transport pass asked to stop
    // almost as soon as it starts, timed from the stop to the task's end.
    let cancellation = runtime.block_on(cancel_latency(&records));

    println!(
        "  parse_throughput: {parse_rate} pkt/s ({:?})",
        parse_elapsed
    );
    println!("  normalize_throughput: {transport_rate} pkt/s");
    println!("  flow_throughput: {transport_rate} pkt/s");
    println!("  session_throughput: {transport_rate} pkt/s");
    println!(
        "  (normalize/flow/session are measured inside the one transport pass, {:?})",
        transport_elapsed
    );
    println!(
        "  exchange_throughput: {exchange_rate} pkt/s ({:?})",
        exchange_elapsed
    );
    println!(
        "  detection_throughput: {detection_rate} pkt/s ({:?})",
        detection_elapsed
    );
    println!("  end_to_end_latency: {:?}", end_to_end);
    println!(
        "  peak_memory_proxy: {} bytes (the decoded frames one run held, plus the dataset)",
        held + bytes.len()
    );
    println!(
        "  temporary_disk: {staged_bytes} bytes (the dataset as staged, removed after the pass)"
    );
    println!("  cancellation_latency: {cancellation:?} (aborting the transport pass over the same dataset)");
}

/// The packets-per-second one elapsed measurement implies; zero for a pass
/// too fast to resolve rather than an invented rate.
fn rate(records: usize, elapsed: Duration) -> String {
    let nanos = elapsed.as_nanos();
    if nanos == 0 {
        return "unresolved (>1 Gpkt/s)".to_owned();
    }
    let per_second = u128::from(records as u32) * 1_000_000_000 / nanos;
    format!("{}", per_second as u64)
}

/// Stops one transport pass almost as soon as it starts and returns the time
/// from the stop to the task's end (§15.2's cancellation row).
async fn cancel_latency(observations: &[pcap_domain::PacketObservation]) -> Duration {
    let handle = tokio::spawn(analyse_transport(
        stream_of(observations.to_vec()),
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits::default(),
            udp_policy: pcap_domain::UdpSessionPolicy::default(),
        },
    ));
    tokio::time::sleep(Duration::from_millis(1)).await;
    let started = Instant::now();
    handle.abort();
    let _ = handle.await;
    started.elapsed()
}
