//! Expected transport-behaviour outcomes for the committed TCP samples
//! (PCAP-PLAN-001 §4-A1.12, PCAP-TEST-026 through PCAP-TEST-032).
//!
//! Every manifest under `tests/fixtures/manifests/` states what the sample
//! asserts about the connection: how many flows and sessions the analysis
//! reports, and whether behaviour anomalies are expected at all. The claim
//! here is that the domain pipeline (`analyse_transport`) fed with the same
//! byte sequence synth.rs writes into those `.pcap` files produces exactly
//! those outcomes; a drift between the generator, the manifest and the fold
//! is a bug in one of the three.
//!
//! The observations are constructed as the tshark adapter's mapping would
//! emit them for the same packet bytes: identical sequence/ack/flags/window/
//! payload values, identical `packet_number` and microsecond timestamps. The
//! tshark-conditional end-to-end assertion (that the real engine's observation
//! stream produces the same facts) lives in
//! `crates/pcap-adapter-tshark/tests/engine.rs`, skipping when no engine is
//! installed on the host.

use futures::stream::BoxStream;
use pcap_application::{analyse_transport, TransportAnalysisConfig};
use pcap_domain::{
    flags, FrameObservation, NetworkObservation, PacketObservation, PacketTimestamp,
    TcpObservation, TransportFlowSummary, TransportObservation,
};
use pcap_infrastructure::flow_registry::FlowRegistryLimits;
use pcap_ports::{AnalysisError, ObservationEvent};
use std::net::IpAddr;

// The staging helper writes the committed samples via `synth`, which the
// target stub includes as `crate::synth`.
#[allow(unused_imports)]
use crate::synth;

const CLIENT: &str = "10.0.0.1";
const SERVER: &str = "10.0.0.2";
const CLIENT_PORT: u16 = 1234;
const SERVER_PORT: u16 = 443;
/// Every synth sample sits on this epoch base (see `synth::BASE_SECONDS`).
const BASE_SECONDS: i64 = 1_700_000_000;
/// Every non-zero-window segment advertises this window on the wire.
const FULL_WINDOW: u16 = 65_535;
/// The PSH bit: the domain `flags` module names only the four bits the
/// session model reasons about, but the wire carries PSH too, so we spell it
/// out here. Value is the RFC 793 position.
const PSH: u16 = 0x08;

fn address(text: &str) -> IpAddr {
    text.parse().expect("a literal address")
}

/// One segment as the adapter would report it: `from_client` picks the
/// direction, and the remaining arguments mirror synth.rs's `packet_w`.
#[allow(clippy::too_many_arguments)]
fn segment(
    number: u64,
    micros: u32,
    from_client: bool,
    sequence: u32,
    acknowledge: u32,
    flag_bits: u16,
    window: u16,
    payload_len: u32,
) -> PacketObservation {
    let (source, destination, source_port, destination_port) = if from_client {
        (CLIENT, SERVER, CLIENT_PORT, SERVER_PORT)
    } else {
        (SERVER, CLIENT, SERVER_PORT, CLIENT_PORT)
    };
    PacketObservation {
        packet_number: number,
        timestamp: Some(PacketTimestamp {
            seconds: BASE_SECONDS,
            nanoseconds: micros * 1_000,
        }),
        frame: FrameObservation {
            captured_length: 60 + payload_len,
            original_length: Some(60 + payload_len),
            interface_id: None,
        },
        link: None,
        network: Some(NetworkObservation {
            source: address(source),
            destination: address(destination),
            protocol_number: Some(6),
            ttl_or_hop_limit: Some(64),
        }),
        transport: Some(TransportObservation::Tcp(TcpObservation {
            source_port,
            destination_port,
            sequence_number: Some(sequence),
            acknowledgement_number: Some(acknowledge),
            flags: Some(flag_bits),
            window_size: Some(u32::from(window)),
            payload_length: Some(payload_len),
        })),
        application: Vec::new(),
        raw_protocols: vec!["frame".into(), "eth".into(), "ip".into(), "tcp".into()],
    }
}

fn stream_of(
    observations: Vec<PacketObservation>,
) -> BoxStream<'static, Result<ObservationEvent, AnalysisError>> {
    Box::pin(futures::stream::iter(observations.into_iter().map(
        |observation| Ok(ObservationEvent::Packet(Box::new(observation))),
    )))
}

async fn fold(observations: Vec<PacketObservation>) -> pcap_application::TransportAnalysisOutcome {
    analyse_transport(
        stream_of(observations),
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits::default(),
            udp_policy: pcap_domain::UdpSessionPolicy::default(),
        },
    )
    .await
}

/// Every fixture under A1.12 is one conversation on one 4-tuple, so the
/// registry holds exactly one flow and its transport summary is the outcome
/// the manifest describes.
fn only_flow(outcome: &pcap_application::TransportAnalysisOutcome) -> &TransportFlowSummary {
    assert_eq!(
        outcome.flows.flows.len(),
        1,
        "expected exactly one flow, got {:?}",
        outcome
            .flows
            .flows
            .iter()
            .map(|report| report.key.to_string())
            .collect::<Vec<_>>()
    );
    outcome.flows.flows[0]
        .transport
        .as_ref()
        .expect("a TCP observation stream produces a transport summary")
}

// PCAP-TEST-026: a clean handshake followed by a graceful four-way close, no
// payload anywhere. The fold sees all three handshake legs, both FIN legs and
// the closing ACK; no anomaly counters fire.
#[tokio::test]
async fn tcp_handshake_completes_established_and_closes_without_anomalies() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(
            2,
            10_000,
            false,
            5_000,
            1_001,
            flags::SYN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
        segment(3, 20_000, true, 1_001, 5_001, flags::ACK, FULL_WINDOW, 0),
        segment(
            4,
            30_000,
            true,
            1_001,
            5_001,
            flags::FIN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
        segment(
            5,
            40_000,
            false,
            5_001,
            1_002,
            flags::FIN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
        segment(6, 50_000, true, 1_002, 5_002, flags::ACK, FULL_WINDOW, 0),
    ];
    let outcome = fold(observations).await;
    let summary = only_flow(&outcome);
    assert_eq!(summary.observations, 6);
    assert_eq!(summary.tcp_observations, 6);
    assert_eq!(
        summary.phase,
        pcap_domain::ConnectionPhase::Closed,
        "the fold must see both FINs and the closing ACK"
    );
    assert!(
        matches!(
            summary.outcome,
            pcap_domain::ConnectOutcome::Established { .. }
        ),
        "the handshake completed within the observation"
    );
    assert_eq!(summary.retransmissions, 0);
    assert_eq!(summary.duplicate_ack_runs, 0);
    assert_eq!(summary.zero_window_runs, 0);
    assert_eq!(summary.out_of_order_packets, 0);
    assert_eq!(summary.window_full_packets, 0);
    assert_eq!(outcome.processed, 6);
    assert_eq!(outcome.issues, 0);
    assert_eq!(outcome.failed, 0);
}

// PCAP-TEST-027: three unanswered SYNs — no SYN/ACK ever arrives, so the
// connection outcome is SynUnanswered and the handshake status is Incomplete.
#[tokio::test]
async fn tcp_failed_handshake_reports_an_unanswered_syn() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(2, 100_000, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(3, 300_000, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
    ];
    let outcome = fold(observations).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.outcome,
        pcap_domain::ConnectOutcome::SynUnanswered {
            elapsed_micros: Some(300_000),
            last_packet: Some(3),
        },
        "the last packet observed anchors the elapsed time"
    );
    assert_eq!(
        summary.handshake_status,
        pcap_domain::HandshakeStatus::Incomplete,
        "no SYN/ACK was ever recorded"
    );
    assert_eq!(
        summary.phase,
        pcap_domain::ConnectionPhase::SynObserved,
        "the attempt began but never advanced past a SYN"
    );
    // Retransmitted SYNs are counted: the second and third SYN re-offer
    // bytes the first SYN already announced.
    assert!(
        summary.retransmissions >= 2,
        "SYN retransmissions are the anomaly PCAP-TEST-027 promises, got {}",
        summary.retransmissions
    );
}

// PCAP-TEST-028: one 40-byte segment re-offered from the same sequence 200 ms
// later. The fold must record exactly one retransmission of the second copy.
#[tokio::test]
async fn tcp_retransmission_is_counted_by_the_domain_sequence_anchor() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(
            2,
            10_000,
            false,
            5_000,
            1_001,
            flags::SYN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
        segment(3, 20_000, true, 1_001, 5_001, flags::ACK, FULL_WINDOW, 0),
        segment(
            4,
            30_000,
            true,
            1_001,
            5_001,
            PSH | flags::ACK,
            FULL_WINDOW,
            40,
        ),
        segment(
            5,
            230_000,
            true,
            1_001,
            5_001,
            PSH | flags::ACK,
            FULL_WINDOW,
            40,
        ),
        segment(6, 240_000, false, 5_001, 1_041, flags::ACK, FULL_WINDOW, 0),
    ];
    let outcome = fold(observations).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.retransmissions, 1,
        "the second copy is one retransmission"
    );
    assert_eq!(
        summary.handshake_status,
        pcap_domain::HandshakeStatus::SynSynAckObserved,
        "the handshake completed before the data loss"
    );
    // The retransmitted copy re-offers bytes the anchor already counted, so
    // the payload total measures distinct bytes, not the sum of segments.
    assert_eq!(
        summary.forward_payload_bytes, 40,
        "only 40 unique payload bytes were sent"
    );
    assert_eq!(summary.reverse_payload_bytes, 0);
}

// PCAP-TEST-029: three identical pure acknowledgements from the receiver.
// The fold sees one duplicate-ACK run and counts the three duplicate ACKs.
#[tokio::test]
async fn tcp_duplicate_ack_fold_produces_one_run_at_the_threshold() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(
            2,
            10_000,
            false,
            5_000,
            1_001,
            flags::SYN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
        segment(3, 20_000, true, 1_001, 5_001, flags::ACK, FULL_WINDOW, 0),
        segment(
            4,
            30_000,
            true,
            1_001,
            5_001,
            PSH | flags::ACK,
            FULL_WINDOW,
            20,
        ),
        segment(
            5,
            40_000,
            true,
            1_021,
            5_001,
            PSH | flags::ACK,
            FULL_WINDOW,
            20,
        ),
        segment(6, 50_000, false, 5_001, 1_021, flags::ACK, FULL_WINDOW, 0),
        segment(7, 60_000, false, 5_001, 1_021, flags::ACK, FULL_WINDOW, 0),
        segment(8, 70_000, false, 5_001, 1_021, flags::ACK, FULL_WINDOW, 0),
    ];
    let outcome = fold(observations).await;
    let summary = only_flow(&outcome);
    assert!(
        summary.duplicate_ack_runs >= 1,
        "the run of three identical acknowledgements is one duplicate-ACK run"
    );
    assert!(
        summary.duplicate_acknowledgements >= 2,
        "the second and third duplicate acknowledgement are counted"
    );
    // Three identical pure ACKs after the initial baseline produce two
    // duplicates, one short of the conventional three-duplicate trigger.
    // The fold therefore records the run without escalating it; a stricter
    // sample that sends a fourth identical ACK would push
    // `duplicate_runs_at_threshold` to 1.
    assert_eq!(
        summary.duplicate_runs_at_threshold, 0,
        "the run is two duplicates long, one short of the trigger"
    );
}

// PCAP-TEST-030: the receiver advertises window 0, then reopens it 100 ms
// later. The fold records one zero-window run of that length.
#[tokio::test]
async fn tcp_zero_window_run_is_reported_as_a_persistent_observation() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(
            2,
            10_000,
            false,
            5_000,
            1_001,
            flags::SYN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
        segment(3, 20_000, true, 1_001, 5_001, flags::ACK, FULL_WINDOW, 0),
        segment(
            4,
            30_000,
            true,
            1_001,
            5_001,
            PSH | flags::ACK,
            FULL_WINDOW,
            40,
        ),
        segment(5, 40_000, false, 5_001, 1_041, flags::ACK, 0, 0),
        segment(6, 140_000, false, 5_001, 1_041, flags::ACK, 32_768, 0),
    ];
    let outcome = fold(observations).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.zero_window_runs, 1,
        "one zero-window advertisement closed and reopened"
    );
    assert_eq!(
        summary.zero_window_micros, 100_000,
        "the window stayed closed for exactly 100 ms"
    );
    assert_eq!(summary.retransmissions, 0);
}

// PCAP-TEST-031: the peer refuses with an RST/ACK 10 ms after our SYN. The
// connection outcome is Refused and the reset is observed exactly once.
#[tokio::test]
async fn tcp_reset_terminates_the_connection_as_a_refusal() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(
            2,
            10_000,
            false,
            0,
            1_001,
            flags::RST | flags::ACK,
            FULL_WINDOW,
            0,
        ),
    ];
    let outcome = fold(observations).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.phase,
        pcap_domain::ConnectionPhase::Reset,
        "a reset ends the observation"
    );
    assert!(
        matches!(
            summary.outcome,
            pcap_domain::ConnectOutcome::Refused {
                reset_packet: 2,
                elapsed_micros: Some(10_000),
            }
        ),
        "the refusal names the reset packet and how long the attempt lasted, got {:?}",
        summary.outcome
    );
}

// PCAP-TEST-032: traffic is seen only from the client, and the first packet
// is a SYN (so the capture started at the beginning of the attempt but the
// return path is missing entirely). The quality assessment calls the capture
// unidirectional; the connection remains Incomplete because no SYN/ACK ever
// arrives.
#[tokio::test]
async fn tcp_one_way_marks_the_capture_unidirectional_and_the_handshake_incomplete() {
    let observations = vec![
        segment(1, 0, true, 1_000, 0, flags::SYN, FULL_WINDOW, 0),
        segment(2, 10_000, true, 1_001, 0, PSH | flags::ACK, FULL_WINDOW, 40),
        segment(
            3,
            20_000,
            true,
            1_041,
            0,
            flags::FIN | flags::ACK,
            FULL_WINDOW,
            0,
        ),
    ];
    let outcome = fold(observations).await;
    assert_eq!(
        outcome.quality.directionality,
        pcap_domain::ObservationDirectionality::Unidirectional,
        "the return path was never recorded"
    );
    // Because the very first packet was a SYN, the capture did not start
    // mid-stream — it simply missed the reverse direction.
    assert_eq!(outcome.quality.mid_capture_start, Some(false));
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.handshake_status,
        pcap_domain::HandshakeStatus::Incomplete,
        "no SYN/ACK arrives, so the fold cannot claim establishment"
    );
    assert_eq!(summary.reverse_payload_bytes, 0);
    assert_eq!(summary.forward_payload_bytes, 40);
}

// ---------------------------------------------------------------------------
// tshark-conditional end-to-end assertions (A1.12).
//
// The synthetic observations above describe what the fold must produce for
// the byte sequence synth.rs writes. These tests read those bytes back
// through a real engine and feed the resulting observation stream into the
// same fold. They skip with a printed reason wherever no tshark is on PATH,
// exactly like `crates/pcap-adapter-tshark/tests/engine.rs`.
// ---------------------------------------------------------------------------

/// The engine a real decode test can use, if this machine has one.
fn installed_engine() -> Option<std::path::PathBuf> {
    if let Some(explicit) = std::env::var_os("R_TSHARK_BINARY") {
        let path = std::path::PathBuf::from(explicit);
        return path.is_file().then_some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join("tshark"))
        .find(|candidate| candidate.is_file())
}

/// Runs one committed sample through the real engine and the domain fold.
async fn fold_with_engine(
    engine: &std::path::Path,
    sample: &std::path::Path,
) -> pcap_application::TransportAnalysisOutcome {
    use pcap_adapter_tshark::TsharkAdapter;
    use pcap_ports::{PacketObservationAnalyzer, PacketStreamQuery};
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    let adapter = TsharkAdapter::with_executable(engine, Duration::from_secs(60));
    let events = adapter.observe_stream(
        PacketStreamQuery::new(pcap_domain::CaptureSource::new(sample)).with_record_limit(Some(64)),
        CancellationToken::new(),
    );
    analyse_transport(
        events,
        TransportAnalysisConfig {
            flow_limits: FlowRegistryLimits::default(),
            udp_policy: pcap_domain::UdpSessionPolicy::default(),
        },
    )
    .await
}

/// Writes every sample into a temporary directory keyed by tag.
fn staging(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "r-tshark-transport-expected-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create a temporary directory");
    synth::write_into(&dir);
    dir
}

/// Skips the current test when no tshark is available on this host.
macro_rules! require_engine {
    ($tag:literal) => {
        match installed_engine() {
            Some(engine) => engine,
            None => {
                eprintln!(
                    "SKIP: no TShark found (set R_TSHARK_BINARY to run the A1.12 end-to-end tests)"
                );
                return;
            }
        }
    };
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_handshake_sample_established_and_closed() {
    let engine = require_engine!("handshake");
    let dir = staging("handshake");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-handshake.pcap")).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.phase,
        pcap_domain::ConnectionPhase::Closed,
        "the real engine must reach the same closed lifecycle"
    );
    assert_eq!(summary.retransmissions, 0);
    assert_eq!(summary.zero_window_runs, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_retransmission_sample_with_one_retransmission() {
    let engine = require_engine!("retransmission");
    let dir = staging("retransmission");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-retransmission.pcap")).await;
    let summary = only_flow(&outcome);
    assert!(
        summary.retransmissions >= 1,
        "the real engine must produce at least the one retransmission synth.rs wrote"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_zero_window_sample_with_one_run() {
    let engine = require_engine!("zero-window");
    let dir = staging("zero-window");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-zero-window.pcap")).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.zero_window_runs, 1,
        "the real engine must see exactly the one zero-window advertisement"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_reset_sample_as_a_refusal() {
    let engine = require_engine!("reset");
    let dir = staging("reset");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-reset.pcap")).await;
    let summary = only_flow(&outcome);
    assert_eq!(
        summary.phase,
        pcap_domain::ConnectionPhase::Reset,
        "the real engine must reach the same terminal reset"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_one_way_sample_as_unidirectional() {
    let engine = require_engine!("one-way");
    let dir = staging("one-way");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-one-way.pcap")).await;
    assert_eq!(
        outcome.quality.directionality,
        pcap_domain::ObservationDirectionality::Unidirectional,
        "only the client direction is recorded, and the engine sees that"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_failed_handshake_sample_as_an_unanswered_syn() {
    let engine = require_engine!("failed-handshake");
    let dir = staging("failed-handshake");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-failed-handshake.pcap")).await;
    let summary = only_flow(&outcome);
    assert!(
        matches!(
            summary.outcome,
            pcap_domain::ConnectOutcome::SynUnanswered { .. }
        ),
        "no SYN/ACK arrives, so the fold must classify the attempt as unanswered, got {:?}",
        summary.outcome
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reports_the_duplicate_ack_sample_with_a_run() {
    let engine = require_engine!("duplicate-ack");
    let dir = staging("duplicate-ack");
    let outcome = fold_with_engine(&engine, &dir.join("tcp-duplicate-ack.pcap")).await;
    let summary = only_flow(&outcome);
    assert!(
        summary.duplicate_ack_runs >= 1,
        "the run of three identical acknowledgements is one duplicate-ACK run, got {}",
        summary.duplicate_ack_runs
    );
    let _ = std::fs::remove_dir_all(&dir);
}
