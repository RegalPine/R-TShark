//! Engine-facing adapter tests.
//!
//! Two kinds live here. The scripted ones always run: they drive the real
//! process supervision path with a shell stand-in, which is the only honest way
//! to prove a killed child is reaped and a chatty child is bounded. The TShark
//! ones cover TECH-004 §12.1 against a real engine and are skipped, with a
//! printed reason, wherever no TShark is installed.

#[path = "../../../tests/fixtures/synth.rs"]
mod synth;

use futures::{StreamExt, TryStreamExt};
use pcap_adapter_tshark::{OutputFormat, TsharkAdapter};
use pcap_domain::{CaptureSource, TransportObservation};
use pcap_ports::{
    AnalysisError, AnalysisErrorKind, CaptureInfoPort, PacketAnalyzer, PacketDetailAnalyzer,
    PacketObservationAnalyzer, PacketStreamQuery,
};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r-tshark-engine-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create a temporary directory");
    dir
}

/// Writes an executable stand-in for the engine and returns its path.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write the script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("make the script executable");
    }
    path
}

/// A script that announces its own pid, then hands its pipes over to `sleep`.
///
/// `exec` matters: the process the adapter supervises must be the process that
/// holds the pipes, or killing the wrapper would prove nothing. The sleep is far
/// longer than any deadline under test, so finishing can only be the deadline.
fn announcer(dir: &Path, seconds: u64) -> PathBuf {
    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' $$ > '{}'\nprintf \
         '1\\t1700000000.000000\\t54\\t54\\teeth:ip:tcp\\t10.0.0.1\\t10.0.0.2\\n'\nexec sleep \
         {seconds}\n",
        dir.join("pid").display()
    );
    script(dir, "announcer", &body)
}

/// The PID a scripted engine reported about itself, once it exists.
fn reported_pid(dir: &Path) -> u32 {
    for _ in 0..300 {
        if let Ok(text) = std::fs::read_to_string(dir.join("pid")) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                return pid;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the scripted engine never reported its pid");
}

/// True while the operating system still knows the process.
///
/// A reaped child disappears from `ps`; a zombie would still be listed, which is
/// exactly the leak TECH-002 §6.3 forbids.
fn alive(pid: u32) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-p", &pid.to_string()])
        .output()
        .expect("ps is available on unix");
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .skip(1)
            .any(|line| line.contains(&pid.to_string()))
}

fn query(capture: &Path) -> PacketStreamQuery {
    PacketStreamQuery::new(CaptureSource::new(capture))
}

/// Deadline handed to an engine that is scripted to sleep far longer than this.
///
/// Two seconds is generous enough to survive a loaded test machine, while still
/// proving the adapter, and not the script, ended the scan.
const DEADLINE: Duration = Duration::from_secs(2);

/// The basic committed sample, written where a scripted engine can be pointed at it.
fn sample_in(dir: &Path) -> PathBuf {
    let path = dir.join("tcp-basic.pcap");
    let basic = synth::fixtures()
        .into_iter()
        .find(|fixture| fixture.file == "tcp-basic.pcap")
        .expect("the basic sample");
    std::fs::write(&path, &basic.bytes).expect("write the sample");
    path
}

/// Waits until the process is gone, or fails with the pid still running.
async fn assert_reaped(pid: u32) {
    for _ in 0..300 {
        if !alive(pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("process {pid} outlived its cancellation");
}

#[tokio::test]
#[cfg(unix)]
async fn a_cancelled_engine_is_killed_and_reaped() {
    let dir = temp_dir("cancel");
    let engine = announcer(&dir, 120);
    let adapter = TsharkAdapter::with_executable(engine, Duration::from_secs(120))
        .with_output_format(OutputFormat::Fields);
    let cancel = CancellationToken::new();
    let mut stream = adapter.summarize_stream(query(&sample_in(&dir)), cancel.clone());
    // One record arrives before the caller loses interest.
    let first = stream
        .next()
        .await
        .expect("an item")
        .expect("the record the script printed");
    assert_eq!(first.number.get(), 1);
    let pid = reported_pid(&dir);
    assert!(alive(pid), "the engine is running before the stop");

    // Dropping the stream and cancelling the caller's token both stop it.
    drop(stream);
    cancel.cancel();
    assert_reaped(pid).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn an_engine_that_never_finishes_hits_the_deadline_it_was_given() {
    let dir = temp_dir("timeout");
    let engine = announcer(&dir, 120);
    let adapter = TsharkAdapter::with_executable(engine, DEADLINE);
    let started = std::time::Instant::now();
    let mut stream = adapter.summarize_stream(query(&sample_in(&dir)), CancellationToken::new());
    // Reading one record first proves the script had started, so the pid file it
    // writes before printing anything is already there to check the reap on.
    let first = stream
        .next()
        .await
        .expect("an item")
        .expect("the record the script printed");
    assert_eq!(first.number.get(), 1);
    let pid = reported_pid(&dir);
    let error = match stream.next().await {
        Some(Ok(record)) => panic!("a sleeping engine should not finish: {record:?}"),
        Some(Err(failure)) => failure,
        None => panic!("the stream ended without stating why the scan stopped"),
    };
    assert_eq!(error.kind(), AnalysisErrorKind::Timeout, "{error}");
    assert!(
        started.elapsed() >= Duration::from_millis(1_800),
        "the engine got its whole budget, not less: {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the deadline was honoured, not the script's own sleep: {:?}",
        started.elapsed()
    );
    assert_reaped(pid).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn an_engine_that_rambles_is_cut_off_by_the_output_budget() {
    let dir = temp_dir("output");
    // Ten records of roughly 60 bytes against a 200 byte budget.
    let mut body = String::from("#!/bin/sh\n");
    for _ in 0..10 {
        body.push_str(
            "printf \
             '1\\t1700000000.000000\\t54\\t54\\teeth:ip:tcp\\t10.0.0.1\\t10.0.0.2\\n'\n",
        );
    }
    let engine = script(&dir, "rambling", &body);
    let adapter = TsharkAdapter::with_executable(engine, Duration::from_secs(10))
        .with_limits(4096, 200)
        .with_output_format(OutputFormat::Fields);
    let items = adapter
        .summarize_stream(query(&sample_in(&dir)), CancellationToken::new())
        .collect::<Vec<_>>()
        .await;
    let stopped = items
        .iter()
        .rfind(|item| item.is_err())
        .expect("a trailing refusal states why the scan stopped");
    assert_eq!(
        stopped.as_ref().expect_err("refusal").kind(),
        AnalysisErrorKind::ResourceLimit
    );
    let kept = items.iter().filter(|item| item.is_ok()).count();
    assert!(kept < 10, "the budget cut the scan short at {kept} records");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[cfg(unix)]
async fn an_engine_that_fails_reports_its_exit_rather_than_an_empty_page() {
    let dir = temp_dir("exit");
    let engine = script(
        &dir,
        "failing",
        "#!/bin/sh\necho 'tshark: the file could not be read' >&2\nexit 1\n",
    );
    let adapter = TsharkAdapter::with_executable(engine, Duration::from_secs(10));
    let error = pcap_ports::collect_records(
        adapter.summarize_stream(query(&sample_in(&dir)), CancellationToken::new()),
    )
    .await
    .expect_err("a failed exit is a failure");
    assert_eq!(error.kind(), AnalysisErrorKind::Internal, "{error}");
    assert!(
        error.to_string().contains("could not be read"),
        "the engine's own explanation reaches the caller: {error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_executable_that_is_not_there_is_reported_as_such() {
    let adapter = TsharkAdapter::with_executable(
        std::env::temp_dir().join("definitely-not-an-engine"),
        Duration::from_secs(5),
    );
    let error = pcap_ports::collect_records(
        adapter.summarize_stream(query(Path::new("absent.pcap")), CancellationToken::new()),
    )
    .await
    .expect_err("nothing could be spawned");
    assert_eq!(
        error.kind(),
        AnalysisErrorKind::TsharkUnavailable,
        "{error}"
    );
}

#[tokio::test]
async fn a_version_banner_that_cannot_be_read_leaves_the_formats_conservative() {
    let dir = temp_dir("capability");
    let engine = script(&dir, "silent", "#!/bin/sh\nexit 0\n");
    let adapter = TsharkAdapter::with_executable(engine, Duration::from_secs(5));
    let failure = adapter
        .verify()
        .await
        .expect_err("a banner-less engine is not a usable one");
    assert_eq!(failure.kind(), AnalysisErrorKind::Internal);
    // The formats stay at the cheap default rather than claiming anything.
    assert_eq!(
        adapter.output_formats(),
        (OutputFormat::Fields, OutputFormat::Fields)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The engine a real decode test can use, if this machine has one.
fn installed_engine() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("R_TSHARK_BINARY") {
        let path = PathBuf::from(explicit);
        return path.is_file().then_some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join("tshark"))
        .find(|candidate| candidate.is_file())
}

#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_reads_the_committed_samples() {
    let Some(engine) = installed_engine() else {
        eprintln!(
            "SKIP: no TShark found (set R_TSHARK_BINARY to run the engine tests of TECH-004 \
             §12.1)"
        );
        return;
    };
    let dir = temp_dir("real");
    let samples = synth::write_into(&dir);
    assert_eq!(samples.len(), 11, "every committed sample was written");
    let adapter = TsharkAdapter::with_executable(&engine, Duration::from_secs(60));

    // §12.1 items 1 and 2: the executable runs and states a version.
    let capability = adapter.verify().await.expect("a version banner");
    assert!(capability.is_recognized(), "{}", capability.version);

    let basic = dir.join("tcp-basic.pcap");
    // Items 3 and 6: a columns summary of the sample.
    let records = pcap_ports::collect_records(adapter.summarize_stream(
        query(&basic).with_record_limit(Some(10)),
        CancellationToken::new(),
    ))
    .await
    .expect("the basic sample decodes");
    assert_eq!(records.len(), 6, "the sample holds six records");
    assert_eq!(records[0].source.address, "10.0.0.1");
    assert_eq!(records[0].destination.port, Some(443));

    // Item 5: a display filter narrows the same file.
    let filtered = pcap_ports::collect_records(
        adapter.summarize_stream(
            query(&basic)
                .with_record_limit(Some(10))
                .with_filter(Some("tcp.flags.syn == 1 && tcp.flags.ack == 0".into())),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("the filter parses");
    assert_eq!(
        filtered.len(),
        1,
        "only the client SYN opens the conversation"
    );

    // Item 8: one frame, dissected into a tree.
    let detail = adapter
        .detail(&CaptureSource::new(&basic), 1, CancellationToken::new())
        .await
        .expect("a decoded frame");
    assert_eq!(detail.frame_number.get(), 1);
    assert!(
        detail
            .layers
            .iter()
            .any(|layer| layer.name.eq_ignore_ascii_case("frame")
                || layer.name.eq_ignore_ascii_case("ethernet")),
        "the tree starts at a link layer: {:?}",
        detail
            .layers
            .iter()
            .map(|layer| &layer.name)
            .collect::<Vec<_>>()
    );

    // Item 7: the self-describing stream, when this engine offers it.
    let ek = adapter
        .clone()
        .with_output_format(OutputFormat::Ek)
        .summarize_stream(
            query(&basic).with_record_limit(Some(10)),
            CancellationToken::new(),
        )
        .try_collect::<Vec<_>>()
        .await;
    match ek {
        Ok(ek_records) => assert_eq!(ek_records.len(), 6),
        Err(failure) if matches!(failure, AnalysisError::UnsupportedFormat(_)) => {
            eprintln!("note: this engine refused EK output: {failure}");
        }
        Err(failure) => panic!("EK output failed: {failure}"),
    }

    // Measured facts, counted by the engine rather than guessed.
    let info = adapter
        .capture_info(&CaptureSource::new(&basic), CancellationToken::new())
        .await
        .expect("measured capture facts");
    assert_eq!(info.packet_count.map(|count| count.get()), Some(6));

    // A truncated container is a controlled failure, not a hang.
    let truncated = pcap_ports::collect_records(adapter.summarize_stream(
        query(&dir.join("tcp-truncated.pcap")),
        CancellationToken::new(),
    ))
    .await;
    assert!(
        truncated.is_ok() || truncated.expect_err("refusal").kind() != AnalysisErrorKind::Timeout,
        "a cut file is reported, never left running"
    );

    // Items 9 and 10 were exercised by the scripted deadline and cancellation
    // tests above, which need no engine at all.
    let _ = std::fs::remove_dir_all(&dir);
}

/// PCAP-PLAN-001 A1: the same engine, read through the observation pipeline.
///
/// The claim is deliberately narrow. A real engine must standardize the
/// committed sample without quarantine, and the standardized facts must agree
/// with the record stream that has always produced them.
#[tokio::test]
#[cfg(unix)]
async fn a_real_engine_standardizes_the_committed_samples() {
    let Some(engine) = installed_engine() else {
        eprintln!(
            "SKIP: no TShark found (set R_TSHARK_BINARY to run the observation tests of \
             PCAP-PLAN-001 A1)"
        );
        return;
    };
    let dir = temp_dir("real-observe");
    let samples = synth::write_into(&dir);
    assert_eq!(samples.len(), 11, "every committed sample was written");
    let adapter = TsharkAdapter::with_executable(&engine, Duration::from_secs(60));
    // The banner and the field table are both consulted during verification.
    adapter.verify().await.expect("a version banner");
    let missing = adapter.missing_field_groups();
    if !missing.is_empty() {
        eprintln!("note: this engine does not describe the groups {missing:?}");
    }
    let basic = dir.join("tcp-basic.pcap");
    let (observations, issues) = pcap_ports::collect_observations(adapter.observe_stream(
        query(&basic).with_record_limit(Some(10)),
        CancellationToken::new(),
    ))
    .await
    .expect("the observation stream completes");
    assert!(
        issues.is_empty(),
        "a complete sample must not be quarantined: {issues:?}"
    );
    assert_eq!(
        observations
            .iter()
            .map(|observation| observation.packet_number)
            .collect::<Vec<_>>(),
        (1..=6u64).collect::<Vec<_>>(),
        "every record keeps its own number"
    );
    assert_eq!(
        observations[0].raw_protocols,
        ["eth", "ip", "tcp"],
        "the protocol stack is kept as the engine named it"
    );
    let network = observations[0]
        .network
        .as_ref()
        .expect("an IPv4 sample has a network layer");
    assert_eq!(network.source.to_string(), "10.0.0.1");
    if !missing.contains(&"ipv4") {
        assert_eq!(network.protocol_number, Some(6), "ip.proto names TCP");
        assert!(
            network.ttl_or_hop_limit.is_some(),
            "a modern engine reports ip.ttl"
        );
    }
    let TransportObservation::Tcp(tcp) = observations[0]
        .transport
        .as_ref()
        .expect("a tcp sample has a transport layer")
    else {
        panic!("the sample is TCP");
    };
    assert_eq!(tcp.destination_port, 443);
    if !missing.contains(&"tcp") {
        assert_eq!(
            tcp.flags.map(|flags| flags & 0x02),
            Some(0x02),
            "the first record opens the conversation with a SYN"
        );
        assert_eq!(tcp.payload_length, Some(0), "a SYN carries no payload");
        assert!(
            tcp.sequence_number.is_some(),
            "the raw sequence number is observed, not derived"
        );
    }
    // The two pipelines describe one packet, so they cannot disagree.
    let records = pcap_ports::collect_records(adapter.summarize_stream(
        query(&basic).with_record_limit(Some(10)),
        CancellationToken::new(),
    ))
    .await
    .expect("the same sample decodes as records");
    assert_eq!(records.len(), observations.len());
    for (record, observation) in records.iter().zip(observations.iter()) {
        assert_eq!(record.number.get(), observation.packet_number);
        assert_eq!(
            observation
                .timestamp
                .expect("a real engine prints a timestamp")
                .to_timestamp(),
            record.timestamp
        );
        assert_eq!(
            observation.frame.captured_length,
            u32::try_from(record.captured_length.get()).expect("a frame fits a u32")
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
