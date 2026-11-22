//! The security claims of TECH-004 §14, tested from outside the process.
//!
//! Each test names one row of the §14 table and proves the stated outcome with
//! evidence the operating system produced: the argument vector a child actually
//! received, whether a file a hostile request wanted exists afterwards, whether
//! `ps` still knows a process the server was told to stop. A test that only read
//! the library's own error variant would prove the library agrees with itself,
//! which is not the same thing.
use crate::harness::{
    self, announced_pid, assert_reaped, engine, recorded_argv, reported_pid, samples, script,
    temp_dir, Server,
};
use crate::synth;
use futures::{StreamExt, TryStreamExt};
use pcap_adapter_filesystem::{AuthorizedAnalyzer, CaptureRoots};
use pcap_adapter_tshark::{OutputFormat, TsharkAdapter, TsharkCommandSpec};
use pcap_application::{
    CaptureService, PacketService, RequestScope, TaskRegistry, TaskReport, TaskService,
    MAX_FILTER_BYTES,
};
use pcap_contracts::{CaptureRequest, FlowRequest, PacketPageRequest};
use pcap_domain::{CaptureSource, TaskStatus};
use pcap_ports::{
    AnalysisErrorKind, CaptureMetadataReader, PacketAnalyzer, PacketDetailAnalyzer,
    PacketStreamQuery,
};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// The run wiring a task service built here has: the same nine stage
/// implementations the binary wires, over the authorized engine, so the
/// task bodies drive the one pipeline the production path drives.
fn task_wiring(
    metadata: Arc<dyn CaptureMetadataReader>,
    analyzer: Arc<dyn PacketAnalyzer>,
) -> pcap_application::StageWiring {
    use pcap_application::{AggregateLimits, ExchangeConfig, ReportLimits, StageWiring};
    use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
    use pcap_ports::DiagnosticLimits;
    StageWiring {
        metadata,
        analyzer,
        observation: None,
        rules: Arc::new(
            pcap_infrastructure::RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in rule table resolves under default settings"),
        ),
        exchanges: ExchangeConfig::default(),
        diagnosis_rules: Arc::new(BuiltinHypothesisRules),
        diagnosis_policy: Arc::new(WeightedScoringPolicy::with_spec_limits()),
        limits: AggregateLimits::default(),
        evidence: None,
        report_limits: ReportLimits {
            max_timeline_events: 1_000,
            max_observations: 100,
            max_anomalies: 100,
            max_findings: 100,
            max_evidence_references: 100,
        },
        timeline_limits: DiagnosticLimits::spec(),
        // The specification default width (PCAP-SD-012 §14's per-task
        // stage cap is what composition names).
        stage_width: 4,
    }
}

/// A capture root holding the committed samples, plus the scripted engine that
/// answers whatever a scan asks of it.
struct Boundary {
    dir: std::path::PathBuf,
    captures: std::path::PathBuf,
    roots: CaptureRoots,
    adapter: TsharkAdapter,
}

fn boundary(tag: &str, records: u64, stay: Option<&str>) -> Boundary {
    let dir = temp_dir(tag);
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let engine = engine(&dir, "engine", records, stay);
    let roots = CaptureRoots::new(vec![captures.clone()]).expect("authorize the root");
    let adapter = TsharkAdapter::with_executable(&engine, Duration::from_secs(60))
        .with_output_format(OutputFormat::Fields);
    Boundary {
        dir,
        captures,
        roots,
        adapter,
    }
}

/// One authorization boundary wired into the packet use cases.
fn packet_service(boundary: &Boundary) -> PacketService {
    let analyzer = Arc::new(AuthorizedAnalyzer::new(
        CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root"),
        Arc::new(boundary.adapter.clone()),
    ));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let detail: Arc<dyn PacketDetailAnalyzer> = Arc::clone(&analyzer) as _;
    PacketService::new(summary, detail)
}

fn basic(boundary: &Boundary) -> std::path::PathBuf {
    boundary.captures.join("tcp-basic.pcap")
}

/// §14 row 1: a shell metacharacter in a request must never become a command.
///
/// The engine is a real child process, so this proves the claim at the operating
/// system boundary: the hostile text arrives as one argument, exactly as written,
/// and the file it wanted created does not exist.
#[tokio::test]
async fn a_shell_metacharacter_arrives_as_text_and_runs_nothing() {
    let boundary = boundary("sec-injection", 3, None);
    let marker = boundary.dir.join("pwned");
    let hostile = format!(
        "tcp.port == 80; touch '{}' `touch '{}'` $(touch '{}') $(printf \\x27pwned\\x27)",
        marker.display(),
        marker.display(),
        marker.display()
    );
    let request = PacketPageRequest {
        capture_id: basic(&boundary).display().to_string(),
        display_filter: Some(hostile.clone()),
        limit: 2,
        ..PacketPageRequest::new("")
    };
    let page = packet_service(&boundary)
        .search(&request, CancellationToken::new())
        .await
        .expect("the filter is well-formed text, so the scan runs");
    assert_eq!(page.page_size(), 2, "the request was served normally");

    let arguments = recorded_argv(&boundary.dir, "engine");
    assert!(
        arguments.iter().any(|argument| argument == &hostile),
        "the whole expression reached the engine as one argument: {arguments:?}"
    );
    assert!(
        !arguments.iter().any(|argument| argument == "touch"),
        "no fragment was split off into a command: {arguments:?}"
    );
    assert!(
        !marker.exists(),
        "nothing the request named inside its text was created"
    );

    // The same applies to a file name: a capture whose name is shell syntax is a
    // name, not a command, and the scan still runs with the name intact.
    let tricky_name = format!("; touch pwned ; echo x{}.pcap", std::process::id());
    let tricky = boundary.captures.join(&tricky_name);
    std::fs::write(&tricky, synth::basic_tcp()).expect("write the capture");
    let listed = packet_service(&boundary)
        .list(
            &PacketPageRequest {
                capture_id: tricky.display().to_string(),
                limit: 1,
                ..PacketPageRequest::new("")
            },
            CancellationToken::new(),
        )
        .await
        .expect("the awkward name is authorized like any other");
    assert_eq!(listed.page_size(), 1);
    let arguments = recorded_argv(&boundary.dir, "engine");
    // The boundary resolves the path before the engine sees it, so the argument
    // to look for is the canonical form of the awkward name.
    let resolved = std::fs::canonicalize(&tricky).expect("canonicalize the capture");
    assert!(
        arguments
            .iter()
            .any(|argument| *argument == resolved.display().to_string()),
        "the awkward path arrived as one argument: {arguments:?}"
    );
    assert!(
        !boundary.captures.join("pwned").exists(),
        "the file name was never interpreted by a shell"
    );
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 2: a path that climbs out of the capture root is refused.
#[tokio::test]
async fn a_path_that_climbs_out_of_the_capture_root_is_refused() {
    let boundary = boundary("sec-traversal", 1, None);
    let outside = boundary.dir.join("outside");
    std::fs::create_dir_all(&outside).expect("create the outside directory");
    let secret = outside.join("secret.pcap");
    std::fs::write(&secret, synth::basic_tcp()).expect("write the outside capture");

    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    // The detour has to exist for the normalization to be the thing under test;
    // otherwise a missing directory decides the answer first.
    std::fs::create_dir_all(boundary.captures.join("inner")).expect("create the detour");
    // Every one of these resolves outside the root after normalization.
    for path in [
        boundary.captures.join("../outside/secret.pcap"),
        boundary.captures.join("inner/../../outside/secret.pcap"),
    ] {
        let failure = roots
            .authorize(&CaptureSource::new(&path))
            .expect_err("{path:?} must not be readable under the root");
        assert_eq!(failure.kind(), AnalysisErrorKind::AccessDenied, "{path:?}");
    }
    // A path that climbs out to something that does not even exist is refused
    // too: the boundary never resolves its way to a file it was not granted.
    let far = boundary.captures.join("../../../../etc/passed");
    let kind = roots
        .authorize(&CaptureSource::new(&far))
        .expect_err("{far:?} is refused")
        .kind();
    assert!(
        matches!(
            kind,
            AnalysisErrorKind::AccessDenied | AnalysisErrorKind::CaptureNotFound
        ),
        "{far:?} landed on {kind:?}"
    );

    // Normalization is not enough: a link inside the root that points outside is
    // resolved before the decision is made, so it cannot smuggle a file out.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = boundary.captures.join("link.pcap");
        symlink(&secret, &link).expect("create the link");
        let failure = roots
            .authorize(&CaptureSource::new(&link))
            .expect_err("a link out of the root is refused");
        assert_eq!(failure.kind(), AnalysisErrorKind::AccessDenied);
    }
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 3: a file that is not covered by a root is refused, and the refusal
/// happens before any engine process exists.
#[tokio::test]
async fn a_file_outside_the_authorized_roots_is_refused_without_an_engine() {
    let boundary = boundary("sec-escape", 1, None);
    let outside = boundary.dir.join("outside.pcap");
    std::fs::write(&outside, synth::basic_tcp()).expect("write the outside capture");
    let started = boundary.dir.join("started");
    // A real engine would announce itself; this one only states that it ran.
    let watcher = script(
        &boundary.dir,
        "watcher",
        &format!(
            "#!/bin/sh\nprintf x > '{}'\nprintf '1\\t1700000000.000000\\t54\\t54\\tFrame\\\
             t10.0.0.1\\t10.0.0.2\\n'\n",
            started.display()
        ),
    );
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let adapter = TsharkAdapter::with_executable(watcher, Duration::from_secs(30));
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots, Arc::new(adapter)));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let detail: Arc<dyn PacketDetailAnalyzer> = Arc::clone(&analyzer) as _;
    let service = PacketService::new(summary, detail);

    let page = service
        .list(
            &PacketPageRequest {
                capture_id: outside.display().to_string(),
                limit: 5,
                ..PacketPageRequest::new("")
            },
            CancellationToken::new(),
        )
        .await;
    let failure = page.expect_err("a file outside the root is not readable");
    assert_eq!(failure.kind(), AnalysisErrorKind::AccessDenied, "{failure}");

    // Through the port directly the refusal is the stream's only item, so a
    // caller cannot mistake a denial for an empty capture.
    let items = analyzer
        .summarize_stream(
            PacketStreamQuery::new(CaptureSource::new(&outside)),
            CancellationToken::new(),
        )
        .collect::<Vec<_>>()
        .await;
    assert_eq!(items.len(), 1, "the denial is reported once and ends it");
    assert_eq!(
        items[0]
            .as_ref()
            .expect_err("the one item is the denial")
            .kind(),
        AnalysisErrorKind::AccessDenied
    );
    assert!(
        !started.exists(),
        "a refused request never started an engine process"
    );
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 4: a filter over the documented budget is refused before the engine
/// is asked to run it.
#[tokio::test]
async fn a_filter_beyond_the_documented_budget_is_refused() {
    let boundary = boundary("sec-filter", 1, None);
    let oversized = format!("tcp.port == 80 && {}", "a".repeat(MAX_FILTER_BYTES + 1));
    assert!(
        oversized.len() > MAX_FILTER_BYTES,
        "the request is over budget"
    );

    let scope = RequestScope::from_parts(
        basic(&boundary).display().to_string(),
        Some(oversized.clone()),
        Default::default(),
        None,
    );
    let failure = scope
        .engine_filter(None)
        .expect_err("an over-budget expression is refused outright");
    assert_eq!(failure.kind(), AnalysisErrorKind::InvalidArgument);

    let page = packet_service(&boundary)
        .search(
            &PacketPageRequest {
                capture_id: basic(&boundary).display().to_string(),
                display_filter: Some(oversized.clone()),
                limit: 2,
                ..PacketPageRequest::new("")
            },
            CancellationToken::new(),
        )
        .await;
    assert_eq!(
        page.expect_err("the use case refuses it too").kind(),
        AnalysisErrorKind::InvalidArgument
    );

    // Even the command builder, closest to the engine, keeps the bound.
    let built = TsharkCommandSpec::summary(
        basic(&boundary).as_path(),
        OutputFormat::Fields,
        Some(10),
        Some(oversized),
    )
    .build();
    assert_eq!(
        built
            .expect_err("no argument vector is built for it")
            .kind(),
        AnalysisErrorKind::InvalidArgument
    );
    assert!(
        !boundary.dir.join("engine.argv").exists(),
        "the engine was never run for a refused filter"
    );
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 5: a capture file over the size budget is refused by budget, not by
/// accident, and never reaches the engine.
#[tokio::test]
async fn a_capture_file_over_the_size_budget_is_refused() {
    let boundary = boundary("sec-size", 1, None);
    let small = boundary.captures.join("small.pcap");
    std::fs::write(&small, synth::basic_tcp()).expect("write the capture");
    let budget = 256_u64;
    assert!(
        std::fs::metadata(&small).expect("stat").len() > budget,
        "the sample is deliberately bigger than the budget"
    );
    let roots =
        CaptureRoots::with_max_file_bytes(vec![boundary.captures.clone()], budget).expect("roots");

    let failure = roots
        .authorize(&CaptureSource::new(&small))
        .expect_err("the file is over budget");
    assert_eq!(failure.kind(), AnalysisErrorKind::ResourceLimit);
    let inspected = CaptureService::new(Arc::new(roots.clone()) as _);
    let failure = inspected
        .execute(
            &CaptureRequest::new(small.display().to_string()),
            CancellationToken::new(),
        )
        .await
        .expect_err("reading its metadata is over budget too");
    assert_eq!(failure.kind(), AnalysisErrorKind::ResourceLimit);

    // Within the same budget a smaller container is still readable, so the
    // refusal is a budget decision rather than a blanket lockout. Without an
    // engine that measured anything the count stays unknown instead of guessed.
    let tiny = boundary.captures.join("tiny.pcap");
    std::fs::write(&tiny, synth::empty()).expect("write the empty capture");
    let facts = inspected
        .execute(
            &CaptureRequest::new(tiny.display().to_string()),
            CancellationToken::new(),
        )
        .await
        .expect("the small file is inside the budget");
    assert_eq!(facts.info.packet_count, None, "nothing was measured");
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 6: output above the budget stops the engine instead of growing the
/// server's memory.
#[tokio::test]
#[cfg(unix)]
async fn output_beyond_the_budget_stops_the_engine() {
    let boundary = boundary("sec-output", 40, None);
    let adapter = boundary
        .adapter
        .clone()
        .with_limits(4096, 1000)
        .with_output_format(OutputFormat::Fields);
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots, Arc::new(adapter)));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let detail: Arc<dyn PacketDetailAnalyzer> = Arc::clone(&analyzer) as _;
    let page = PacketService::new(summary, detail)
        .list(
            &PacketPageRequest {
                capture_id: basic(&boundary).display().to_string(),
                limit: 40,
                ..PacketPageRequest::new("")
            },
            CancellationToken::new(),
        )
        .await
        .expect("a budget stop keeps the records it did read");
    assert_eq!(
        page.result.termination_reason,
        pcap_domain::TerminationReason::OutputLimit,
        "the result states why the reading stopped"
    );
    assert_eq!(
        page.result.completeness,
        pcap_domain::Completeness::Partial,
        "and the coverage it did not reach"
    );
    assert!(
        page.page_size() < 40,
        "the budget cut the scan short at {} records",
        page.page_size()
    );
    assert_reaped(reported_pid(&boundary.dir, "engine")).await;
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 7: a malformed container and an engine that emits nonsense both fail
/// in a way that is reported, counted and finished.
#[tokio::test]
async fn a_malformed_capture_fails_in_a_bounded_way() {
    let boundary = boundary("sec-malformed", 1, None);
    let malformed = boundary.captures.join("malformed.pcap");
    std::fs::write(&malformed, synth::malformed()).expect("write the malformed sample");

    // The container is refused by the filesystem boundary, before any engine.
    let failure = boundary
        .roots
        .inspect(&malformed.display().to_string())
        .expect_err("a container with no signature is not a capture");
    assert_eq!(failure.kind(), AnalysisErrorKind::UnsupportedFormat);

    // Truncated bytes are a container whose last record is incomplete: the
    // generator knows that, and the reader must not hang on it either.
    let truncated = boundary.captures.join("tcp-truncated.pcap");
    let bytes = std::fs::read(&truncated).expect("read the committed sample");
    let (complete, cut_off) = synth::scan(&bytes);
    assert!(
        !complete.is_empty() && cut_off,
        "the sample is cut mid-record"
    );

    // An engine that streams undecodable lines is a defect per line, not a
    // reason to keep reading forever. A row whose frame.time_epoch cannot be
    // read is what a real decoder produces as a defect: padding a short row is
    // normal, guessing a timestamp is not.
    let rambling = script(
        &boundary.dir,
        "rambling",
        r#"#!/bin/sh
printf '1\tnot-a-time\t54\t54\tFrame:Ethernet:IPv4:TCP\t10.0.0.1\t10.0.0.2\n'
printf '2\tnor-is-this\t54\t54\tFrame:Ethernet:IPv4:TCP\t10.0.0.1\t10.0.0.2\n'
printf '3\tstill-neither\t54\t54\tFrame:Ethernet:IPv4:TCP\t10.0.0.1\t10.0.0.2\n'
printf '4\t1700000000.000000\t54\t54\tFrame:Ethernet:IPv4:TCP\t10.0.0.1\t10.0.0.2\n'
"#,
    );
    let adapter = TsharkAdapter::with_executable(rambling, Duration::from_secs(30))
        .with_output_format(OutputFormat::Fields);
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots, Arc::new(adapter)));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let detail: Arc<dyn PacketDetailAnalyzer> = Arc::clone(&analyzer) as _;
    let service = PacketService::new(summary, detail);
    let request = PacketPageRequest {
        capture_id: basic(&boundary).display().to_string(),
        limit: 5,
        ..PacketPageRequest::new("")
    };
    let settled = tokio::time::timeout(
        Duration::from_secs(20),
        service.list(&request, CancellationToken::new()),
    )
    .await
    .expect("the scan finished instead of hanging");
    match settled {
        // Records that decoded are kept, records that did not are counted.
        Ok(page) => {
            assert_eq!(
                page.result.records_failed.get(),
                3,
                "every undecodable line is reported, not swallowed: {:?}",
                page.result
            );
            assert_eq!(page.result.records_processed.get(), 1);
            assert_eq!(page.page_size(), 1, "the one good record survived");
        }
        Err(failure) => panic!("a defective record is a count, not a failure: {failure}"),
    }
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 8: concurrency is bounded by the configured process slots, and a full
/// task registry refuses instead of abandoning work.
#[tokio::test]
async fn concurrent_scans_cannot_exceed_the_configured_process_slots() {
    // One record per scan, then a sleep the process sits in while it still holds
    // its slot: three scans against one slot cannot finish in one breath.
    let boundary = boundary("sec-concurrency", 1, Some("0.4"));
    let adapter = boundary
        .adapter
        .clone()
        .with_max_concurrent_processes(1)
        .with_output_format(OutputFormat::Fields);
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots, Arc::new(adapter)));
    let query = PacketStreamQuery::new(CaptureSource::new(basic(&boundary)))
        .with_record_limit(Some(1))
        .clone();

    let started = std::time::Instant::now();
    let scans = (0..3)
        .map(|_| analyzer.summarize_stream(query.clone(), CancellationToken::new()))
        .collect::<Vec<_>>();
    let results = futures::future::join_all(
        scans
            .into_iter()
            .map(|stream| stream.try_collect::<Vec<_>>()),
    )
    .await;
    let elapsed = started.elapsed();
    for records in &results {
        assert_eq!(records.as_ref().expect("a scan finished").len(), 1);
    }
    assert!(
        elapsed >= Duration::from_millis(1_100),
        "three scans serialized by one slot took {elapsed:?}, not {elapsed:?} of overlap"
    );
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

#[tokio::test]
async fn a_full_task_registry_refuses_instead_of_abandoning_a_task() {
    let boundary = boundary("sec-tasks", 1, Some("2"));
    let adapter = boundary
        .adapter
        .clone()
        .with_output_format(OutputFormat::Fields);
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let metadata = Arc::new(roots.clone()) as Arc<dyn CaptureMetadataReader>;
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots, Arc::new(adapter)));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let wiring = task_wiring(metadata, Arc::clone(&summary));
    let tasks = Arc::new(TaskService::new(
        Arc::new(TaskRegistry::with_limits(1, Duration::from_millis(2_000))),
        Arc::new(wiring.pipeline().expect("the assembly validates")),
    ));
    let request = || FlowRequest::new(basic(&boundary).display().to_string());

    let accepted = tasks
        .start_flows(request())
        .expect("the first task is accepted");
    // The scripted engine announces its pid the moment it runs, so the process
    // whose reaping has to be proven is identified before anything stops it.
    let pid = announced_pid(&boundary.dir, "engine").await;
    let failure = tasks
        .start_flows(request())
        .expect_err("the registry is full of running work");
    assert_eq!(
        failure.kind(),
        AnalysisErrorKind::ResourceLimit,
        "{failure}"
    );

    // The task that was accepted is still stoppable, which is what the refusal
    // above preserved.
    let report = tasks
        .cancel(&accepted.task_id)
        .await
        .expect("the running task is cancelled");
    assert_eq!(report.status, TaskStatus::Cancelled);
    assert_reaped(pid).await;
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 9: cancelling a task terminates its engine process and reaps it.
#[tokio::test]
#[cfg(unix)]
async fn a_cancelled_task_leaves_no_engine_process() {
    let boundary = boundary("sec-cancel", 3, Some("30"));
    let adapter = boundary
        .adapter
        .clone()
        .with_output_format(OutputFormat::Fields);
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let metadata = Arc::new(roots.clone()) as Arc<dyn CaptureMetadataReader>;
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots, Arc::new(adapter)));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let wiring = task_wiring(metadata, Arc::clone(&summary));
    let tasks = Arc::new(TaskService::new(
        Arc::new(TaskRegistry::with_limits(4, Duration::from_secs(5))),
        Arc::new(wiring.pipeline().expect("the assembly validates")),
    ));

    let accepted = tasks
        .start_flows(FlowRequest::new(basic(&boundary).display().to_string()))
        .expect("the flow task starts");
    // The engine announces itself as soon as it is running, so the process whose
    // disappearance has to be proven is known before the stop is requested.
    let pid = announced_pid(&boundary.dir, "engine").await;
    assert!(harness::alive(pid), "the engine is running before the stop");

    let report = tasks
        .cancel(&accepted.task_id)
        .await
        .expect("cancellation is answered, not ignored");
    assert_eq!(report.status, TaskStatus::Cancelled, "{report:?}");
    assert_reaped(pid).await;
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// §14 row 10: what the server writes to its log stays diagnostic.
///
/// The engine's own path, the content a record carried, the expression a client
/// typed and a credential placed in the environment are all reachable by the
/// code that logs; none of them belongs in a log line (TECH-004 §7.1). The
/// server runs at the level a deployed one would, because that is the level at
/// which the claim is made about this program's own output.
#[tokio::test]
#[cfg(unix)]
async fn logs_carry_no_payload_no_expression_and_no_engine_path() {
    let boundary = boundary("sec-logs", 2, None);
    let payload = "aabbccddeeff001122334455";
    let credential = "hunter2-from-the-environment";
    // One record carrying payload-like content where the protocol hints go: the
    // only chance for record content to reach a log is code that quotes it.
    let leaky = script(
        &boundary.dir,
        "leaky",
        r#"#!/bin/sh
if [ "$1" = --version ]; then printf 'TShark (Wireshark) 4.2.6\n'; exit 0; fi
printf '1\t1700000000.000000\t54\t54\taabbccddeeff001122334455\t10.0.0.1\t10.0.0.2\n'
printf '2\t1700000000.000001\t54\t54\tFrame:Ethernet:IPv4:TCP\t10.0.0.1\t10.0.0.2\n'
"#,
    );
    let mut server = Server::start_at(
        &boundary.captures,
        &leaky,
        "sec-logs",
        "info",
        &[("R_TSHARK_TEST_CREDENTIAL", credential)],
    );
    server.initialize();

    let expression = format!("ip.src == 10.0.0.1 && frame contains \"{payload}\"");
    let envelope = server.call_tool(
        "packet_list",
        serde_json::json!({
            "capture_id": basic(&boundary).display().to_string(),
            "display_filter": expression,
            "limit": 1,
        }),
    );
    assert!(
        envelope["success"].as_bool().unwrap_or(false),
        "the request was served: {envelope}"
    );
    let log = server.log();
    assert!(
        log.contains("server.started") && log.contains("mcp.tool.completed"),
        "the checks below are only meaningful if the server logged its work: {log}"
    );
    assert!(
        !log.contains(payload),
        "record content reached the log: {log}"
    );
    assert!(
        !log.contains(&expression),
        "a client's expression was copied into the log: {log}"
    );
    assert!(
        !log.contains(credential),
        "an environment credential was written to the log: {log}"
    );
    assert!(
        !log.contains(&leaky.display().to_string()),
        "the engine's absolute path was logged: {log}"
    );
    // Stating the engine is allowed; stating where it lives is not (§7.2).
    assert!(
        log.contains("leaky"),
        "the engine is still identifiable by name: {log}"
    );
    server.disconnect();
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// PCAP-SD-013 §5.4 (SRE-FS-003): a capture offered through a symbolic link is
/// refused before the engine is asked, and the file it points at is served
/// under its own name — the refusal targets the indirection, not the content.
#[cfg(unix)]
#[tokio::test]
async fn a_capture_offered_through_a_symlink_is_refused_by_default() {
    let boundary = boundary("sec-symlink", 3, None);
    let linked = boundary.captures.join("linked.pcap");
    std::os::unix::fs::symlink(basic(&boundary), &linked).expect("create the link");
    let request = PacketPageRequest {
        capture_id: linked.display().to_string(),
        limit: 2,
        ..PacketPageRequest::new("")
    };
    let error = packet_service(&boundary)
        .list(&request, CancellationToken::new())
        .await
        .expect_err("the linked path is refused by default");
    assert_eq!(error.kind(), AnalysisErrorKind::AccessDenied);
    assert!(
        error.to_string().contains("symbolic link"),
        "the refusal names the policy: {error}"
    );
    let direct = PacketPageRequest {
        capture_id: basic(&boundary).display().to_string(),
        limit: 2,
        ..PacketPageRequest::new("")
    };
    let page = packet_service(&boundary)
        .list(&direct, CancellationToken::new())
        .await
        .expect("the named file is no link");
    assert_eq!(page.page_size(), 2);
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// PCAP-SD-013 §8.1 (SRE-FS-006, the cross-task row of the §16 table): Task A
/// never sees Task B's artifacts, even while both run against the same service
/// surface.
///
/// The store's own unit tests prove the component isolates workspaces; what a
/// component test cannot prove is that the assembled pipeline keeps two
/// concurrent tasks' ledgers apart. So two tasks run here against one shared
/// registry, each driven by an engine of a different size: each report carries
/// only the records its own engine produced, re-reading one task's ledger is
/// unchanged by the other's completion, and a task id that names nothing is a
/// refusal rather than a neighbour's data.
#[tokio::test]
async fn concurrent_tasks_keep_their_ledgers_apart() {
    let boundary = boundary("sec-cross-task", 16, None);
    let bigger = engine(&boundary.dir, "engine-bigger", 64, None);
    let bigger_adapter = TsharkAdapter::with_executable(&bigger, Duration::from_secs(60))
        .with_output_format(OutputFormat::Fields);
    let roots = CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root");
    let metadata = Arc::new(roots.clone()) as Arc<dyn CaptureMetadataReader>;

    let small_analyzer = Arc::new(AuthorizedAnalyzer::new(
        roots,
        Arc::new(boundary.adapter.clone()),
    ));
    let small: Arc<dyn PacketAnalyzer> = Arc::clone(&small_analyzer) as _;
    let bigger_analyzer = Arc::new(AuthorizedAnalyzer::new(
        CaptureRoots::new(vec![boundary.captures.clone()]).expect("authorize the root"),
        Arc::new(bigger_adapter),
    ));
    let larger: Arc<dyn PacketAnalyzer> = Arc::clone(&bigger_analyzer) as _;

    let registry = Arc::new(TaskRegistry::with_limits(2, Duration::from_secs(60)));
    let small_tasks = TaskService::new(
        Arc::clone(&registry),
        Arc::new(
            task_wiring(Arc::clone(&metadata), Arc::clone(&small))
                .pipeline()
                .expect("the assembly validates"),
        ),
    );
    let larger_tasks = TaskService::new(
        Arc::clone(&registry),
        Arc::new(
            task_wiring(metadata, Arc::clone(&larger))
                .pipeline()
                .expect("the assembly validates"),
        ),
    );
    let request = || FlowRequest::new(basic(&boundary).display().to_string());

    let small_run = small_tasks
        .start_flows(request())
        .expect("the first task is admitted");
    let larger_run = larger_tasks
        .start_flows(request())
        .expect("the second task runs alongside it, not after it");

    let small_report = wait_finished(&small_tasks, &small_run.task_id).await;
    let larger_report = wait_finished(&larger_tasks, &larger_run.task_id).await;
    assert_eq!(
        small_report.status,
        TaskStatus::Completed,
        "{small_report:?}"
    );
    assert_eq!(
        larger_report.status,
        TaskStatus::Completed,
        "{larger_report:?}"
    );
    // Each ledger reports exactly the volume its own engine produced: more
    // would be borrowed work, less would be a lost share of it.
    assert_eq!(
        small_report.progress.records_processed(),
        16,
        "the small task's ledger: {:?}",
        small_report.progress
    );
    assert_eq!(
        larger_report.progress.records_processed(),
        64,
        "the larger task's ledger: {:?}",
        larger_report.progress
    );
    // Re-reading one ledger after the other task finished changes nothing.
    let again = small_tasks
        .status(&small_run.task_id)
        .await
        .expect("the finished task stays tracked");
    assert_eq!(again.progress.records_processed(), 16);
    // An id that names no task is refused, not answered from a neighbour.
    let stranger = small_tasks
        .status("00000000-0000-0000-0000-000000000000")
        .await;
    assert!(
        stranger.is_err(),
        "a stranger id must not resolve: {stranger:?}"
    );
    let _ = std::fs::remove_dir_all(&boundary.dir);
}

/// Waits until one task leaves every active state, then returns its report.
async fn wait_finished(tasks: &TaskService, task_id: &str) -> TaskReport {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let report = tasks
            .status(task_id)
            .await
            .expect("a task this test started stays tracked");
        if !report.status.is_active() {
            return report;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "task {task_id} never left the active states"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
