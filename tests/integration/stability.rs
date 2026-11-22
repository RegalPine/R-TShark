//! The stability observations of PCAP-SD-014 §15.3, proven by repetition.
//!
//! Several rounds of one fixed workload run through the same single-slot task
//! registry, and every terminal path is checked against what the process looked
//! like before the round: the slot the round admitted into is free again, the
//! engine child was reaped, no task workspace was left under the system
//! temporary directory, and the peak-footprint proxy did not ratchet upward
//! across identical rounds. The throughput counters grow by design across a
//! process (§12.2), so workload identity is proven with the per-round
//! `flow_records` delta: equal deltas mean every round really moved the same
//! volume, which is what makes the peak comparison meaningful rather than two
//! zeros agreeing with each other.
//!
//! The whole observation lives in one test function on purpose: METRICS is a
//! process-wide static, and parallel task bodies in this target would blur
//! both the deltas and the peak into each other's rounds. One registry spans
//! every round on purpose too: a later round being admitted is itself the
//! proof that an earlier round's slot came back, not merely that a fresh
//! registry started empty.
use crate::harness::{alive, announced_pid, assert_reaped, engine, samples, temp_dir};
use pcap_adapter_filesystem::{AuthorizedAnalyzer, CaptureRoots};
use pcap_adapter_tshark::{OutputFormat, TsharkAdapter};
use pcap_application::{
    flows_of, AggregateLimits, ExchangeConfig, ReportLimits, StageWiring, TaskRegistry, TaskReport,
    TaskService,
};
use pcap_contracts::FlowRequest;
use pcap_domain::TaskStatus;
use pcap_infrastructure::observability::metrics::METRICS;
use pcap_ports::{CaptureMetadataReader, DiagnosticLimits, PacketAnalyzer};
use std::{path::Path, sync::Arc, time::Duration};

/// The service one round drives: the same nine stage implementations the
/// binary wires, over a fresh scripted engine. The engine name is per round
/// because the pid a round announces must be that round's own child; the
/// registry is shared across rounds because slot reuse is the claim.
#[allow(clippy::too_many_arguments)]
fn round_service(
    registry: Arc<TaskRegistry>,
    dir: &Path,
    captures: &Path,
    engine_name: &str,
    records: u64,
    stay: Option<&str>,
) -> TaskService {
    let engine = engine(dir, engine_name, records, stay);
    let adapter = TsharkAdapter::with_executable(&engine, Duration::from_secs(60))
        .with_output_format(OutputFormat::Fields);
    let metadata =
        Arc::new(CaptureRoots::new(vec![captures.to_path_buf()]).expect("authorize the root"))
            as Arc<dyn CaptureMetadataReader>;
    let analyzer = Arc::new(AuthorizedAnalyzer::new(
        CaptureRoots::new(vec![captures.to_path_buf()]).expect("authorize the root"),
        Arc::new(adapter),
    ));
    let summary: Arc<dyn PacketAnalyzer> = Arc::clone(&analyzer) as _;
    let wiring = StageWiring {
        metadata,
        analyzer: summary,
        observation: None,
        rules: Arc::new(
            pcap_infrastructure::RuleRegistry::builtin()
                .resolve(&pcap_infrastructure::DetectionConfig::default())
                .expect("the built-in rule table resolves under default settings"),
        ),
        exchanges: ExchangeConfig::default(),
        diagnosis_rules: Arc::new(pcap_infrastructure::diagnosis::BuiltinHypothesisRules),
        diagnosis_policy: Arc::new(
            pcap_infrastructure::diagnosis::WeightedScoringPolicy::with_spec_limits(),
        ),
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
        stage_width: 4,
    };
    TaskService::new(
        registry,
        Arc::new(wiring.pipeline().expect("the assembly validates")),
    )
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

/// Whether the terminal cleanup hook missed this task's workspace: the entries
/// the Memory path would have spilled under the system temporary directory
/// carry the task id in their name (PCAP-SD-013 §8.3/§12.4).
fn task_workspace_exists(task_id: &str) -> bool {
    let prefix = format!("r-tshark-task-{task_id}");
    std::fs::read_dir(std::env::temp_dir())
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
}

fn counter(snapshot: &serde_json::Value, name: &str) -> u64 {
    snapshot[name].as_u64().unwrap_or_else(|| {
        panic!("the metrics snapshot carries {name}; a renamed counter must be chased here")
    })
}

#[tokio::test]
async fn repeated_rounds_leave_the_process_exactly_as_they_found_it() {
    let dir = temp_dir("stability");
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let sample = captures.join("tcp-basic.pcap");
    let request = || FlowRequest::new(sample.display().to_string());
    let registry = Arc::new(TaskRegistry::with_limits(1, Duration::from_secs(60)));

    let mut flow_before = counter(&METRICS.snapshot(), "flow_records");
    let mut previous_delta: Option<u64> = None;
    let mut peak_reference: Option<u64> = None;
    let mut first_answer: Option<usize> = None;

    for round in 1..=3 {
        let name = format!("engine-round-{round}");
        let tasks = round_service(Arc::clone(&registry), &dir, &captures, &name, 64, None);
        let accepted = tasks
            .start_flows(request())
            .expect("the round is admitted, so the slot the previous round held is free");
        // The engine announces its own pid before it produces anything, so the
        // child whose reaping has to be proven is that round's own.
        let pid = announced_pid(&dir, &name).await;
        let report = wait_finished(&tasks, &accepted.task_id).await;
        assert_eq!(report.status, TaskStatus::Completed, "{report:?}");
        assert_reaped(pid).await;
        assert_eq!(
            registry
                .active_len()
                .expect("count the registry's active slots"),
            0,
            "round {round} finished but left a slot occupied"
        );
        // Every round answers the same question with the same answer.
        let flows = flows_of(&report)
            .expect("a completed flow task reports its analysis")
            .flows
            .len();
        match first_answer {
            None => first_answer = Some(flows),
            Some(expected) => assert_eq!(flows, expected, "round {round} changed the answer"),
        }
        assert!(
            !task_workspace_exists(&accepted.task_id),
            "round {round} left a task workspace behind"
        );
        // Equal per-round deltas are what make the peak comparison below mean
        // "identical work", not "two zero counters agreeing".
        let snapshot = METRICS.snapshot();
        let flow_total = counter(&snapshot, "flow_records");
        let delta = flow_total - flow_before;
        flow_before = flow_total;
        if let Some(expected) = previous_delta {
            assert_eq!(delta, expected, "round {round} moved a different volume");
        }
        assert!(
            delta > 0,
            "the throughput counters never moved, so this observation is vacuous"
        );
        previous_delta = Some(delta);
        let peak = counter(&snapshot, "peak_run_artifact_bytes");
        if let Some(expected) = peak_reference {
            assert_eq!(peak, expected, "the peak proxy ratcheted across rounds");
        }
        peak_reference = Some(peak);
    }

    // The cancellation path is observed the same way: a lingering engine is
    // stopped, reaped, leaves nothing behind, its slot comes back, and the
    // service still completes a round afterwards.
    let cancelled_before = counter(&METRICS.snapshot(), "cancelled_runs");
    let tasks = round_service(
        Arc::clone(&registry),
        &dir,
        &captures,
        "engine-linger",
        64,
        Some("30"),
    );
    let accepted = tasks
        .start_flows(request())
        .expect("the cancelled round is admitted");
    let pid = announced_pid(&dir, "engine-linger").await;
    assert!(alive(pid), "the engine runs before the stop is requested");
    let report = tasks
        .cancel(&accepted.task_id)
        .await
        .expect("the running task is cancelled");
    assert_eq!(report.status, TaskStatus::Cancelled, "{report:?}");
    assert_reaped(pid).await;
    assert_eq!(
        registry
            .active_len()
            .expect("count the registry's active slots"),
        0,
        "a cancelled task left a slot occupied"
    );
    assert!(
        !task_workspace_exists(&accepted.task_id),
        "the cancelled task left a workspace behind"
    );
    assert_eq!(
        counter(&METRICS.snapshot(), "cancelled_runs"),
        cancelled_before + 1,
        "the stop the process paid for is counted"
    );
    let tasks = round_service(
        Arc::clone(&registry),
        &dir,
        &captures,
        "engine-after",
        64,
        None,
    );
    let accepted = tasks
        .start_flows(request())
        .expect("the slot the cancelled task held is free for real work");
    let report = wait_finished(&tasks, &accepted.task_id).await;
    assert_eq!(report.status, TaskStatus::Completed, "{report:?}");
    assert!(!task_workspace_exists(&accepted.task_id));
    let _ = std::fs::remove_dir_all(&dir);
}
