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

use pcap_application::{
    analyse_anomalies, analyse_exchanges, analyse_transport, DetectionOutcome, DetectionRequest,
    ExchangeConfig, TransportAnalysisConfig,
};
use pcap_domain::{
    AnalysisResult, AnalysisScope, AnomalyType, ObservationWindow, PacketCount, PacketTimestamp,
    RuleId, TerminationReason, TimeBucketWidth, UdpSessionPolicy,
};
use pcap_infrastructure::{flow_registry::FlowRegistryLimits, AppConfig, RuleRegistry};
use serde_json::Value;
use std::path::PathBuf;

// The samples this target decodes are the ones `synth.rs` writes, and the
// decoder is the shared chain in `capture_reader.rs`, included once here.
#[allow(unused_imports)]
use crate::synth;
#[path = "capture_reader.rs"]
mod capture_reader;
use capture_reader::*;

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
