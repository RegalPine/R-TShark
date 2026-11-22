//! The diagnostic service: one run of the six-layer pipeline
//! (PCAP-SD-006 §3.2, PCAP-PLAN-001 A4.2, A4.4~A4.6).
//!
//! L1 builds the diagnostic context (§5.1), L2 arms the generation rules
//! (§6), L3 evaluates evidence per hypothesis (§7), L4 weighs and ranks the
//! competition through the policy port (§8, DR-020), L5 resolves fault
//! events and findings (§4.2/§4.6/§10), and L6 explains (§13). Every run
//! builds its own context so two runs never share state, and every claim it
//! forms carries evidence ids a reader can resolve (§16.1).
//!
//! R-08 is structural here: a run with anomalies but no decidable evidence
//! still produces an INDETERMINATE finding that states why — never silence.
use crate::diagnosis::evidence::evaluate;
use crate::diagnosis::{correlate, CorrelationCluster, CorrelationDimension, EvidenceVerdict};
use crate::execution::diagnosis::{DiagnosisOutcome, DiagnosticSettings};
use pcap_domain::{
    verdict_to_status, AnalysisScope, Anomaly, AnomalyType, CaptureMetadata, CategoryBasis,
    ConfidenceLevel, CorrelationMethod, DiagnosisStatus, DiagnosticContext, DiagnosticId,
    DiagnosticLimitation, DiagnosticLimitationKind, DiagnosticResult, DomainError, EventScope,
    EvidenceId, EvidenceRef, FaultDomain, FaultEvent, FaultEventDraft, FaultEventId, FaultFinding,
    FaultFindingId, FaultHypothesis, FaultSymptomType, FindingAttempt, HypothesisId,
    HypothesisRankingEntry, HypothesisStatus, HypothesisTemplate, IndeterminateReason,
    ObservationDirectionality, PacketTimestamp, PhenomenonTrigger, PrimaryHypothesis,
    Recommendation, RecommendationKind, RootCauseCategory, Severity, TemplateTrigger, Timestamp,
    ValidationStatus,
};
use pcap_infrastructure::diagnosis::{TimelineEngine, TimelineInputs};
use pcap_ports::{
    AnomalyFindingProvider, DiagnosticPolicyProvider, EvidenceDirection, EvidenceProvider,
    HypothesisCandidate, HypothesisCandidateScore, HypothesisRuleProvider,
    ProtocolExchangeProvider, ScoreTally, SessionProvider,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// What one diagnosis runs on (PCAP-SD-006 §3.1).
pub struct DiagnosticRequest {
    /// The capture the diagnosis judges.
    pub capture_id: String,
    /// The capture facts the diagnosis inherits from the read (§5.1's
    /// `capture_metadata`).
    pub capture_metadata: CaptureMetadata,
}

/// The L1~L6 pipeline (PCAP-SD-006 §3.2). The service owns no state besides
/// its diagnostic-id sequence and the ports it was assembled with: every run
/// builds its own context (§5.1) so two runs never share state.
pub struct DiagnosticService {
    finding_provider: Arc<dyn AnomalyFindingProvider>,
    evidence_provider: Arc<dyn EvidenceProvider>,
    session_provider: Option<Arc<dyn SessionProvider>>,
    exchange_provider: Option<Arc<dyn ProtocolExchangeProvider>>,
    rules: Arc<dyn HypothesisRuleProvider>,
    policy: Arc<dyn DiagnosticPolicyProvider>,
    sequence: AtomicU64,
}

impl DiagnosticService {
    /// Assembles the pipeline from the four mandatory ports. The session and
    /// exchange facts are optional context; the correlation degrades to the
    /// dimensions it can see.
    pub fn new(
        finding_provider: Arc<dyn AnomalyFindingProvider>,
        evidence_provider: Arc<dyn EvidenceProvider>,
        rules: Arc<dyn HypothesisRuleProvider>,
        policy: Arc<dyn DiagnosticPolicyProvider>,
    ) -> Self {
        Self {
            finding_provider,
            evidence_provider,
            session_provider: None,
            exchange_provider: None,
            rules,
            policy,
            sequence: AtomicU64::new(0),
        }
    }

    /// Adds the session facts (A4.2's session dimension).
    pub fn with_sessions(mut self, provider: Arc<dyn SessionProvider>) -> Self {
        self.session_provider = Some(provider);
        self
    }

    /// Adds the protocol exchange facts (A4.2's exchange dimension).
    pub fn with_exchanges(mut self, provider: Arc<dyn ProtocolExchangeProvider>) -> Self {
        self.exchange_provider = Some(provider);
        self
    }

    /// Runs L1~L6 for one capture (PCAP-SD-006 §3.2).
    ///
    /// The pipeline is a synchronous pass over a finished fact snapshot: a
    /// diagnosis judges what detection already produced, it never re-reads
    /// the capture, so there is no stream to cancel mid-flight — a caller
    /// that must stop early aborts at the task boundary (§14.2).
    pub fn run(&self, request: DiagnosticRequest) -> Result<DiagnosisOutcome, DomainError> {
        let limits = self.policy.limits();

        // ---- L1: the diagnostic context (§5.1) ----
        let sequence = self.sequence.fetch_add(1, Ordering::SeqCst);
        let diagnostic_id = DiagnosticId::new(format!("diag-{:04}", sequence + 1))?;
        let mut facts = self.finding_provider.facts();
        // The evidence layer owns the capture-quality facts (§5.1); its
        // assessment overrides the fact snapshot's default.
        facts.capture_quality = self.evidence_provider.capture_quality();
        let run_limitations = self.evidence_provider.run_limitations();

        let analysis_scope = AnalysisScope::new(request.capture_id.clone());
        let mut context = DiagnosticContext::new(
            diagnostic_id.clone(),
            request.capture_id.clone(),
            request.capture_metadata,
            analysis_scope.clone(),
        )?;
        context.detection_coverage = facts.coverage;
        context.capture_quality = facts.capture_quality.clone();
        context.anomaly_findings = facts.findings.clone();
        let sessions = self
            .session_provider
            .as_ref()
            .map(|provider| provider.sessions())
            .unwrap_or_default();
        context.transport_sessions = sessions
            .iter()
            .map(|observed| observed.key.clone())
            .collect();
        let (dns_exchanges, tls_exchanges, http_exchanges) =
            self.exchange_provider.as_ref().map_or_else(
                || (Vec::new(), Vec::new(), Vec::new()),
                |provider| {
                    (
                        provider.dns_exchanges(),
                        provider.tls_exchanges(),
                        provider.http_exchanges(),
                    )
                },
            );
        context.protocol_exchanges = {
            let mut ids: Vec<pcap_domain::ExchangeId> = Vec::new();
            for exchange in &dns_exchanges {
                ids.push(exchange.exchange_id);
            }
            for exchange in &tls_exchanges {
                ids.push(exchange.exchange_id);
            }
            for exchange in &http_exchanges {
                ids.push(exchange.exchange_id);
            }
            ids.sort();
            ids.dedup();
            ids
        };

        // ---- L2: hypothesis generation (§6) ----
        let mut candidates = self.rules.candidates(&facts);
        // 上限截断必须被陈述，不得静默（§16.2）。
        let truncated_candidates = candidates.len().saturating_sub(limits.max_hypotheses);
        candidates.truncate(limits.max_hypotheses);
        let mut hypotheses = Vec::with_capacity(candidates.len());
        for (index, candidate) in candidates.iter().enumerate() {
            let id = HypothesisId::new(format!("hyp-{:03}", index + 1))?;
            let mut hypothesis = FaultHypothesis::from_template(
                candidate.template,
                id,
                diagnostic_id.clone(),
                Timestamp::unknown(),
            );
            hypothesis.transition_to(HypothesisStatus::Evaluating)?;
            hypotheses.push(hypothesis);
        }

        // ---- L3: evidence evaluation (§7) ----
        let citations: BTreeMap<EvidenceId, EvidenceRef> =
            self.evidence_provider.citations().into_iter().collect();
        let mut verdicts = Vec::with_capacity(hypotheses.len());
        for (hypothesis, candidate) in hypotheses.iter().zip(candidates.iter()) {
            verdicts.push(evaluate(
                &hypothesis.id,
                candidate,
                &facts,
                &citations,
                limits,
            ));
        }

        // ---- L4: competition — the policy weighs and orders (§8, DR-020) ----
        let mut scores = Vec::with_capacity(verdicts.len());
        for (verdict, candidate) in verdicts.iter().zip(candidates.iter()) {
            let ScoreTally { support, counter } = self.policy.tally(&verdict.contributions);
            scores.push(HypothesisCandidateScore {
                hypothesis_id: verdict.hypothesis_id.clone(),
                support_score: support,
                counter_score: counter,
                net_score: support - counter,
                direct_evidence_count: verdict.direct_evidence_count,
                counter_evidence_count: verdict.counter_evidence_count,
                evidence_completeness: verdict.completeness,
                unresolved_questions: verdict.unresolved_questions,
                covered_anomalies: candidate.anomalies.len(),
                observed_anomalies: facts.anomalies.len(),
            });
        }
        let ranking = self.policy.rank(scores);

        // 主假设选拔（§10.2 的阈值）：只有第一名、且证据支持它、且把握达
        // 到中档的假设才被选拔；其余并列候选保留原状态（§8.4）。
        let selected_id = ranking.first().and_then(|entry| {
            verdicts
                .iter()
                .find(|verdict| verdict.hypothesis_id == entry.hypothesis_id)
                .filter(|verdict| {
                    verdict.status == ValidationStatus::Supported
                        && matches!(
                            verdict.confidence,
                            ConfidenceLevel::Medium | ConfidenceLevel::High
                        )
                })
                .map(|verdict| verdict.hypothesis_id.clone())
        });
        for hypothesis in &mut hypotheses {
            let Some(verdict) = verdicts
                .iter()
                .find(|verdict| verdict.hypothesis_id == hypothesis.id)
            else {
                continue;
            };
            hypothesis.transition_to(verdict_to_status(verdict.status))?;
            hypothesis.supporting_evidence = verdict
                .contributions
                .iter()
                .filter(|contribution| contribution.direction == EvidenceDirection::Support)
                .map(|contribution| contribution.evidence_id.clone())
                .collect();
            hypothesis.contradicting_evidence = verdict
                .contributions
                .iter()
                .filter(|contribution| contribution.direction == EvidenceDirection::Counter)
                .map(|contribution| contribution.evidence_id.clone())
                .collect();
            hypothesis.missing_evidence = verdict.missing_evidence.clone();
            hypothesis.confidence = verdict.confidence;
            if selected_id.as_ref() == Some(&hypothesis.id) {
                hypothesis.transition_to(HypothesisStatus::Selected)?;
            }
        }

        // ---- L5: fault determination (§4.2/§4.6/§10) ----
        let clusters = correlate(&facts.anomalies, &facts.relations, &sessions);
        let fault_events = fault_events(&request.capture_id, &clusters, &facts.anomalies)?;
        for (hypothesis, candidate) in hypotheses.iter_mut().zip(candidates.iter()) {
            hypothesis.event_id = fault_events
                .iter()
                .find(|event| {
                    candidate
                        .anomalies
                        .iter()
                        .any(|id| event.anomalies.contains(id))
                })
                .map(|event| event.fault_event_id.clone());
        }
        let findings = form_findings(
            &diagnostic_id,
            &hypotheses,
            &candidates,
            &verdicts,
            selected_id.as_ref(),
            &facts.anomalies,
            facts.capture_quality.as_ref(),
        )?;

        // ---- L6: the explanation (§13) ----
        let limitations = structured_limitations(facts.capture_quality.as_ref())?;
        let partial = facts.coverage.rules_insufficient > 0 || truncated_candidates > 0;
        let status =
            DiagnosticResult::decide_status(&findings, facts.observed_anything(), partial, false);
        let mut result = DiagnosticResult::new(diagnostic_id.clone(), analysis_scope);
        result.overall_status = status;
        result.primary_finding = findings.first().cloned();
        result.fault_findings = findings.clone();
        result.hypotheses = hypotheses.clone();
        result.hypothesis_ranking = ranking
            .iter()
            .enumerate()
            .map(|(index, entry)| HypothesisRankingEntry {
                hypothesis_id: entry.hypothesis_id.clone(),
                rank: index + 1,
                net_score: entry.net_score,
                selected: selected_id.as_ref() == Some(&entry.hypothesis_id),
            })
            .collect();
        result.supporting_evidence = collect_evidence(&verdicts, EvidenceDirection::Support);
        result.counter_evidence = collect_evidence(&verdicts, EvidenceDirection::Counter);
        result.diagnostic_limitations = limitations.clone();
        result.detection_coverage = facts.coverage;

        let mut summary = explain(
            &diagnostic_id,
            &request.capture_id,
            status,
            &hypotheses,
            &verdicts,
            &findings,
            &clusters,
        );
        if truncated_candidates > 0 {
            summary.push_str(&format!(
                "候选假设超过上限 {}，{} 条未生成；",
                limits.max_hypotheses, truncated_candidates
            ));
        }
        for line in &run_limitations {
            summary.push_str(line);
            summary.push(' ');
        }

        // ---- 时间线（A4.7，DR-020）：聚合快照可得的五个事件源，按四键
        // 排序，只排序不推断因果（§5.2）。快照不携带原始报文流（§3.2：诊
        // 断不重读捕获），报文源留空——其余五源构成时间线，质量评级如实反
        // 映这一边界；超过上限的事件被截断并计数，不静默。
        let evidence_index: Vec<(EvidenceId, EvidenceRef)> = citations
            .iter()
            .map(|(id, reference)| (id.clone(), reference.clone()))
            .collect();
        let timeline_refs = TimelineEngine::from_limits(limits)
            .build(
                diagnostic_id.as_str(),
                TimelineInputs {
                    capture_id: &request.capture_id,
                    packets: &[],
                    sessions: &sessions,
                    dns_exchanges: &dns_exchanges,
                    tls_exchanges: &tls_exchanges,
                    http_exchanges: &http_exchanges,
                    anomalies: &facts.anomalies,
                    fault_events: &fault_events,
                    findings: &findings,
                    evidence_index: &evidence_index,
                },
            )?
            .timeline
            .events
            .iter()
            .map(|event| event.event_id.clone())
            .collect();

        Ok(DiagnosisOutcome {
            result,
            context,
            clusters,
            hypotheses,
            verdicts,
            fault_events,
            findings,
            timeline_refs,
            limitations,
            citations: citations.into_iter().collect(),
            summary,
            settings: DiagnosticSettings {
                rule_provider_version: self.rules.provider_version().to_owned(),
                policy_version: self.policy.policy_version().to_owned(),
                limits,
            },
        })
    }
}

/// The union of one direction's evidence ids across every verdict, first
/// appearance first (§13.1's supporting/counter evidence lists).
fn collect_evidence(verdicts: &[EvidenceVerdict], direction: EvidenceDirection) -> Vec<EvidenceId> {
    let mut ids = Vec::new();
    for verdict in verdicts {
        for contribution in &verdict.contributions {
            if contribution.direction == direction && !ids.contains(&contribution.evidence_id) {
                ids.push(contribution.evidence_id.clone());
            }
        }
    }
    ids
}

/// L5 的故障事件（§4.2）：每个同时握有异常与证据引用的簇一个事件。一个没
/// 有引用支撑的事件是构造器会拒绝的伪事实；没有成员的簇本就不会存在。
fn fault_events(
    capture_id: &str,
    clusters: &[CorrelationCluster],
    anomalies: &[Anomaly],
) -> Result<Vec<FaultEvent>, DomainError> {
    let mut events = Vec::new();
    for (number, cluster) in clusters.iter().enumerate() {
        let members: Vec<&Anomaly> = cluster
            .anomalies
            .iter()
            .filter_map(|id| anomalies.iter().find(|anomaly| &anomaly.anomaly_id == id))
            .collect();
        if members.is_empty() || cluster.evidence.is_empty() {
            // 无成员的簇无事件；无证据引用的事件构造不出来（§4.2 构造校
            // 验），这样的簇保持为纯关联输出。
            continue;
        }
        // 时间窗：成员观察时间的并集；无观察时间的成员不拉低窗口。
        let stamps: Vec<PacketTimestamp> = members
            .iter()
            .filter_map(|member| member.first_observed_at)
            .chain(members.iter().filter_map(|member| member.last_observed_at))
            .collect();
        let first = stamps.iter().min().map(|stamp| to_timestamp(*stamp));
        let last = stamps.iter().max().map(|stamp| to_timestamp(*stamp));
        // 最重成员的现象代表整个事件；并列时取检测顺序的第一个。
        let severity = members
            .iter()
            .map(|member| member.severity)
            .max()
            .unwrap_or(Severity::Info);
        let heaviest = members
            .iter()
            .find(|member| member.severity == severity)
            .expect("severity comes from the members");
        let event_scope = match cluster.dimension {
            Some(CorrelationDimension::Session) => EventScope::TransportSession,
            Some(CorrelationDimension::Exchange) => EventScope::ProtocolExchange,
            Some(CorrelationDimension::Flow) => EventScope::Flow,
            _ if !cluster.flows.is_empty() => EventScope::Flow,
            _ => EventScope::Capture,
        };
        let draft = FaultEventDraft {
            capture_id: capture_id.to_owned(),
            title: format!(
                "{}（{}）",
                heaviest.anomaly_type.as_str(),
                cluster.cluster_id
            ),
            symptom_type: symptom_of(heaviest.anomaly_type),
            event_scope,
            first_observed_at: first.unwrap_or_else(Timestamp::unknown),
            last_observed_at: last.unwrap_or_else(Timestamp::unknown),
            affected_flows: cluster.flows.clone(),
            anomalies: cluster.anomalies.clone(),
            timeline_events: Vec::new(),
            evidence_refs: cluster.evidence.clone(),
            correlation_method: cluster
                .method
                .unwrap_or(CorrelationMethod::SameTargetAndPattern),
            correlation_confidence: cluster.confidence,
        };
        events.push(FaultEvent::new(
            FaultEventId::new(format!("fe-{:03}", number + 1))?,
            draft,
        )?);
    }
    Ok(events)
}

/// The packet clock to the domain clock: micros at the precision the packet
/// layer kept, never finer (§8.6). Floor-convention timestamps convert
/// exactly, because the nanosecond half is always non-negative.
const fn to_timestamp(stamp: PacketTimestamp) -> Timestamp {
    Timestamp::micros(stamp.seconds * 1_000_000 + stamp.nanoseconds as i64 / 1_000)
}

/// The symptom an anomaly type reads as (§4.2's symptom vocabulary). A
/// capture-quality observation is not a communication fault; it degrades
/// what could be observed, so it reads as CONN_DEGRADATION with the
/// explanation saying exactly that.
const fn symptom_of(anomaly_type: AnomalyType) -> FaultSymptomType {
    match anomaly_type {
        AnomalyType::TcpHandshakeIncomplete => FaultSymptomType::ConnFailure,
        AnomalyType::TcpReset => FaultSymptomType::ConnReset,
        AnomalyType::HttpRequestTimeout => FaultSymptomType::RequestTimeout,
        AnomalyType::HttpResponseIncomplete | AnomalyType::HttpUnmatchedResponse => {
            FaultSymptomType::ResponseTimeout
        }
        AnomalyType::DnsTimeout
        | AnomalyType::DnsNxDomain
        | AnomalyType::DnsServFail
        | AnomalyType::DnsRefused
        | AnomalyType::DnsRetry
        | AnomalyType::DnsUnmatchedResponse => FaultSymptomType::DnsFailure,
        AnomalyType::TlsHandshakeIncomplete
        | AnomalyType::TlsHandshakeTimeout
        | AnomalyType::TlsAlert
        | AnomalyType::TlsNegotiationFailure => FaultSymptomType::TlsFailure,
        AnomalyType::HttpClientError | AnomalyType::HttpServerError => {
            FaultSymptomType::HttpFailure
        }
        AnomalyType::HttpSlowResponse
        | AnomalyType::HighRtt
        | AnomalyType::DnsSlowResponse
        | AnomalyType::LongIdleInterval => FaultSymptomType::HighLatency,
        AnomalyType::LowThroughput => FaultSymptomType::LowThroughput,
        AnomalyType::TcpRetransmission
        | AnomalyType::TcpFastRetransmission
        | AnomalyType::TcpDuplicateAck
        | AnomalyType::TcpOutOfOrder
        | AnomalyType::TcpZeroWindow
        | AnomalyType::TcpWindowFull
        | AnomalyType::HighRetransmissionRate
        | AnomalyType::CaptureIncomplete
        | AnomalyType::ProtocolMalformed
        | AnomalyType::ObservationAmbiguous => FaultSymptomType::ConnectionDegradation,
    }
}

/// L5 的结论形成（§10）：只有被选拔的假设值得一次结论尝试——竞争第二名
/// 的支持证据再真，也已被更强的第一名压制，同样强度的宣布会误导；其余假
/// 设的生命周期状态由假设表与裁决表承载。R-08：一条结论都没有时仍要一条
/// INDETERMINATE（有异常却评不出来，必须说出为什么）。
fn form_findings(
    diagnostic_id: &DiagnosticId,
    hypotheses: &[FaultHypothesis],
    candidates: &[HypothesisCandidate],
    verdicts: &[EvidenceVerdict],
    selected_id: Option<&HypothesisId>,
    anomalies: &[Anomaly],
    capture_quality: Option<&pcap_domain::CaptureQualityAssessment>,
) -> Result<Vec<FaultFinding>, DomainError> {
    let Some(selected_id) = selected_id else {
        return indeterminate_fallback(diagnostic_id, anomalies, capture_quality);
    };
    let Some(index) = hypotheses
        .iter()
        .position(|hypothesis| &hypothesis.id == selected_id)
    else {
        return indeterminate_fallback(diagnostic_id, anomalies, capture_quality);
    };
    let hypothesis = &hypotheses[index];
    let candidate = &candidates[index];
    let verdict = &verdicts[index];

    let members: Vec<&Anomaly> = candidate
        .anomalies
        .iter()
        .filter_map(|id| anomalies.iter().find(|anomaly| &anomaly.anomaly_id == id))
        .collect();
    let severity = members
        .iter()
        .map(|member| member.severity)
        .max()
        .unwrap_or(Severity::Info);
    let symptom = members
        .iter()
        .map(|member| member.anomaly_type.as_str())
        .collect::<Vec<_>>()
        .join("、");
    let supporting: Vec<EvidenceId> = verdict
        .contributions
        .iter()
        .filter(|contribution| contribution.direction == EvidenceDirection::Support)
        .map(|contribution| contribution.evidence_id.clone())
        .collect();
    let contradicting: Vec<EvidenceId> = verdict
        .contributions
        .iter()
        .filter(|contribution| contribution.direction == EvidenceDirection::Counter)
        .map(|contribution| contribution.evidence_id.clone())
        .collect();
    let recommendations = recommendations_of(candidate.template, &supporting);
    let category_basis = match phenomenon_of(candidate.template.trigger) {
        Some(trigger) => CategoryBasis::PhenomenonOnly(trigger),
        None => CategoryBasis::NotDeterminable,
    };
    let attempt = FindingAttempt {
        diagnostic_id: diagnostic_id.clone(),
        fault_event_id: hypothesis.event_id.clone(),
        primary_hypothesis: Some(PrimaryHypothesis {
            id: hypothesis.id.clone(),
            status: hypothesis.status,
            confidence: verdict.confidence,
        }),
        alternative_hypotheses: hypotheses
            .iter()
            .filter(|other| other.id != hypothesis.id)
            .map(|other| other.id.clone())
            .collect(),
        title: hypothesis.title.clone(),
        symptom: format!("观察到 {symptom}"),
        conclusion: conclusion_of(hypothesis, verdict),
        fault_domain: hypothesis.fault_domain,
        root_cause_category: RootCauseCategory::Unknown,
        // MVP 的根因立场：只报告现象。五类禁止直接推断由 try_form 的构造
        // 期校验承载（REQ-006 §3.1.3）：即使证据链真实存在，链支持的是
        // 假设，不是根因类别的命名。
        category_basis,
        severity,
        evidence_completeness: verdict.completeness,
        supporting_evidence: supporting,
        contradicting_evidence: contradicting,
        limitations: Vec::new(),
        recommendations,
        direct_evidence_observed: verdict.direct_evidence_count > 0,
        independent_supporting_observations: verdict.direct_evidence_count,
        // 评估已完整跑过一遍：有反证称量过，无反证也查过（§10.1 条件 3）。
        critical_counter_evidence_evaluated: true,
        scope_declared: true,
        unresolved_conflicts: verdict.unresolved_questions,
        within_observation_range: true,
        indeterminate_reason: indeterminate_reason(verdict, capture_quality),
    };
    Ok(vec![FaultFinding::try_form(
        FaultFindingId::new("ff-001".to_owned())?,
        attempt,
    )?])
}

/// R-08 的强制路径：有异常观察、却没有可选拔的假设——交出一条
/// INDETERMINATE，说明证据边界，而不是沉默（§10.3）。什么都没观察到不是
/// INDETERMINATE，是诚实的 NO_ANOMALY_OBSERVED（§13.2）。
fn indeterminate_fallback(
    diagnostic_id: &DiagnosticId,
    anomalies: &[Anomaly],
    capture_quality: Option<&pcap_domain::CaptureQualityAssessment>,
) -> Result<Vec<FaultFinding>, DomainError> {
    if anomalies.is_empty() {
        return Ok(Vec::new());
    }
    let severity = anomalies
        .iter()
        .map(|anomaly| anomaly.severity)
        .max()
        .unwrap_or(Severity::Info);
    let symptom = anomalies
        .iter()
        .map(|anomaly| anomaly.anomaly_type.as_str())
        .collect::<Vec<_>>()
        .join("、");
    let mut attempt = FindingAttempt::bare(
        diagnostic_id.clone(),
        "观察到异常，但证据不足以形成定位结论",
    );
    attempt.symptom = format!("观察到 {symptom}");
    attempt.conclusion =
        "当前证据无法区分候选假设或无法评量候选假设，结论降级为 INDETERMINATE（PCAP-SD-006 §10.3）"
            .to_owned();
    attempt.severity = severity;
    attempt.indeterminate_reason = match capture_quality {
        Some(quality) if quality.truncated_packets > 0 => IndeterminateReason::TruncatedPackets,
        Some(quality) if quality.directionality == ObservationDirectionality::Unidirectional => {
            IndeterminateReason::UnidirectionalCapture
        }
        // 与 indeterminate_reason 的边界优先级保持一致（§12.1-8）。
        Some(quality) if quality.mid_capture_start == Some(true) => {
            IndeterminateReason::CaptureStartedAfterFault
        }
        _ => IndeterminateReason::HypothesesIndistinguishable,
    };
    Ok(vec![FaultFinding::try_form(
        FaultFindingId::new("ff-001".to_owned())?,
        attempt,
    )?])
}

/// L6 的建议（SD-007 §8.10）：模板把问题落在哪个域，验证就指向那个域的
/// 方向。建议挂着支持证据，验证动作才可回溯（§16.1）；没有支持证据就不
/// 产建议——空建议比编造的建议诚实。
fn recommendations_of(
    template: &HypothesisTemplate,
    supporting: &[EvidenceId],
) -> Vec<Recommendation> {
    if supporting.is_empty() {
        return Vec::new();
    }
    let kind = match template.fault_domain {
        FaultDomain::Client | FaultDomain::Server => RecommendationKind::VerifyEndpoint,
        FaultDomain::NetworkPath => RecommendationKind::VerifyNetworkPath,
        FaultDomain::Dns => RecommendationKind::VerifyDns,
        FaultDomain::TlsSecurity => RecommendationKind::VerifyTlsConfiguration,
        FaultDomain::Application => RecommendationKind::VerifyApplication,
        FaultDomain::CaptureQuality => RecommendationKind::ImproveCapture,
        FaultDomain::Unknown => RecommendationKind::FurtherInvestigation,
    };
    Recommendation::new(kind, verification_of(kind), supporting.to_vec())
        .into_iter()
        .collect()
}

/// 建议的动作描述：说验证什么，不宣称修复什么。
const fn verification_of(kind: RecommendationKind) -> &'static str {
    match kind {
        RecommendationKind::FurtherInvestigation => "扩大观测窗口或补充采集后继续排查",
        RecommendationKind::VerifyEndpoint => "在两端核对会话状态与监听情况，验证端点行为",
        RecommendationKind::VerifyNetworkPath => "沿捕获覆盖的路径核对中间设备与链路状态",
        RecommendationKind::VerifyDns => "核对解析链路（缓存、权威、递归）的应答行为",
        RecommendationKind::VerifyTlsConfiguration => "核对证书与协议配置，验证握手参数",
        RecommendationKind::VerifyApplication => "在服务端核对应用日志与请求处理结果",
        RecommendationKind::ImproveCapture => "改用双向完整采集，重试以补齐证据",
    }
}

/// L6 的结论句（§3.2 L6）：说证据说了什么、没说什么。中文，因为这是给
/// 使用者的解释，不是给机器的字段。
fn conclusion_of(hypothesis: &FaultHypothesis, verdict: &EvidenceVerdict) -> String {
    format!(
        "假设「{}」在竞争中胜出：支持证据 {} 项、反证 {} 项。证据支持的是假设，不命名根因类别；单凭捕获内的观察推断根因超出所能证明的范围",
        hypothesis.title,
        verdict.direct_evidence_count,
        verdict.counter_evidence_count
    )
}

/// The reason an undecidable attempt states (§10.3): every reason names an
/// evidence boundary. The MVP reads the boundary off the capture facts —
/// truncated packets first, a one-way capture second, a capture that began
/// inside running conversations third, competing evidence fourth, and a
/// too-short window when nothing else explains it.
fn indeterminate_reason(
    verdict: &EvidenceVerdict,
    capture_quality: Option<&pcap_domain::CaptureQualityAssessment>,
) -> IndeterminateReason {
    if let Some(quality) = capture_quality {
        if quality.truncated_packets > 0 {
            return IndeterminateReason::TruncatedPackets;
        }
        if quality.directionality == ObservationDirectionality::Unidirectional {
            return IndeterminateReason::UnidirectionalCapture;
        }
        // REQ-006 §12.1-8: a capture that starts mid-session never saw the
        // setup the conclusion would have to rest on, so the boundary the
        // fault may sit behind is stated, not hidden.
        if quality.mid_capture_start == Some(true) {
            return IndeterminateReason::CaptureStartedAfterFault;
        }
    }
    if verdict.status == ValidationStatus::Inconclusive {
        return IndeterminateReason::HypothesesIndistinguishable;
    }
    IndeterminateReason::ObservationWindowTooShort
}

/// 把一个模板触发器读成五现象之一（REQ-006 §3.1.3 的五条禁止推断挂在这
/// 五个现象上）。触发器与现象不是一一对应：不属于五现象的触发器返回
/// `None`，结论的类别基座按 NOT_DETERMINABLE 记录——比硬套一个不贴切的
/// 现象诚实。
const fn phenomenon_of(trigger: TemplateTrigger) -> Option<PhenomenonTrigger> {
    match trigger {
        TemplateTrigger::SynRetransmissionWithoutSynAck => {
            Some(PhenomenonTrigger::ResponseNotObserved)
        }
        TemplateTrigger::MultipleDataRetransmissions => Some(PhenomenonTrigger::TcpRetransmission),
        TemplateTrigger::PersistentZeroWindow => None,
        TemplateTrigger::ResetAfterEstablished => Some(PhenomenonTrigger::TcpReset),
        TemplateTrigger::DnsRequestWithoutResponse => Some(PhenomenonTrigger::ResponseNotObserved),
        TemplateTrigger::DnsServfail => None,
        TemplateTrigger::TlsHandshakeIncomplete => None,
        TemplateTrigger::HttpRequestWithoutResponse => Some(PhenomenonTrigger::ResponseNotObserved),
        TemplateTrigger::HttpServerError => Some(PhenomenonTrigger::HttpServerError),
        TemplateTrigger::OneWayCapture => None,
    }
}

/// The structured limitations a diagnosis states about itself (§9.3): a
/// truncated capture limits what any conclusion can rest on, a one-way
/// capture limits every response-side claim, and a capture that began inside
/// running conversations leaves their setup unknowable. All are stated,
/// never silent. The evidence layer's free-text limitations travel in the
/// summary; they have no kind to carry.
fn structured_limitations(
    capture_quality: Option<&pcap_domain::CaptureQualityAssessment>,
) -> Result<Vec<DiagnosticLimitation>, DomainError> {
    let mut limitations = Vec::new();
    if let Some(quality) = capture_quality {
        if quality.truncated_packets > 0 {
            limitations.push(DiagnosticLimitation::new(
                DiagnosticLimitationKind::PacketTruncation,
                format!(
                    "{} 个报文在存储时短于线上的长度，内容级判断受此限制",
                    quality.truncated_packets
                ),
            )?);
        }
        if quality.directionality == ObservationDirectionality::Unidirectional {
            limitations.push(DiagnosticLimitation::new(
                DiagnosticLimitationKind::UnidirectionalOnly,
                "捕获只保留单向流量，响应侧的判断以观察边界为准",
            )?);
        }
        if quality.mid_capture_start == Some(true) {
            limitations.push(DiagnosticLimitation::new(
                DiagnosticLimitationKind::CaptureStartedMidway,
                "抓包从会话中途开始，其建立阶段不在捕获内，涉及会话建立的判断以观察起点为准",
            )?);
        }
    }
    Ok(limitations)
}

/// L6 的总说明（§13）：先说状态，再说有多少假设、多少结论、多少簇；首要
/// 结论单列一句。运行侧限制由调用处追加。
fn explain(
    diagnostic_id: &DiagnosticId,
    capture_id: &str,
    status: DiagnosisStatus,
    hypotheses: &[FaultHypothesis],
    verdicts: &[EvidenceVerdict],
    findings: &[FaultFinding],
    clusters: &[CorrelationCluster],
) -> String {
    let supported = verdicts
        .iter()
        .filter(|verdict| verdict.status == ValidationStatus::Supported)
        .count();
    let mut summary = format!(
        "诊断 {} 针对抓包 {} 完成：总体状态 {}；形成 {} 条假设（{} 条获证据支持）、{} 条结论、{} 个关联簇。",
        diagnostic_id,
        capture_id,
        status.as_str(),
        hypotheses.len(),
        supported,
        findings.len(),
        clusters.len(),
    );
    if let Some(primary) = findings.first() {
        summary.push_str(&format!(
            "首要结论：{}（{}）。",
            primary.title,
            primary.finding_type.as_str()
        ));
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyEntityReference, Completeness, Confidence, DiagnosticCoverage, TerminationReason,
    };
    use pcap_ports::{DiagnosticLimits, HypothesisFacts};

    /// Hands the fixed anomaly facts over, as a detection run would.
    struct FixedFindings {
        anomalies: Vec<Anomaly>,
    }

    impl AnomalyFindingProvider for FixedFindings {
        fn findings(&self) -> Vec<pcap_domain::AnomalyFinding> {
            Vec::new()
        }
        fn anomalies(&self) -> Vec<Anomaly> {
            self.anomalies.clone()
        }
        fn relations(&self) -> Vec<pcap_domain::AnomalyRelation> {
            Vec::new()
        }
        fn detection_coverage(&self) -> DiagnosticCoverage {
            DiagnosticCoverage::default()
        }
    }

    /// Hands the fixed evidence facts over.
    struct FixedEvidence {
        quality: Option<pcap_domain::CaptureQualityAssessment>,
    }

    impl EvidenceProvider for FixedEvidence {
        fn citations(&self) -> Vec<(EvidenceId, EvidenceRef)> {
            self.quality.as_ref().map_or_else(
                || {
                    vec![(
                        EvidenceId::new("evd-00001").expect("valid id"),
                        EvidenceRef::new("a.pcap", 7).expect("citable"),
                    )]
                },
                |_| Vec::new(),
            )
        }
        fn capture_quality(&self) -> Option<pcap_domain::CaptureQualityAssessment> {
            self.quality.clone()
        }
        fn run_limitations(&self) -> Vec<String> {
            Vec::new()
        }
    }

    /// Weights by the base table only and keeps the input order — enough of
    /// a policy for the pipeline's own tests.
    struct FixedPolicy {
        limits: DiagnosticLimits,
    }

    impl DiagnosticPolicyProvider for FixedPolicy {
        fn policy_version(&self) -> &str {
            "fixed-policy/1.0.0"
        }
        fn limits(&self) -> DiagnosticLimits {
            self.limits
        }
        fn tally(&self, contributions: &[pcap_ports::EvidenceContribution]) -> ScoreTally {
            let mut tally = ScoreTally {
                support: 0,
                counter: 0,
            };
            for contribution in contributions {
                match contribution.direction {
                    EvidenceDirection::Support => tally.support += contribution.base_weight(),
                    EvidenceDirection::Counter => tally.counter += contribution.base_weight(),
                    EvidenceDirection::Neutral => {}
                }
            }
            tally
        }
        fn rank(&self, candidates: Vec<HypothesisCandidateScore>) -> Vec<HypothesisCandidateScore> {
            candidates
        }
    }

    fn anomaly(number: u64, anomaly_type: AnomalyType, evidence: &[&str]) -> Anomaly {
        let mut anomaly = Anomaly::new(
            pcap_domain::AnomalyId::new(number).expect("valid id"),
            anomaly_type,
            Severity::High,
            Confidence::new(0.6, Vec::new()),
            Some(PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        );
        for id in evidence {
            anomaly
                .evidence
                .push(EvidenceId::new(*id).expect("valid id"));
        }
        anomaly
    }

    fn metadata() -> CaptureMetadata {
        CaptureMetadata {
            records_total: 10,
            records_failed: 0,
            completeness: Completeness::Complete,
            termination_reason: TerminationReason::Exhausted,
        }
    }

    fn spec_limits() -> DiagnosticLimits {
        DiagnosticLimits::spec()
    }

    /// Arms every template whose trigger types match — the application-side
    /// stand-in for the built-in rules infrastructure provides.
    struct TestRules;

    impl HypothesisRuleProvider for TestRules {
        fn provider_version(&self) -> &str {
            "test-rules/1.0.0"
        }
        fn candidates(&self, facts: &HypothesisFacts) -> Vec<HypothesisCandidate> {
            // 与 infrastructure 内置规则同一份 trigger 映射的简化版，只
            // 覆盖这些测试用到的两个触发器。
            let mut candidates = Vec::new();
            for template in pcap_domain::HypothesisTemplate::ALL {
                let anomalies: Vec<pcap_domain::AnomalyId> = facts
                    .anomalies
                    .iter()
                    .filter(|anomaly| match template.trigger {
                        pcap_domain::TemplateTrigger::MultipleDataRetransmissions => matches!(
                            anomaly.anomaly_type,
                            AnomalyType::TcpRetransmission | AnomalyType::TcpFastRetransmission
                        ),
                        pcap_domain::TemplateTrigger::ResetAfterEstablished => {
                            anomaly.anomaly_type == AnomalyType::TcpReset
                        }
                        _ => false,
                    })
                    .map(|anomaly| anomaly.anomaly_id)
                    .collect();
                if !anomalies.is_empty() {
                    candidates.push(HypothesisCandidate {
                        template,
                        anomalies,
                    });
                }
            }
            candidates
        }
    }

    fn service(
        anomalies: Vec<Anomaly>,
        quality: Option<pcap_domain::CaptureQualityAssessment>,
        limits: DiagnosticLimits,
    ) -> DiagnosticService {
        DiagnosticService::new(
            Arc::new(FixedFindings { anomalies }),
            Arc::new(FixedEvidence { quality }),
            Arc::new(TestRules),
            Arc::new(FixedPolicy { limits }),
        )
    }

    fn request() -> DiagnosticRequest {
        DiagnosticRequest {
            capture_id: "a.pcap".into(),
            capture_metadata: metadata(),
        }
    }

    #[test]
    fn a_supported_candidate_is_selected_and_confirms() {
        // The evidence index issued evd-00001 for frame 7; the anomaly cites
        // it. The anomaly entity is a capture, so the template's
        // flow-observation requirement stays unmet — completeness PARTIAL.
        let run = service(
            vec![anomaly(1, AnomalyType::TcpRetransmission, &["evd-00001"])],
            None,
            spec_limits(),
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        assert_eq!(
            outcome.result.overall_status,
            DiagnosisStatus::FaultIdentified
        );
        let finding = &outcome.findings[0];
        assert_eq!(
            finding.finding_type,
            pcap_domain::FindingType::StronglySupported,
            "flow 观察缺失使完整性停在 PARTIAL，不足以 CONFIRMED"
        );
        assert_eq!(finding.confidence_level, ConfidenceLevel::High);
        assert_eq!(
            outcome.hypotheses[0].status,
            HypothesisStatus::Selected,
            "第一名且 Supported 且把握高档，被选拔"
        );
        assert!(outcome.result.hypothesis_ranking[0].selected);
        assert_eq!(outcome.clusters.len(), 1);
        assert_eq!(outcome.fault_events.len(), 1);
        assert_eq!(
            outcome.fault_events[0].symptom_type,
            FaultSymptomType::ConnectionDegradation
        );
        assert_eq!(
            outcome.hypotheses[0].event_id,
            Some(outcome.fault_events[0].fault_event_id.clone()),
            "被选拔的假设关联到它触发的簇解析出的事件"
        );
    }

    #[test]
    fn every_claim_resolves_through_the_citation_index() {
        let run = service(
            vec![anomaly(1, AnomalyType::TcpRetransmission, &["evd-00001"])],
            None,
            spec_limits(),
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        for finding in &outcome.findings {
            for id in finding
                .supporting_evidence
                .iter()
                .chain(&finding.contradicting_evidence)
            {
                assert!(
                    outcome.citations.iter().any(|(cited, _)| cited == id),
                    "结论引用 {} 必须可回溯（§16.1）",
                    id
                );
            }
        }
        assert!(outcome.citations.iter().any(|(id, reference)| *id
            == EvidenceId::new("evd-00001").expect("valid id")
            && reference.capture_id() == "a.pcap"));
    }

    #[test]
    fn anomalies_without_decidable_evidence_stay_indeterminate() {
        // R-08: the rules arm a hypothesis, the evidence says nothing about
        // it — the run must state INDETERMINATE, never silence.
        let run = service(
            vec![anomaly(1, AnomalyType::TcpRetransmission, &[])],
            None,
            spec_limits(),
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        assert_eq!(
            outcome.result.overall_status,
            DiagnosisStatus::Indeterminate
        );
        let finding = &outcome.findings[0];
        assert_eq!(
            finding.finding_type,
            pcap_domain::FindingType::Indeterminate
        );
        assert_eq!(
            finding.indeterminate_reason,
            Some(IndeterminateReason::HypothesesIndistinguishable)
        );
        assert_eq!(
            finding.confidence_level,
            ConfidenceLevel::Unassessable,
            "INDETERMINATE 不带置信档（§10.3）"
        );
        assert_eq!(outcome.hypotheses[0].status, HypothesisStatus::Inconclusive);
        assert!(outcome.summary.contains("INDETERMINATE"));
    }

    #[test]
    fn the_timeline_orders_what_the_run_saw_into_citable_event_ids() {
        // A4.7 接线：诊断运行聚合快照可得的五个事件源（anomalies、fault
        // events、findings；快照无报文流，报文源为空），产出的 event id 进
        // outcome 的 timeline_refs，供报告与 DTO 引用（§15.1）。
        let run = service(
            vec![anomaly(1, AnomalyType::TcpReset, &["evd-00001"])],
            None,
            spec_limits(),
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        assert!(
            !outcome.timeline_refs.is_empty(),
            "the events the run saw are ordered into the timeline"
        );
        for id in &outcome.timeline_refs {
            assert!(
                id.as_str().starts_with("evt-"),
                "event ids stay traceable: {id}"
            );
        }
    }

    #[test]
    fn a_capture_with_no_anomalies_reports_no_anomaly_observed() {
        let run = service(Vec::new(), None, spec_limits());
        let outcome = run.run(request()).expect("diagnosis completes");
        assert_eq!(
            outcome.result.overall_status,
            DiagnosisStatus::NoAnomalyObserved
        );
        assert!(outcome.findings.is_empty());
        assert!(outcome.fault_events.is_empty());
        assert!(outcome.clusters.is_empty());
        assert!(outcome.summary.contains("NO_ANOMALY_OBSERVED"));
    }

    #[test]
    fn truncating_the_candidates_is_stated_not_silent() {
        let run = service(
            vec![
                anomaly(1, AnomalyType::TcpRetransmission, &[]),
                anomaly(2, AnomalyType::TcpReset, &[]),
            ],
            None,
            DiagnosticLimits {
                max_hypotheses: 1,
                max_evidence_per_hypothesis: 100,
                ..DiagnosticLimits::spec()
            },
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        assert_eq!(outcome.hypotheses.len(), 1, "上限 1，只保留第一名模板");
        assert!(
            outcome.summary.contains("候选假设超过上限"),
            "截断必须被陈述（§16.2）"
        );
    }

    #[test]
    fn capture_limitations_are_structured_and_read_into_the_reason() {
        let quality = pcap_domain::CaptureQualityAssessment {
            packet_count: 10,
            truncated_packets: 3,
            partial_packets: 0,
            failed_packets: 0,
            tcp_packets: 10,
            syn_packets: 2,
            syn_ack_packets: 0,
            directionality: ObservationDirectionality::Unidirectional,
            mid_capture_start: None,
            interface_drops: None,
            content_hash: None,
        };
        let run = service(
            vec![anomaly(1, AnomalyType::TcpRetransmission, &[])],
            Some(quality),
            spec_limits(),
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        let kinds: Vec<_> = outcome
            .limitations
            .iter()
            .map(|limitation| limitation.kind)
            .collect();
        assert!(kinds.contains(&DiagnosticLimitationKind::PacketTruncation));
        assert!(kinds.contains(&DiagnosticLimitationKind::UnidirectionalOnly));
        // R-08 的兜底结论读到最具体的证据边界：截断优先于单向。
        assert_eq!(
            outcome.findings[0].indeterminate_reason,
            Some(IndeterminateReason::TruncatedPackets)
        );
    }

    #[test]
    fn a_capture_started_midway_names_the_boundary_its_verdict_stops_at() {
        // REQ-006 §12.1-8：会话中途开始的捕获看不到建立阶段——结论停在
        // 观察起点，理由与限制都说出这一边界（R-08，不沉默）。
        let quality = pcap_domain::CaptureQualityAssessment {
            packet_count: 10,
            truncated_packets: 0,
            partial_packets: 0,
            failed_packets: 0,
            tcp_packets: 10,
            syn_packets: 0,
            syn_ack_packets: 0,
            directionality: ObservationDirectionality::Bidirectional,
            mid_capture_start: Some(true),
            interface_drops: None,
            content_hash: None,
        };
        let run = service(
            vec![anomaly(1, AnomalyType::TcpRetransmission, &[])],
            Some(quality),
            spec_limits(),
        );
        let outcome = run.run(request()).expect("diagnosis completes");
        let kinds: Vec<_> = outcome
            .limitations
            .iter()
            .map(|limitation| limitation.kind)
            .collect();
        assert!(
            kinds.contains(&DiagnosticLimitationKind::CaptureStartedMidway),
            "the boundary the capture began inside is a stated limitation: {kinds:?}"
        );
        assert_eq!(
            outcome.findings[0].indeterminate_reason,
            Some(IndeterminateReason::CaptureStartedAfterFault)
        );
    }
}
