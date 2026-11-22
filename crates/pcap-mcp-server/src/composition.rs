//! Dependency injection: the only place that knows every layer exists.
//!
//! Nothing is decided here except *which* implementations answer the ports. The
//! engine is constructed, the authorization boundary is placed around it, each
//! use case receives the port it needs rather than a concrete adapter, and the
//! configured budgets become the bounds the protocol layer enforces. A type
//! error in this file is a wiring bug; a rule in this file would be a design bug.
use pcap_adapter_filesystem::{AuthorizedAnalyzer, CaptureRoots};
use pcap_adapter_tshark::{OutputFormat, TsharkAdapter};
use pcap_application::execution::stages::RegistryError as StageAssemblyError;
use pcap_application::{
    AggregateLimits, CaptureService, EvidenceService, ExchangeConfig, PacketService, PipelineRun,
    ReportLimits, SessionService, StageWiring, StatisticsService, TaskRegistry, TaskService,
    DEFAULT_CANCEL_GRACE, DEFAULT_MAX_TASKS, MAX_OFFSET,
};
use pcap_infrastructure::diagnosis::{BuiltinHypothesisRules, WeightedScoringPolicy};
use pcap_infrastructure::resources::ResourceBudget;
use pcap_infrastructure::security::SecurityPolicy;
use pcap_infrastructure::{
    AppConfig, MemoryEvidenceRepository, RegistryError, RuleRegistry, RuleSet,
};
use pcap_mcp::{Bounds, Handlers, PcapMcp, Services};
use pcap_ports::DiagnosticLimits;
use pcap_ports::{
    AnalysisError, CaptureInfoPort, CaptureMetadataReader, PacketAnalyzer, PacketDetailAnalyzer,
    PacketObservationAnalyzer,
};
use std::sync::Arc;
use std::time::Duration;

/// A wired server, ready to be served on a transport.
pub struct Application {
    /// The MCP handler: move it out and `serve` it.
    pub server: PcapMcp,
    /// Long-running analyses, so shutdown can stop every one of them.
    pub tasks: Arc<TaskService>,
    /// How long a graceful stop is promised before the process leaves anyway.
    pub grace: Duration,
}

/// Why the parts could not be assembled.
#[derive(Debug, thiserror::Error)]
pub enum CompositionError {
    #[error(transparent)]
    Authorization(#[from] AnalysisError),
    #[error("no TShark executable is configured and discovery is disabled")]
    NoEngine,
    #[error(transparent)]
    Rules(#[from] RegistryError),
    #[error(transparent)]
    Assembly(#[from] StageAssemblyError),
}

/// Builds adapters, services and the protocol handler from one configuration.
pub async fn build(config: &AppConfig) -> Result<Application, CompositionError> {
    // The [security] section states the policy the boundary enforces
    // (PCAP-SD-013 §5.1/§5.4/§15.1): the capture size bound is the stricter
    // of the two sections that name one, and links and external paths are
    // refused unless the deployment explicitly grants them. §15.2 keeps the
    // tools from ever widening what is stated here.
    let security =
        SecurityPolicy::from_config(&config.security, config.filesystem.max_capture_file_bytes);
    let roots = CaptureRoots::with_max_file_bytes(
        config.filesystem.allowed_roots.clone(),
        security.max_capture_file_bytes,
    )?
    .with_symlinks(security.allow_symlinks)
    .with_external_paths(security.allow_external_paths);
    let engine = build_engine(config).await?;
    // The authorization boundary wraps the engine, so no use case can reach a
    // file that a capture root does not cover. One boundary serves every port:
    // splitting it per use case would be a second policy to keep in step.
    let analyzer = Arc::new(AuthorizedAnalyzer::new(roots.clone(), Arc::clone(&engine)));
    let metadata: Arc<dyn CaptureMetadataReader> = Arc::new(roots);

    let limits = limits(config);
    // The budget the deployment runs under (A5.7, DR-022): one struct that
    // the admission control, the stage width and the paging bounds all read.
    let budget = ResourceBudget::from_config(&config.resources);
    let packets = Arc::new(
        PacketService::new(summary_port(&analyzer), detail_port(&analyzer)).with_limits(limits),
    );
    // Statistics additionally consults the observation port so the
    // transport-behaviour section (PCAP-PLAN-001 §4-A1.11) can be filled
    // from the same authorized engine. PacketService deliberately stays
    // without it: the packet-listing tools do not report behaviour.
    let statistics = Arc::new(
        StatisticsService::new(summary_port(&analyzer))
            .with_observation(observe_port(&analyzer))
            .with_limits(limits),
    );
    let sessions = Arc::new(
        SessionService::new(summary_port(&analyzer))
            .with_observation(observe_port(&analyzer))
            .with_exchanges(ExchangeConfig::default())
            .with_limits(limits),
    );
    let captures =
        Arc::new(CaptureService::new(Arc::clone(&metadata)).with_info_port(info_port(&analyzer)));
    // Detection is wired the way every other use case is: the same authorized
    // engine behind the ports, the configured `[detection]` block resolved into
    // the rule set that judges, and one evidence store both the run writes its
    // citations into and `evidence_get` reads them back from.
    let evidence = Arc::new(
        EvidenceService::new(Arc::new(MemoryEvidenceRepository::new()))
            .with_detail_port(detail_port(&analyzer)),
    );
    // One run engine serves every analysis (R-07: one Stage, not a second
    // path): the wiring names the nine implementations one deployment runs,
    // the pipeline validates the assembly once at startup, and every task
    // body — and the synchronous session answer — drives it. The built-in
    // templates generate the diagnosis candidates, the weighted scoring
    // policy judges them, and the `[diagnostic]` bounds become the run's
    // limits and the admission cap `start_diagnosis` enforces.
    let wiring = StageWiring {
        metadata: Arc::clone(&metadata),
        analyzer: summary_port(&analyzer),
        observation: Some(observe_port(&analyzer)),
        rules: rule_set(config)?,
        exchanges: ExchangeConfig::default(),
        diagnosis_rules: Arc::new(BuiltinHypothesisRules),
        diagnosis_policy: Arc::new(WeightedScoringPolicy::with_limits(diagnostic_limits(
            config,
        ))),
        limits,
        evidence: Some(Arc::clone(&evidence)),
        report_limits: report_limits(config),
        timeline_limits: diagnostic_limits(config),
        stage_width: budget.max_concurrent_stages,
    };
    let pipeline: Arc<PipelineRun> = Arc::new(wiring.pipeline()?);
    let tasks = Arc::new(
        TaskService::new(
            Arc::new(
                TaskRegistry::with_limits(DEFAULT_MAX_TASKS, grace(config, DEFAULT_CANCEL_GRACE))
                    // PCAP-SD-009 §6.2's Task Timeout row: `[resources]
                    // max_execution_seconds` is the outer bound every task runs
                    // under; the registry fires the token when it runs out.
                    .with_deadline(Duration::from_secs(
                        config.resources.max_execution_seconds.max(1),
                    ))
                    // PCAP-SD-012 §5.1-§5.3 (DR-022/023): starts past the
                    // running cap queue as Pending; starts past the queue cap
                    // are refused outright.
                    .with_admission(budget.max_concurrent_tasks, budget.max_queued_tasks),
            ),
            pipeline,
        )
        .with_diagnosis(config.diagnostic.max_concurrent_diagnostics as usize),
    );
    let server = PcapMcp::new(Services {
        handlers: Handlers {
            packets,
            statistics,
            captures,
            sessions,
            tasks: Arc::clone(&tasks),
            evidence,
        },
        bounds: bounds(config),
    });
    Ok(Application {
        server,
        tasks,
        grace: Duration::from_secs(config.server.shutdown_timeout_seconds),
    })
}

/// Shares the authorized engine as the streaming summary port. Each `as _` is
/// the unsize coercion onto one trait object: a single authorization boundary
/// answers every port, three capabilities are simply viewed separately.
fn summary_port(engine: &Arc<AuthorizedAnalyzer<TsharkAdapter>>) -> Arc<dyn PacketAnalyzer> {
    Arc::clone(engine) as _
}

/// Shares the authorized engine as the single-frame detail port.
fn detail_port(engine: &Arc<AuthorizedAnalyzer<TsharkAdapter>>) -> Arc<dyn PacketDetailAnalyzer> {
    Arc::clone(engine) as _
}

/// Shares the authorized engine as the measured capture-facts port.
fn info_port(engine: &Arc<AuthorizedAnalyzer<TsharkAdapter>>) -> Arc<dyn CaptureInfoPort> {
    Arc::clone(engine) as _
}

/// Shares the authorized engine as the packet-observation streaming port used
/// by the transport-behaviour pipeline. Same boundary as the summary port, so
/// the observation stream enforces the same roots and budget (A1.11).
fn observe_port(
    engine: &Arc<AuthorizedAnalyzer<TsharkAdapter>>,
) -> Arc<dyn PacketObservationAnalyzer> {
    Arc::clone(engine) as _
}

/// Resolves `[detection]` into the rule set one run judges with.
///
/// A malformed rule id in the configuration is a wiring failure that stops the
/// server rather than a rule that silently goes missing from the coverage.
fn rule_set(config: &AppConfig) -> Result<Arc<RuleSet>, RegistryError> {
    Ok(Arc::new(
        RuleRegistry::builtin().resolve(&config.detection)?,
    ))
}

/// The built-in table as an unmodified configuration resolves it.
///
/// The task lifecycle tests need a detector without a `[detection]` block of
/// their own; this is the same resolution the binary performs on defaults.
#[cfg(test)]
pub(crate) fn builtin_rules() -> Arc<RuleSet> {
    rule_set(&AppConfig::default()).expect("the built-in table resolves under default settings")
}

/// Constructs the engine, then asks it what it can actually do.
///
/// A capability probe that fails is a warning, not a refusal: the adapter keeps
/// its conservative fallback formats and every later request states what was
/// measured. Startup checks exist to inform, and startup must not depend on a
/// version string.
async fn build_engine(config: &AppConfig) -> Result<Arc<TsharkAdapter>, CompositionError> {
    let named = !config.tshark.executable.as_os_str().is_empty();
    let mut engine = if named {
        TsharkAdapter::with_executable(config.tshark.executable.clone(), config.timeout())
    } else if config.tshark.discovery_enabled {
        TsharkAdapter::discover(config.timeout())?
    } else {
        return Err(CompositionError::NoEngine);
    };
    engine = engine
        .with_limits(
            config.resources.max_record_bytes,
            config.resources.max_output_bytes,
        )
        .with_channel_capacity(config.resources.channel_capacity)
        .with_max_stderr_bytes(config.resources.max_stderr_bytes)
        .with_max_concurrent_processes(config.resources.max_concurrent_processes)
        .with_max_packet_limit(config.analysis.max_packet_limit)
        .with_output_format_str(&config.tshark.default_output_format)?;
    if config.tshark.startup_check {
        match engine.verify().await {
            Ok(capability) => tracing::info!(
                engine = %capability
                    .executable
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "tshark".to_owned()),
                version = %capability.version,
                ek = capability.supports(OutputFormat::Ek),
                recognized = capability.is_recognized(),
                "tshark.capability.checked"
            ),
            Err(failure) => tracing::warn!(
                error_code = %pcap_mcp::mapper::error::classify(&failure).code,
                "tshark.capability.checked"
            ),
        }
    }
    Ok(Arc::new(engine))
}

/// Budgets an aggregation may not exceed, whichever section stated them
/// (DR-022: the budget is the single source of the admission and capacity
/// facts, so the aggregation bounds read it too).
fn limits(config: &AppConfig) -> AggregateLimits {
    let budget = ResourceBudget::from_config(&config.resources);
    let page = config
        .analysis
        .max_page_size
        .min(config.resources.max_page_size)
        .min(budget.mcp_max_list_limit);
    AggregateLimits {
        max_records: config.analysis.max_packet_limit,
        max_page_size: page,
        max_offset: MAX_OFFSET,
        max_tracked_flows: budget.max_tracked_flows,
        max_sessions: budget.max_sessions,
        ..AggregateLimits::default()
    }
}

/// The `[report]` bounds the report stage fills within (PCAP-SD-007 §16).
fn report_limits(config: &AppConfig) -> ReportLimits {
    let report = &config.report;
    ReportLimits {
        max_timeline_events: report.max_timeline_events as usize,
        max_observations: report.max_observations as usize,
        max_anomalies: report.max_anomalies as usize,
        max_findings: report.max_findings as usize,
        max_evidence_references: report.max_evidence_references as usize,
    }
}

/// The `[diagnostic]` bounds a diagnosis run executes under (PCAP-SD-006
/// §16.2): the same five keys the policy clamps further to its own spec max.
fn diagnostic_limits(config: &AppConfig) -> DiagnosticLimits {
    let diagnostic = &config.diagnostic;
    DiagnosticLimits {
        max_hypotheses: diagnostic.max_hypotheses as usize,
        max_evidence_per_hypothesis: diagnostic.max_evidence_per_hypothesis as usize,
        max_timeline_events: diagnostic.max_timeline_events as usize,
        max_diagnostic_duration_seconds: diagnostic.max_diagnostic_duration_seconds,
        max_concurrent_diagnostics: diagnostic.max_concurrent_diagnostics as usize,
    }
}

/// Page and result bounds the protocol layer enforces on a caller. The MCP
/// list keys (PCAP-SD-012 §14) cap what a client gets when it names no limit
/// and the largest list it may ask for, whichever key is stricter.
fn bounds(config: &AppConfig) -> Bounds {
    let budget = ResourceBudget::from_config(&config.resources);
    let page = config
        .analysis
        .max_page_size
        .min(config.resources.max_page_size)
        .min(budget.mcp_max_list_limit);
    Bounds {
        default_page_size: config
            .analysis
            .default_page_size
            .min(page)
            .min(budget.mcp_default_list_limit),
        max_page_size: page,
        max_offset: MAX_OFFSET,
        default_result_limit: config
            .analysis
            .default_page_size
            .min(page)
            .min(budget.mcp_default_list_limit),
        max_result_limit: page,
    }
}

/// Keeps a configured grace period inside the time the shutdown was promised.
fn grace(config: &AppConfig, default: Duration) -> Duration {
    Duration::from_secs(config.server.shutdown_timeout_seconds)
        .min(default.max(Duration::from_secs(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured(root: &std::path::Path) -> AppConfig {
        let mut config = AppConfig::default();
        config.filesystem.allowed_roots = vec![root.to_path_buf()];
        config.tshark.executable = "tshark".into();
        config.tshark.startup_check = false;
        config
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("pcap-composition-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create root");
        path
    }

    #[tokio::test]
    async fn a_wired_application_enforces_the_configured_bounds() {
        let config = configured(&temp_root("bounds"));
        let application = build(&config).await.expect("wired");
        let bounds = application.server.bounds();
        // PCAP-SD-012 §14's MCP list keys cap the pages: the configured 1000
        // collapses to 500 and the default to 50.
        assert_eq!(bounds.max_page_size, 500);
        assert_eq!(bounds.default_page_size, 50);
        assert_eq!(bounds.max_offset, MAX_OFFSET);
        assert_eq!(
            application.grace,
            Duration::from_secs(config.server.shutdown_timeout_seconds)
        );
    }

    #[tokio::test]
    async fn the_smallest_configured_page_wins() {
        let mut config = configured(&temp_root("tight"));
        config.resources.max_page_size = 250;
        let bounds = build(&config).await.expect("wired").server.bounds();
        assert_eq!(
            bounds.max_page_size, 250,
            "the resource budget caps the page"
        );
        assert_eq!(bounds.default_page_size, 50);
    }

    #[tokio::test]
    async fn an_unauthorized_root_stops_the_wiring() {
        let mut config = configured(&temp_root("missing"));
        config.filesystem.allowed_roots =
            vec![config.filesystem.allowed_roots[0].join("no-such-directory")];
        let outcome = build(&config).await;
        assert!(
            matches!(outcome, Err(CompositionError::Authorization(_))),
            "an unauthorized root stops the wiring instead of trusting it"
        );
    }

    #[test]
    fn a_disabled_discovery_still_needs_an_executable() {
        let mut config = AppConfig::default();
        // The roots are authorized first, so the fixture must satisfy them for
        // the refusal to come from the engine rather than from the filesystem.
        config.filesystem.allowed_roots = vec![temp_root("no-engine")];
        config.tshark.executable = std::path::PathBuf::new();
        config.tshark.discovery_enabled = false;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let outcome = runtime.block_on(build(&config));
        assert!(
            matches!(outcome, Err(CompositionError::NoEngine)),
            "a named-less engine with discovery off has nothing to run"
        );
    }

    #[test]
    fn a_grace_period_stays_inside_the_promised_shutdown() {
        let mut config = AppConfig::default();
        config.server.shutdown_timeout_seconds = 2;
        assert_eq!(
            grace(&config, Duration::from_secs(5)),
            Duration::from_secs(2)
        );
        config.server.shutdown_timeout_seconds = 60;
        assert_eq!(
            grace(&config, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }
}
