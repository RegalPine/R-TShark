//! The twelve tools of the first-phase tool set.
//!
//! A handler does exactly three things: turn raw arguments into a contract
//! request, hand it to the use case with a cancellation token, and render the
//! typed answer inside the common envelope. No analysis rule lives here, so the
//! same use case serves a tool call and a resource read, and a bound the server
//! enforces is stated once, in the bounds the composition root supplied.
use crate::dto::{
    AnomalyArgs, AnomalyData, ApiError, CaptureInfoArgs, Coverage, EvidenceArgs, FlowArgs,
    PacketDetailArgs, PacketPageArgs, RequestShell, SessionArgs, StatisticsArgs, TaskAcceptedData,
    TaskArgs, TimeRangeArgs, TroubleshootingArgs, TroubleshootingData,
};
use crate::mapper::{self, error};
use crate::PcapMcp;
use pcap_application::TaskAccepted;
use pcap_contracts::{
    AnomalyRequest, CaptureRequest, EndpointSelector, EvidenceRequest, FlowRequest,
    PacketDetailRequest, PacketPageRequest, PageRequest, SessionRequest, StatisticsRequest,
    TimeRange, TroubleshootingRequest,
};
use pcap_ports::AnalysisError;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_router, ErrorData as McpError,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// A tool answer: the envelope, rendered as tool text.
type Rendered = Result<CallToolResult, McpError>;

#[tool_router(vis = "pub(crate)")]
impl PcapMcp {
    /// MCP-T01: what the filesystem and the engine measured about one capture.
    #[tool(
        description = "Inspect an authorized PCAP/PCAPNG file: name, size and format signature, plus record count and time bounds when the engine can measure them. Values that could not be measured are reported as null."
    )]
    async fn capture_get_info(&self, Parameters(args): Parameters<CaptureInfoArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let request = CaptureRequest::new(subject.clone());
        let outcome = self
            .handlers()
            .captures
            .execute(&request, CancellationToken::new())
            .await;
        self.answer(
            "capture_get_info",
            &shell,
            &subject,
            None,
            &outcome,
            |facts| {
                (
                    mapper::capture_coverage(facts),
                    mapper::capture(&subject, facts),
                )
            },
        )
        .await
    }

    /// MCP-T02: one measured page of packet summaries.
    #[tool(
        description = "List a bounded page of packet summaries from an authorized capture. has_more is measured by reading one record past the page, never estimated."
    )]
    async fn packet_list(&self, Parameters(args): Parameters<PacketPageArgs>) -> Rendered {
        self.page_of("packet_list", args, false).await
    }

    /// MCP-T04: a page of records matching a display filter the caller wrote.
    #[tool(
        description = "Search packets in an authorized capture using a Wireshark display filter. The filter is length-checked and handed to the engine as a single argument; results are paged like packet_list."
    )]
    async fn packet_search(&self, Parameters(args): Parameters<PacketPageArgs>) -> Rendered {
        self.page_of("packet_search", args, true).await
    }

    /// MCP-T03: the decoded protocol tree of one frame.
    #[tool(
        description = "Return the decoded protocol tree for a single packet as nested layers with their fields, instead of a flattened string."
    )]
    async fn packet_get_detail(&self, Parameters(args): Parameters<PacketDetailArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let request = PacketDetailRequest::new(subject.clone(), args.frame_number);
        let outcome = self
            .handlers()
            .packets
            .detail(&request, CancellationToken::new())
            .await;
        self.answer(
            "packet_get_detail",
            &shell,
            &subject,
            None,
            &outcome,
            |detail| {
                let data = mapper::detail(&subject, detail);
                (Coverage::unmeasured(data.completeness.clone()), data)
            },
        )
        .await
    }

    /// MCP-T05: measured traffic over a scope, cut as the caller asked.
    #[tool(
        description = "Aggregate packet and captured-byte counts over a scope narrowed by display filter, a left-closed right-open time window and an optional communication partner. Ranked rows are bounded and everything else folds into an 'other' row, so totals stay exact."
    )]
    async fn traffic_get_statistics(
        &self,
        Parameters(args): Parameters<StatisticsArgs>,
    ) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let partner = args.endpoint.clone();
        let request = StatisticsRequest::new(subject.clone())
            .with_filter(args.display_filter)
            .with_time_range(window(args.time_range))
            .with_endpoint(selector(partner.clone()))
            .with_group_by(args.group_by)
            .with_top_n(args.top_n)
            .with_record_limit(args.record_limit);
        let outcome = self
            .handlers()
            .statistics
            .execute(&request, CancellationToken::new())
            .await;
        self.answer(
            "traffic_get_statistics",
            &shell,
            &subject,
            partner.as_deref(),
            &outcome,
            |stats| {
                (
                    mapper::coverage(&stats.result),
                    mapper::statistics(stats, partner.as_deref()),
                )
            },
        )
        .await
    }

    /// MCP-T06: flow analysis, accepted as a task because it may run long.
    #[tool(
        description = "Start a task that groups captured packets by bidirectional five-tuple and reports both directional components. Returns the task identifier immediately; poll task_get_status and read rows through the task result resource."
    )]
    async fn flow_analyze(&self, Parameters(args): Parameters<FlowArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let partner = args.endpoint.clone();
        let request = FlowRequest::new(subject.clone())
            .with_filter(args.display_filter)
            .with_grouping(args.grouping)
            .with_time_range(window(args.time_range))
            .with_endpoint(selector(partner.clone()))
            .with_top_n(args.top_n)
            .with_record_limit(args.record_limit);
        let accepted = self.handlers().tasks.start_flows(request);
        self.answer(
            "flow_analyze",
            &shell,
            &subject,
            partner.as_deref(),
            &accepted,
            |task| (Coverage::unmeasured("unknown"), accepted_row(task, "flows")),
        )
        .await
    }

    /// MCP-T07: observed TCP conversations over a scope.
    #[tool(
        description = "Summarize observed TCP endpoint pairs with the handshake, FIN/RST, retransmission and out-of-order evidence the capture actually shows. Lifecycle labels describe recorded evidence only; a capped scan is reported as partial. This tool answers synchronously because its fold is bounded by the requested record limit and top_n (SD-010 section 6.4); a cost that cannot be estimated is served by the asynchronous tools instead."
    )]
    async fn session_analyze(&self, Parameters(args): Parameters<SessionArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let partner = args.endpoint.clone();
        let request = SessionRequest::new(subject.clone())
            .with_filter(args.display_filter)
            .with_time_range(window(args.time_range))
            .with_endpoint(selector(partner.clone()))
            .with_top_n(args.top_n)
            .with_record_limit(args.record_limit);
        // One run engine for every analysis (R-07): the synchronous answer is
        // the fold a task would report, driven by the same pipeline.
        let outcome = self.handlers().tasks.run_sessions(&request).await;
        self.answer(
            "session_analyze",
            &shell,
            &subject,
            partner.as_deref(),
            &outcome,
            |analysis| {
                (
                    mapper::coverage(&analysis.result),
                    mapper::sessions(analysis, partner.as_deref()),
                )
            },
        )
        .await
    }

    /// MCP-T08: state of one task, whose result is collected as soon as it ends.
    #[tool(
        description = "Report an analysis task's seven-state status, how many records it processed and failed, why it stopped, and whether its result is ready to read."
    )]
    async fn task_get_status(&self, Parameters(args): Parameters<TaskArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.task_id.clone();
        let outcome = self.handlers().tasks.status(&subject).await;
        self.answer(
            "task_get_status",
            &shell,
            &subject,
            None,
            &outcome,
            |report| (mapper::task_coverage(report), mapper::task(report)),
        )
        .await
    }

    /// MCP-T09: ask one task to stop and wait for its own cleanup.
    #[tool(
        description = "Cancel a running analysis task, waiting for it to stop its engine work and reap its child process instead of abandoning it. A task that already reached a terminal state is reported as not cancellable."
    )]
    async fn task_cancel(&self, Parameters(args): Parameters<TaskArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.task_id.clone();
        let outcome = self.handlers().tasks.cancel(&subject).await;
        let answer = self
            .answer("task_cancel", &shell, &subject, None, &outcome, |report| {
                (mapper::task_coverage(report), mapper::task(report))
            })
            .await;
        if let Ok(report) = &outcome {
            tracing::info!(
                request_id = shell.request_id(),
                task_id = %subject,
                status = report.status.as_str(),
                "analysis.task.cancelled"
            );
        }
        answer
    }

    /// MCP-T10: protocol anomaly detection over a scope, accepted as a task.
    #[tool(
        description = "Start a task that judges the capture against the built-in detection rules and reports protocol anomalies. Returns the task identifier immediately; the anomalies, summary and coverage are read from the task result resource once it finishes, and stay null until rules have judged."
    )]
    async fn anomaly_detect(&self, Parameters(args): Parameters<AnomalyArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let partner = args.endpoint.clone();
        let request = AnomalyRequest::new(subject.clone())
            .with_filter(args.display_filter)
            .with_time_range(window(args.time_range))
            .with_endpoint(selector(partner.clone()))
            .with_protocols(args.protocols.unwrap_or_default())
            .with_anomaly_types(args.anomaly_types.unwrap_or_default())
            .with_profile(args.profile)
            .with_record_limit(args.record_limit)
            .with_top_n(args.top_n);
        // A name the detector cannot act on is refused here, before any record
        // is read, rather than answered with a clean-looking empty report.
        let accepted = self.handlers().tasks.start_anomalies(request);
        self.answer(
            "anomaly_detect",
            &shell,
            &subject,
            partner.as_deref(),
            &accepted,
            |task| (Coverage::unmeasured("unknown"), pending_detection(task)),
        )
        .await
    }

    /// MCP-T11: one piece of evidence a conclusion cited, read back.
    #[tool(
        description = "Read back the evidence an anomaly cited: its frame locator, whether that reference still resolves in the capture, and - only when asked for and re-readable - the frame's decoded tree and the conclusions resting on it."
    )]
    async fn evidence_get(&self, Parameters(args): Parameters<EvidenceArgs>) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.evidence_id.clone();
        let request = EvidenceRequest::new(subject.clone())
            .with_packet_details(args.include_packet_details.unwrap_or(false))
            .with_protocol_fields(args.include_protocol_fields.unwrap_or(false))
            .with_related_events(args.include_related_events.unwrap_or(false));
        let wants_related = request.include_related_events;
        let outcome = self
            .handlers()
            .evidence
            .read(&request, CancellationToken::new())
            .await;
        self.answer("evidence_get", &shell, &subject, None, &outcome, |answer| {
            (
                mapper::evidence_coverage(answer),
                mapper::evidence(answer, wants_related),
            )
        })
        .await
    }

    /// MCP-T12: diagnosis over a scope, accepted as a task.
    #[tool(
        description = "Start a task that diagnoses the finished detection of one scope: it correlates the anomalies, generates hypotheses from the built-in templates, weighs the evidence for and against each one, and reports localized conclusions with the limitations that bound them. Returns the task identifier immediately; the hypotheses, findings, timeline, evidence and recommendations are read from the task result resource once it finishes, and stay null until the diagnosis has judged. A conclusion the capture cannot support is reported as INDETERMINATE with its reason, never guessed."
    )]
    async fn troubleshooting_analyze(
        &self,
        Parameters(args): Parameters<TroubleshootingArgs>,
    ) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let partner = args.endpoint.clone();
        let request = TroubleshootingRequest::new(subject.clone())
            .with_filter(args.display_filter)
            .with_time_range(window(args.time_range))
            .with_endpoint(selector(partner.clone()))
            .with_record_limit(args.record_limit);
        // A name the pipeline cannot act on is refused here, before any record
        // is read, rather than answered with a clean-looking empty report.
        let accepted = self.handlers().tasks.start_diagnosis(request);
        self.answer(
            "troubleshooting_analyze",
            &shell,
            &subject,
            partner.as_deref(),
            &accepted,
            |task| {
                (
                    Coverage::unmeasured("unknown"),
                    pending_troubleshooting(task),
                )
            },
        )
        .await
    }
}

impl crate::PcapMcp {
    /// One page of records, shared by `packet_list` and `packet_search`.
    async fn page_of(
        &self,
        tool: &'static str,
        args: PacketPageArgs,
        needs_filter: bool,
    ) -> Rendered {
        let shell = RequestShell::new();
        let subject = args.capture_id.clone();
        let partner = args.endpoint.clone();
        let request = match self.paged(args) {
            Ok(request) => request,
            Err(refusal) => return self.refused(&shell, tool, refusal),
        };
        let outcome = if needs_filter {
            self.handlers()
                .packets
                .search(&request, CancellationToken::new())
                .await
        } else {
            self.handlers()
                .packets
                .list(&request, CancellationToken::new())
                .await
        };
        self.answer(
            tool,
            &shell,
            &subject,
            partner.as_deref(),
            &outcome,
            |page| (mapper::coverage(&page.result), mapper::page(&subject, page)),
        )
        .await
    }

    /// Bounds the server enforces before any engine work starts.
    fn paged(&self, args: PacketPageArgs) -> Result<PacketPageRequest, ApiError> {
        let bounds = self.bounds();
        let limit = args.limit.unwrap_or(bounds.default_page_size);
        if limit == 0 || limit > bounds.max_page_size {
            return Err(out_of_bounds(
                "limit",
                format!("limit must be between 1 and {}", bounds.max_page_size),
                serde_json::json!({"limit": limit, "max_page_size": bounds.max_page_size}),
            ));
        }
        let offset = args.offset.unwrap_or(0);
        if offset > bounds.max_offset {
            return Err(out_of_bounds(
                "offset",
                format!("offset must not exceed {}", bounds.max_offset),
                serde_json::json!({"offset": offset, "max_offset": bounds.max_offset}),
            ));
        }
        let mut request = PacketPageRequest::new(args.capture_id)
            .with_filter(args.display_filter)
            .with_time_range(window(args.time_range))
            .with_page(PageRequest { offset, limit });
        if let Some(endpoint) = args.endpoint.clone() {
            if !endpoint.trim().is_empty() {
                request = request.with_endpoint(endpoint);
            }
        }
        Ok(request)
    }

    /// Renders one typed answer, or the refusal that explains why there is none.
    async fn answer<T, D, F>(
        &self,
        tool: &'static str,
        shell: &RequestShell,
        subject: &str,
        partner: Option<&str>,
        outcome: &Result<T, AnalysisError>,
        map: F,
    ) -> Rendered
    where
        D: serde::Serialize,
        F: FnOnce(&T) -> (Coverage, D),
    {
        let answer = match outcome {
            Ok(value) => {
                let (coverage, data) = map(value);
                let elapsed = shell.measured(coverage, data);
                tracing::info!(
                    request_id = shell.request_id(),
                    tool,
                    capture_id = %subject,
                    endpoint = partner.unwrap_or(""),
                    elapsed_ms = elapsed.metadata.elapsed_ms,
                    completeness = %elapsed.metadata.completeness,
                    records_processed = elapsed.metadata.records_processed.unwrap_or(0),
                    records_failed = elapsed.metadata.records_failed.unwrap_or(0),
                    "mcp.tool.completed"
                );
                render(elapsed)?
            }
            Err(failure) => {
                let payload = error::classify(failure);
                if payload.category == "ACCESS_DENIED" {
                    tracing::warn!(
                        request_id = shell.request_id(),
                        tool,
                        capture_id = %subject,
                        error_code = %payload.code,
                        "capture.access.denied"
                    );
                }
                let stopped = failure.is_stopped();
                tracing::warn!(
                    request_id = shell.request_id(),
                    tool,
                    capture_id = %subject,
                    error_code = %payload.code,
                    "mcp.tool.failed"
                );
                refusal(shell.failure(stopped_coverage(stopped), payload))
            }
        };
        Ok(answer)
    }

    /// A refusal raised before the use case ran, so nothing was read.
    fn refused(&self, shell: &RequestShell, tool: &'static str, failure: ApiError) -> Rendered {
        tracing::warn!(
            request_id = shell.request_id(),
            tool,
            error_code = %failure.code,
            "mcp.tool.refused"
        );
        Ok(refusal(shell.refused(failure)))
    }
}

/// The task a long analysis just accepted.
fn accepted_row(task: &TaskAccepted, kind: &'static str) -> TaskAcceptedData {
    TaskAcceptedData {
        task_id: task.task_id.clone(),
        status: "running".to_owned(),
        kind: kind.to_owned(),
    }
}

/// What `anomaly_detect` answers when it accepts: the task, and the report it
/// has not produced yet.
///
/// The three report sections stay `null` rather than empty lists. Nothing has
/// been judged at this point, and an empty anomaly list would claim an absence
/// the run has not earned (PCAP-SD-005 §18.2).
fn pending_detection(task: &TaskAccepted) -> AnomalyData {
    AnomalyData {
        task_id: task.task_id.clone(),
        status: "running".to_owned(),
        kind: "anomalies".to_owned(),
        anomalies: None,
        summary: None,
        coverage: None,
        limitations: vec![
            format!(
                "the detection has been accepted but has judged nothing yet, so read the report \
                 from pcap://tasks/{}/result",
                task.task_id
            ),
            "anomalies, summary and coverage are null, not empty: no rule has reported".to_owned(),
        ],
    }
}

/// What `troubleshooting_analyze` answers when it accepts: the task, and the
/// diagnosis it has not produced yet.
///
/// The seven report sections stay `null` rather than empty lists. Nothing has
/// been judged at this point, and an empty list would claim the diagnosis
/// reached no hypothesis when it has not run at all (PCAP-SD-006 §18.2's rule,
/// carried over: an absence is only claimed once something has judged).
fn pending_troubleshooting(task: &TaskAccepted) -> TroubleshootingData {
    TroubleshootingData {
        task_id: task.task_id.clone(),
        status: "running".to_owned(),
        kind: "diagnosis".to_owned(),
        anomalies: None,
        hypotheses: None,
        findings: None,
        timeline: None,
        evidence_refs: None,
        recommendations: None,
        limitations: vec![
            format!(
                "the diagnosis has been accepted but has judged nothing yet, so read the report \
                 from pcap://tasks/{}/result",
                task.task_id
            ),
            "anomalies, hypotheses, findings, timeline, evidence_refs and recommendations are \
             null, not empty: the diagnosis has not judged"
                .to_owned(),
        ],
    }
}

/// A stop that still left measured records behind is a partial answer, not a
/// blank refusal.
fn stopped_coverage(stopped: bool) -> Coverage {
    Coverage::unmeasured(if stopped { "partial" } else { "unknown" })
}

fn out_of_bounds(field: &str, message: String, details: Value) -> ApiError {
    ApiError::new(
        "PCAP-001",
        "INVALID_ARGUMENT",
        format!("{field}: {message}"),
        false,
    )
    .with_details(details)
}

/// A success is a completed call whose text carries the envelope.
fn render<T: serde::Serialize>(
    answer: crate::dto::ApiResponse<T>,
) -> Result<CallToolResult, McpError> {
    answer.to_json_string().map(envelope).map_err(|failure| {
        McpError::internal_error(
            format!("response could not be rendered: {failure}"),
            Some(serde_json::json!({"code": "PCAP-012"})),
        )
    })
}

fn envelope(text: String) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// A refusal is a tool error whose text is still the same envelope.
fn refusal(answer: crate::dto::Failure) -> CallToolResult {
    let text = answer
        .to_json_string()
        .unwrap_or_else(|_| "{\"success\":false}".to_owned());
    CallToolResult::error(vec![ContentBlock::text(text)])
}

fn window(range: Option<TimeRangeArgs>) -> TimeRange {
    match range {
        Some(range) => TimeRange {
            start: range.start,
            end: range.end,
        },
        None => TimeRange::default(),
    }
}

fn selector(endpoint: Option<String>) -> Option<EndpointSelector> {
    endpoint
        .filter(|value| !value.trim().is_empty())
        .map(EndpointSelector::new)
}
