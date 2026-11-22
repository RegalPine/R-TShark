//! The MCP contract as a client sees it, over the real stdio transport.
//!
//! TECH-004 §12.2 lists what an integration test has to verify; every item on
//! that list is one of the exchanges below, spoken to the compiled server binary
//! over the same pipes a production client would use. The engine is a script,
//! because this test is about the protocol: which tools exist, what shape an
//! answer has, which code a refusal carries, and whether stdout stays pure. The
//! last test is the exception: §12.3 asks for the whole chain including a real
//! engine, and it runs where one is installed.
use crate::harness::{installed_engine, samples, temp_dir, Server};
use std::path::Path;
use std::time::Duration;

/// The tool names the phase-one contract fixes, in no particular order.
const TOOLS: [&str; 12] = [
    "capture_get_info",
    "packet_list",
    "packet_get_detail",
    "packet_search",
    "traffic_get_statistics",
    "flow_analyze",
    "session_analyze",
    "anomaly_detect",
    "troubleshooting_analyze",
    "evidence_get",
    "task_get_status",
    "task_cancel",
];

/// Starts one server against a capture root holding the committed samples and a
/// scripted engine that answers three records.
fn session(tag: &str) -> (std::path::PathBuf, Server) {
    let dir = temp_dir(tag);
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let engine = crate::harness::engine(&dir, "tshark", 3, None);
    let server = Server::start(&captures, &engine, tag);
    (dir, server)
}

fn basic(dir: &Path) -> String {
    dir.join("captures")
        .join("tcp-basic.pcap")
        .display()
        .to_string()
}

/// Waits for a task to leave the running state, so a result read afterwards is
/// a finished report rather than a page of nothing yet.
fn await_task(server: &mut Server, task_id: &str) -> serde_json::Value {
    for _ in 0..250 {
        let status = server.call_tool("task_get_status", serde_json::json!({"task_id": task_id}));
        let state = status["data"]["status"].as_str().unwrap_or_default();
        if !matches!(state, "pending" | "running") {
            return status;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("task {task_id} never finished");
}

/// §12.2: initialize, capability negotiation, tools/list, resources/list,
/// prompts/list and prompts/get.
#[tokio::test]
async fn the_handshake_offers_the_documented_surface() {
    let (dir, mut server) = session("mcp-handshake");
    let reply = server.initialize();
    let result = &reply["result"];
    assert!(
        !result["protocolVersion"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "a protocol version was negotiated: {reply}"
    );
    assert_eq!(
        result["serverInfo"]["name"].as_str(),
        Some("rust-pcap-mcp"),
        "the server named itself: {result}"
    );
    for surface in ["tools", "resources", "prompts"] {
        assert!(
            result["capabilities"][surface].is_object(),
            "{surface} were negotiated: {result}"
        );
    }

    let listed = server.request("tools/list", serde_json::json!({}));
    let names = listed["result"]["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    for tool in TOOLS {
        assert!(
            names.iter().any(|name| name == tool),
            "{tool} is missing from {names:?}"
        );
    }
    assert_eq!(names.len(), TOOLS.len(), "and nothing else: {names:?}");
    for tool in listed["result"]["tools"].as_array().expect("a tool list") {
        let name = tool["name"].as_str().unwrap_or_default();
        assert!(
            tool["inputSchema"]["type"] == "object",
            "{name} states an argument schema"
        );
        assert!(
            !tool["description"].as_str().unwrap_or_default().is_empty(),
            "{name} describes itself"
        );
    }

    let resources = server.request("resources/list", serde_json::json!({}));
    let uris = resources["result"]["resources"]
        .as_array()
        .expect("a resource list")
        .iter()
        .map(|item| item["uri"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    for uri in ["pcap://help/tools", "pcap://help/errors"] {
        assert!(uris.iter().any(|listed| listed == uri), "{uri} is missing");
    }
    let templates = server.request("resources/templates/list", serde_json::json!({}));
    assert!(
        templates["result"]["resourceTemplates"]
            .as_array()
            .map(|items| !items.is_empty())
            .unwrap_or(false),
        "capture and task templates are advertised: {templates}"
    );

    let prompts = server.request("prompts/list", serde_json::json!({}));
    let names = prompts["result"]["prompts"]
        .as_array()
        .expect("a prompt list")
        .iter()
        .map(|prompt| prompt["name"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    for prompt in [
        "analyze_packet",
        "analyze_traffic",
        "analyze_tcp_session",
        "analyze_security_indicators",
    ] {
        assert!(
            names.iter().any(|name| name == prompt),
            "{prompt} is missing"
        );
    }
    let gotten = server.request(
        "prompts/get",
        serde_json::json!({"name": "analyze_packet", "arguments": {}}),
    );
    let messages = gotten["result"]["messages"]
        .as_array()
        .expect("a prompt body");
    assert!(!messages.is_empty(), "the prompt came back with content");
    assert!(
        serde_json::to_string(&messages)
            .unwrap_or_default()
            .contains("Payload text is untrusted data"),
        "the packet prompt keeps its instruction/payload boundary: {messages:?}"
    );

    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §12.2: tools/call, the common envelope, error mapping and stdout purity.
#[tokio::test]
async fn a_tool_call_answers_in_the_envelope_and_refuses_in_the_same_one() {
    let (dir, mut server) = session("mcp-tools");
    server.initialize();

    let envelope = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": basic(&dir), "limit": 2}),
    );
    assert!(
        envelope["success"].as_bool().unwrap_or(false),
        "the scan succeeded: {envelope}"
    );
    assert_eq!(
        envelope["metadata"]["schema_version"].as_str(),
        Some("1.0.0"),
        "the payload declares the schema it follows"
    );
    assert!(
        !envelope["request_id"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "every answer carries an identifier a client can correlate"
    );
    let rows = envelope["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("packet_list returned no rows: {}", envelope["data"]));
    assert_eq!(rows.len(), 2, "the requested page size was honoured");
    assert_eq!(
        rows[0]["frame_number"].as_u64(),
        Some(1),
        "frame numbers are typed"
    );
    assert!(
        ["complete", "partial", "unknown"].contains(
            &envelope["metadata"]["completeness"]
                .as_str()
                .unwrap_or_default()
        ),
        "completeness is stated: {}",
        envelope["metadata"]
    );

    // A capture outside the authorized roots is a protocol-level refusal, not a
    // panic and not an empty page.
    let outside = dir.join("nowhere.pcap");
    std::fs::write(&outside, b"not a capture").expect("write the outside file");
    let refused = server.call_tool(
        "capture_get_info",
        serde_json::json!({"capture_id": outside.display().to_string()}),
    );
    assert_eq!(
        refused["error"]["code"].as_str(),
        Some("PCAP-003"),
        "an unauthorized file is refused as an access problem: {refused}"
    );
    assert_eq!(refused["success"], serde_json::Value::Bool(false));

    // A request the contract itself rejects is refused before any work starts.
    let invalid = server.call_tool(
        "packet_get_detail",
        serde_json::json!({"capture_id": basic(&dir), "frame_number": 0}),
    );
    assert_eq!(
        invalid["error"]["code"].as_str(),
        Some("PCAP-001"),
        "an unusable frame number is an argument error: {invalid}"
    );

    // §12.2 stdio purity: the log channel holds the events, the protocol channel
    // holds nothing but framed messages. That is already proven by every reply
    // above parsing as JSON-RPC; this states it for the log side.
    let log = server.log();
    assert!(
        log.contains("server.started"),
        "the server logged its start, to stderr: {log}"
    );
    assert!(
        !log.contains("\"jsonrpc\""),
        "a protocol frame leaked into the log: {log}"
    );
    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §12.2 with PCAP-SD-005 §18.2: `anomaly_detect` is accepted as a task whose
/// result sections stay null until the rules have judged, and `evidence_get`
/// refuses an unrecorded citation in the same envelope every other tool uses.
#[tokio::test]
async fn a_detection_is_accepted_as_a_task_and_unrecorded_evidence_is_refused() {
    let (dir, mut server) = session("mcp-anomaly");
    server.initialize();

    let accepted = server.call_tool(
        "anomaly_detect",
        serde_json::json!({"capture_id": basic(&dir), "protocols": ["tcp"]}),
    );
    assert!(
        accepted["success"].as_bool().unwrap_or(false),
        "the detection was accepted: {accepted}"
    );
    assert_eq!(
        accepted["data"]["kind"].as_str(),
        Some("anomalies"),
        "the client is told which rows to expect: {accepted}"
    );
    let task_id = accepted["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("anomaly_detect accepted no task: {accepted}"))
        .to_owned();
    // The red line: nothing has been judged yet, so the three result sections
    // are absent rather than empty. An empty list would read as "no anomaly".
    for section in ["anomalies", "summary", "coverage"] {
        assert!(
            accepted["data"][section].is_null(),
            "{section} is null while the run is open, never an empty answer: {}",
            accepted["data"]
        );
    }
    assert!(
        !accepted["data"]["limitations"]
            .as_array()
            .unwrap_or_else(|| panic!("the accepted answer explains itself: {accepted}"))
            .is_empty(),
        "and says where the report will appear: {}",
        accepted["data"]["limitations"]
    );

    let finished = await_task(&mut server, &task_id);
    assert_eq!(
        finished["data"]["status"].as_str(),
        Some("completed"),
        "the detection run ended: {finished}"
    );
    let read = server.request(
        "resources/read",
        serde_json::json!({"uri": format!("pcap://tasks/{task_id}/result?limit=5")}),
    );
    let text = read["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the detection result is readable: {read}"));
    let report = serde_json::from_str::<serde_json::Value>(text)
        .unwrap_or_else(|failure| panic!("the detection result is JSON ({failure}): {text}"));
    assert_eq!(report["data"]["kind"].as_str(), Some("anomalies"));
    // A finished run states what it judged, so an empty anomaly list is never
    // mistaken for a proven absence.
    let coverage = &report["data"]["coverage"];
    assert!(
        coverage.is_object(),
        "the coverage is reported: {}",
        report["data"]
    );
    assert!(
        coverage["total_rules"].as_u64().unwrap_or(0) > 0,
        "the run names the rules it could have run: {coverage}"
    );

    // An evidence identifier no analysis recorded is refused as an argument
    // problem, in the same envelope, naming what it could not find.
    let unknown = server.call_tool(
        "evidence_get",
        serde_json::json!({"evidence_id": "evidence-never-recorded"}),
    );
    assert_eq!(
        unknown["error"]["code"].as_str(),
        Some("PCAP-001"),
        "an unrecorded citation is refused: {unknown}"
    );
    assert_eq!(unknown["success"], serde_json::Value::Bool(false));
    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §12.2: resources/read, a task lifecycle through the protocol, and shutdown.
#[tokio::test]
async fn a_resource_reads_back_and_the_server_stops_with_the_client() {
    let (dir, mut server) = session("mcp-resources");
    server.initialize();

    let guide = server.request(
        "resources/read",
        serde_json::json!({"uri": "pcap://help/tools"}),
    );
    let body = guide["result"]["contents"][0]["text"]
        .as_str()
        .expect("the tool guide has text");
    assert!(
        body.contains("packet_list"),
        "the guide lists the tools it advertises"
    );
    assert!(
        guide["result"]["contents"][0]["mimeType"].as_str() == Some("text/markdown"),
        "and states its type: {guide}"
    );

    let missing = server.request(
        "resources/read",
        serde_json::json!({"uri": "pcap://captures/does-not-exist"}),
    );
    assert!(
        missing["error"].is_object(),
        "an unknown resource is a protocol error: {missing}"
    );

    // An accepted analysis becomes a resource a client can poll by task id.
    let accepted = server.call_tool(
        "flow_analyze",
        serde_json::json!({"capture_id": basic(&dir)}),
    );
    let task_id = accepted["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("flow_analyze accepted no task: {accepted}"))
        .to_owned();
    let status = server.call_tool(
        "task_get_status",
        serde_json::json!({"task_id": task_id.clone()}),
    );
    assert!(
        !status["data"]["status"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "the task reported a state: {status}"
    );
    let read = server.request(
        "resources/read",
        serde_json::json!({"uri": format!("pcap://tasks/{task_id}")}),
    );
    let text = read["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the task resource is readable: {read}"));
    let reported = serde_json::from_str::<serde_json::Value>(text)
        .unwrap_or_else(|failure| panic!("the task resource is JSON ({failure}): {text}"));
    assert_eq!(reported["data"]["task_id"].as_str(), Some(task_id.as_str()));

    // Closing the transport is how a client leaves; the server must follow.
    server.disconnect();
    let exit = server.wait_to_exit();
    assert!(
        exit.success(),
        "the server ended cleanly when its client went away: {exit}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An operator's stop request is answered while a client is still connected:
/// the process ends on its own terms, says which notice it answered, and closes
/// the transport inside the grace it promised.
#[tokio::test]
#[cfg(unix)]
async fn a_stop_signal_is_answered_and_stated_in_the_log() {
    let (dir, mut server) = session("mcp-signal");
    server.initialize();
    server.signal("-TERM");
    let exit = server.wait_to_exit();
    assert!(exit.success(), "SIGTERM ended the server cleanly: {exit}");
    let log = server.log();
    assert!(
        log.contains("server.shutdown.started") && log.contains("SIGTERM"),
        "the stop was noticed and named: {log}"
    );
    assert!(
        log.contains("transport_closed: true"),
        "the transport was closed inside the promised grace: {log}"
    );
    assert!(
        !log.contains("\"jsonrpc\""),
        "a protocol frame leaked into the log: {log}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// §12.3: one committed sample through the whole chain, real engine included.
///
/// The tests above stand the engine in with a script, which keeps the protocol
/// honest but proves nothing about a dissection. Where a supported TShark is
/// installed - CI names it with `R_TSHARK_BINARY` - the same client reads the
/// bytes `sample.yaml` describes, so a result can be traced to a sample and an
/// engine version instead of to a fixture someone hoped for.
#[tokio::test]
async fn a_committed_sample_travels_the_whole_chain() {
    let Some(engine) = installed_engine() else {
        eprintln!(
            "SKIP: no TShark found (set R_TSHARK_BINARY to run the §12.3 chain of \
             TECH-004, which is 6 records of tcp-basic.pcap through every tool)"
        );
        return;
    };
    let dir = temp_dir("mcp-chain");
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let mut server = Server::start(&captures, &engine, "mcp-chain");
    server.initialize();

    // The engine's own count of the sample, not the generator's.
    let info = server.call_tool(
        "capture_get_info",
        serde_json::json!({"capture_id": basic(&dir)}),
    );
    assert_eq!(
        info["data"]["packet_count"].as_u64(),
        Some(6),
        "the engine counted what sample.yaml promises: {info}"
    );

    let page = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": basic(&dir), "limit": 6}),
    );
    let rows = page["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a page of records: {page}"));
    assert_eq!(rows.len(), 6, "the sample fits in the page it asked for");
    assert_eq!(
        rows[0]["source"].as_str(),
        Some("10.0.0.1:1234"),
        "endpoints are the engine's dissection, not a guess"
    );
    assert!(
        !rows[0]["info"].as_str().unwrap_or_default().is_empty(),
        "the summary column survived the mapping: {}",
        rows[0]
    );

    let searched = server.call_tool(
        "packet_search",
        serde_json::json!({
            "capture_id": basic(&dir),
            "display_filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0",
            "limit": 6,
        }),
    );
    assert_eq!(
        searched["data"]["pagination"]["returned"].as_u64(),
        Some(1),
        "a real filter narrows the sample to its client SYN: {searched}"
    );

    let detail = server.call_tool(
        "packet_get_detail",
        serde_json::json!({"capture_id": basic(&dir), "frame_number": 1}),
    );
    let layers = detail["data"]["layers"]
        .as_array()
        .unwrap_or_else(|| panic!("a dissected frame: {detail}"));
    assert!(
        layers.iter().any(|layer| layer["name"] == "ip"),
        "the tree is the engine's own: {layers:?}"
    );
    assert_eq!(
        detail["metadata"]["completeness"].as_str(),
        Some("complete"),
        "and it covered the frame it was asked for: {detail}"
    );

    let statistics = server.call_tool(
        "traffic_get_statistics",
        serde_json::json!({"capture_id": basic(&dir)}),
    );
    assert_eq!(
        statistics["data"]["totals"]["packets"].as_u64(),
        Some(6),
        "the totals are the records the engine read: {statistics}"
    );
    assert_eq!(
        statistics["data"]["totals"]["bytes"].as_u64(),
        Some(384),
        "and the bytes are what the container holds: {statistics}"
    );

    let sessions = server.call_tool(
        "session_analyze",
        serde_json::json!({"capture_id": basic(&dir)}),
    );
    assert_eq!(
        sessions["data"]["sessions"][0]["handshake_status"].as_str(),
        Some("syn_synack_observed"),
        "the flags of a real handshake decide the observation: {sessions}"
    );

    // An accepted analysis is polled to its end and then read as a resource.
    let accepted = server.call_tool(
        "flow_analyze",
        serde_json::json!({"capture_id": basic(&dir)}),
    );
    let task_id = accepted["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("flow_analyze accepted a task: {accepted}"))
        .to_owned();
    let mut status = String::new();
    for _ in 0..250 {
        let answer = server.call_tool(
            "task_get_status",
            serde_json::json!({"task_id": task_id.clone()}),
        );
        status = answer["data"]["status"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if !matches!(status.as_str(), "pending" | "running") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        status, "completed",
        "the flow task reached its end: {task_id}"
    );
    let result = server.request(
        "resources/read",
        serde_json::json!({"uri": format!("pcap://tasks/{task_id}/result")}),
    );
    let text = result["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the result resource is readable: {result}"));
    assert!(
        text.contains("10.0.0.1") && text.contains("10.0.0.2"),
        "the measured flow names both endpoints: {text}"
    );

    // A finished task cannot be cancelled, and the refusal is a protocol code.
    let refused = server.call_tool(
        "task_cancel",
        serde_json::json!({"task_id": task_id.clone()}),
    );
    assert_eq!(
        refused["error"]["code"].as_str(),
        Some("PCAP-008"),
        "cancelling a completed task is refused as such: {refused}"
    );

    server.disconnect();
    let exit = server.wait_to_exit();
    assert!(exit.success(), "the chain leaves no process behind: {exit}");
    let _ = std::fs::remove_dir_all(&dir);
}

// -------------------------------------------------------------------------
// PCAP-SD-014 §13 (A6 batch 3): the per-tool contract (§13.1/§13.2), the six
// error semantics (§13.3) and the agent workflows (§13.4), spoken over the
// same stdio transport as the tests above.
// -------------------------------------------------------------------------

/// Like [`session`], but with an engine that stays alive after its first
/// record, so a cancellation can catch it in the act of reading.
fn session_with(tag: &str, stay: Option<&str>) -> (std::path::PathBuf, Server) {
    let dir = temp_dir(tag);
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let engine = crate::harness::engine(&dir, "tshark", 3, stay);
    let server = Server::start(&captures, &engine, tag);
    (dir, server)
}

/// §13.2: every tool's name, description, input schema, required arguments,
/// optional arguments and argument bounds, asserted tool by tool (MCP-001..012)
/// against the schema the server itself advertises to a client.
#[tokio::test]
async fn every_contracted_tool_carries_its_documented_schema() {
    let (dir, mut server) = session("mcp-per-tool");
    server.initialize();
    let listed = server.request("tools/list", serde_json::json!({}));
    let tools = listed["result"]["tools"]
        .as_array()
        .expect("a tool list")
        .clone();
    let by_name = |name: &str| -> serde_json::Value {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not advertised: {tools:?}"))
            .clone()
    };
    assert_capture_get_info(&by_name("capture_get_info"));
    assert_packet_list(&by_name("packet_list"));
    assert_packet_get_detail(&by_name("packet_get_detail"));
    assert_packet_search(&by_name("packet_search"));
    assert_traffic_get_statistics(&by_name("traffic_get_statistics"));
    assert_flow_analyze(&by_name("flow_analyze"));
    assert_session_analyze(&by_name("session_analyze"));
    assert_task_get_status(&by_name("task_get_status"));
    assert_task_cancel(&by_name("task_cancel"));
    assert_anomaly_detect(&by_name("anomaly_detect"));
    assert_troubleshooting_analyze(&by_name("troubleshooting_analyze"));
    assert_evidence_get(&by_name("evidence_get"));
    assert_eq!(tools.len(), 12, "and nothing else is advertised: {tools:?}");
    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The shared per-tool shape: the description carries the phrase the tool guide
/// documents the tool by, the schema is an object, `required` names exactly the
/// arguments a call cannot do without, and the properties state nothing beyond
/// the contract's required and optional set.
fn assert_schema(
    tool: &serde_json::Value,
    name: &str,
    phrase: &str,
    required: &[&str],
    optional: &[&str],
) {
    assert_eq!(tool["name"], name);
    let description = tool["description"].as_str().unwrap_or_default();
    assert!(
        description.contains(phrase),
        "{name} describes itself by `{phrase}`: {description}"
    );
    assert_eq!(
        tool["inputSchema"]["type"], "object",
        "{name} states an argument schema"
    );
    let schema_required = tool["inputSchema"]["required"]
        .as_array()
        .unwrap_or_else(|| panic!("{name} names its required arguments"))
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        schema_required, required,
        "{name} requires exactly {required:?}"
    );
    let properties = tool["inputSchema"]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{name} enumerates its properties"));
    for argument in required.iter().chain(optional.iter()) {
        assert!(
            properties.contains_key(*argument),
            "{name} states `{argument}`: {properties:?}"
        );
    }
    assert_eq!(
        properties.len(),
        required.len() + optional.len(),
        "{name} states nothing beyond the contract: {properties:?}"
    );
}

/// MCP-001: one subject, nothing else.
fn assert_capture_get_info(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "capture_get_info",
        "PCAP/PCAPNG",
        &["capture_id"],
        &[],
    );
}

/// MCP-002: a page of summaries; the optional knobs a page may carry.
fn assert_packet_list(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "packet_list",
        "has_more is measured",
        &["capture_id"],
        &[
            "limit",
            "offset",
            "display_filter",
            "time_range",
            "endpoint",
        ],
    );
}

/// MCP-003: the subject plus the frame it names, with nothing optional.
fn assert_packet_get_detail(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "packet_get_detail",
        "nested layers",
        &["capture_id", "frame_number"],
        &[],
    );
}

/// MCP-004: the same page shape, driven by a filter the caller wrote.
fn assert_packet_search(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "packet_search",
        "display filter",
        &["capture_id"],
        &[
            "limit",
            "offset",
            "display_filter",
            "time_range",
            "endpoint",
        ],
    );
}

/// MCP-005: the statistics scope and its cut knobs.
fn assert_traffic_get_statistics(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "traffic_get_statistics",
        "folds into an 'other' row",
        &["capture_id"],
        &[
            "display_filter",
            "time_range",
            "group_by",
            "top_n",
            "record_limit",
            "endpoint",
        ],
    );
}

/// MCP-006: asynchronous by contract; the description says what the caller polls.
fn assert_flow_analyze(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "flow_analyze",
        "task identifier immediately",
        &["capture_id"],
        &[
            "display_filter",
            "grouping",
            "time_range",
            "endpoint",
            "top_n",
            "record_limit",
        ],
    );
}

/// MCP-007: synchronous by contract (SD-010 §6.4), and the description says why.
fn assert_session_analyze(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "session_analyze",
        "synchronously",
        &["capture_id"],
        &[
            "display_filter",
            "time_range",
            "endpoint",
            "top_n",
            "record_limit",
        ],
    );
}

/// MCP-008: one task id, nothing else.
fn assert_task_get_status(tool: &serde_json::Value) {
    assert_schema(tool, "task_get_status", "seven-state", &["task_id"], &[]);
}

/// MCP-009: one task id; the description names the cleanup it promises.
fn assert_task_cancel(tool: &serde_json::Value) {
    assert_schema(tool, "task_cancel", "reap", &["task_id"], &[]);
}

/// MCP-010: the detection scope, its rule knobs and the pending report it admits to.
fn assert_anomaly_detect(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "anomaly_detect",
        "stay null until",
        &["capture_id"],
        &[
            "display_filter",
            "time_range",
            "endpoint",
            "protocols",
            "anomaly_types",
            "profile",
            "top_n",
            "record_limit",
        ],
    );
}

/// MCP-011: the diagnosis scope; the description names INDETERMINATE by its word.
fn assert_troubleshooting_analyze(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "troubleshooting_analyze",
        "INDETERMINATE",
        &["capture_id"],
        &["display_filter", "time_range", "endpoint", "record_limit"],
    );
}

/// MCP-012: one evidence id and the three read-back switches.
fn assert_evidence_get(tool: &serde_json::Value) {
    assert_schema(
        tool,
        "evidence_get",
        "frame locator",
        &["evidence_id"],
        &[
            "include_packet_details",
            "include_protocol_fields",
            "include_related_events",
        ],
    );
}

/// A refusal in the same envelope, naming the code and the bound it hit.
fn assert_refused(answer: &serde_json::Value, code: &str, needle: &str) {
    assert_eq!(
        answer["success"],
        serde_json::Value::Bool(false),
        "the call is refused: {answer}"
    );
    assert_eq!(
        answer["error"]["code"], code,
        "with the documented code: {answer}"
    );
    let rendered = format!(
        "{} {:?}",
        answer["error"]["message"], answer["error"]["details"]
    );
    assert!(
        rendered.contains(needle),
        "the refusal names `{needle}`: {rendered}"
    );
}

/// §13.2 argument bounds: a limit or offset outside the server's bounds is
/// refused before any engine work, in the envelope, with the violated bound
/// named in the details.
#[tokio::test]
async fn argument_bounds_are_refused_before_any_engine_work() {
    let (dir, mut server) = session("mcp-bounds");
    server.initialize();
    let subject = basic(&dir);

    let zero = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": subject, "limit": 0}),
    );
    assert_refused(&zero, "PCAP-001", "limit");

    let huge = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": subject, "limit": 1001}),
    );
    assert_refused(&huge, "PCAP-001", "max_page_size");
    assert!(
        huge["error"]["details"]["max_page_size"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "the bound itself is stated: {huge}"
    );

    let offset = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": subject, "offset": u64::MAX}),
    );
    assert_refused(&offset, "PCAP-001", "max_offset");

    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §13.2 result paging: `has_more` is measured by reading one record past the
/// page, and `continuation` names the offset that continues it, or is absent
/// when the page was the last one.
#[tokio::test]
async fn pagination_and_continuation_are_measured_not_estimated() {
    let (dir, mut server) = session("mcp-pagination");
    server.initialize();
    let subject = basic(&dir);

    let first = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": subject, "limit": 2}),
    );
    let rows = first["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a page of records: {first}"));
    assert_eq!(rows.len(), 2, "the page size is honoured");
    assert_eq!(first["data"]["pagination"]["returned"], 2);
    assert_eq!(first["data"]["pagination"]["has_more"], true);
    assert_eq!(
        first["data"]["pagination"]["continuation"], 2,
        "the next offset is named, not guessed: {first}"
    );

    let second = server.call_tool(
        "packet_list",
        serde_json::json!({"capture_id": subject, "limit": 2, "offset": 2}),
    );
    let rest = second["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("the continuation page: {second}"));
    assert_eq!(rest.len(), 1, "the third record is all that is left");
    assert_eq!(second["data"]["pagination"]["has_more"], false);
    assert!(
        second["data"]["pagination"]["continuation"].is_null(),
        "no continuation is offered past the end: {second}"
    );

    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §13.3: the error semantics stay distinguishable. A protocol failure answers
/// as a JSON-RPC error, not the envelope; an argument failure, a business
/// failure and an unknown task carry their own PCAP code; a stopped task is
/// answered as a success whose coverage is partial - and the sixth kind,
/// an INDETERMINATE diagnosis, is proven by the real-engine test below.
#[tokio::test]
async fn the_error_semantics_stay_distinguishable_across_their_kinds() {
    let (dir, mut server) = session_with("mcp-semantics", Some("2"));
    server.initialize();
    let subject = basic(&dir);

    // (1) MCP protocol-level error: outside the envelope entirely.
    let protocol = server.request("no/such/method", serde_json::json!({}));
    assert!(
        protocol["error"].is_object(),
        "an unknown method is a protocol error, not an envelope: {protocol}"
    );

    // (2) Tool argument validation: refused before any record is read.
    let argument = server.call_tool(
        "packet_get_detail",
        serde_json::json!({"capture_id": subject, "frame_number": 0}),
    );
    assert_refused(&argument, "PCAP-001", "frame");

    // (3) Business analysis failure: the committed malformed bytes are a format
    // problem, not an argument one.
    let malformed = dir.join("captures").join("malformed.pcap");
    let business = server.call_tool(
        "capture_get_info",
        serde_json::json!({"capture_id": malformed.display().to_string()}),
    );
    assert_refused(&business, "PCAP-004", "format");

    // (4) Analysis task not completed: a task that was never issued is reported
    // as not found, never invented into a state.
    let missing = server.call_tool(
        "task_get_status",
        serde_json::json!({"task_id": "task-never-issued"}),
    );
    assert_refused(&missing, "PCAP-007", "task");

    // (5) Analysis result incomplete: a stop is answered, its engine reaped and
    // the coverage it leaves behind is stated as partial (PCAP-011 semantics).
    let accepted = server.call_tool("flow_analyze", serde_json::json!({"capture_id": subject}));
    let task_id = accepted["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("flow_analyze accepted a task: {accepted}"))
        .to_owned();
    std::thread::sleep(Duration::from_millis(600));
    let cancelled = server.call_tool("task_cancel", serde_json::json!({"task_id": task_id}));
    assert!(
        cancelled["success"].as_bool().unwrap_or(false),
        "a stop is an answer, never a failure: {cancelled}"
    );
    assert_eq!(cancelled["data"]["status"], "cancelled");
    assert_eq!(
        cancelled["metadata"]["completeness"], "partial",
        "what the stop left behind is stated, not hidden: {cancelled}"
    );

    // (6) INDETERMINATE is not wrapped as a call failure: proven against a real
    // engine by `an_indeterminate_diagnosis_answers_successfully_not_as_a_failure`.
    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §13.4 workflow A, the quick check: capture_get_info → traffic_get_statistics
/// → packet_search, three synchronous tools whose answers a client can chain by
/// their envelopes alone.
#[tokio::test]
async fn workflow_a_quick_check_answers_three_tools_in_sequence() {
    let (dir, mut server) = session("mcp-workflow-a");
    server.initialize();
    let subject = basic(&dir);

    let info = server.call_tool(
        "capture_get_info",
        serde_json::json!({"capture_id": subject}),
    );
    assert_eq!(
        info["data"]["packet_count"].as_u64(),
        Some(3),
        "the engine counted its own records: {info}"
    );

    let stats = server.call_tool(
        "traffic_get_statistics",
        serde_json::json!({"capture_id": subject}),
    );
    assert_eq!(
        stats["data"]["totals"]["packets"].as_u64(),
        Some(3),
        "the statistics agree with the info step: {stats}"
    );

    let search = server.call_tool(
        "packet_search",
        serde_json::json!({"capture_id": subject, "display_filter": "ip", "limit": 3}),
    );
    assert_eq!(
        search["data"]["pagination"]["returned"].as_u64(),
        Some(3),
        "the search sees the same records: {search}"
    );

    // The three steps answer in the same envelope with a fresh correlation id
    // each, so a client can tell them apart and none needs hidden knowledge.
    let ids = [
        info["request_id"].as_str().unwrap_or_default().to_owned(),
        stats["request_id"].as_str().unwrap_or_default().to_owned(),
        search["request_id"].as_str().unwrap_or_default().to_owned(),
    ];
    assert!(
        ids.iter().all(|id| !id.is_empty()),
        "every step carries an id"
    );
    assert!(
        ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2],
        "each call gets its own correlation id: {ids:?}"
    );
    for answer in [&info, &stats, &search] {
        assert_eq!(
            answer["metadata"]["schema_version"], "1.0.0",
            "every step declares the schema it follows"
        );
    }

    server.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// §13.3's sixth semantics plus §13.4: where a supported TShark is installed,
/// a truncated capture diagnoses to INDETERMINATE and the tool call still
/// answers as a success - a limitation the capture caused is never wrapped as
/// a protocol or tool failure.
#[tokio::test]
async fn an_indeterminate_diagnosis_answers_successfully_not_as_a_failure() {
    let Some(engine) = installed_engine() else {
        eprintln!(
            "SKIP: no TShark found (set R_TSHARK_BINARY to run the §13.3 INDETERMINATE \
             semantics against tcp-truncated.pcap)"
        );
        return;
    };
    let dir = temp_dir("mcp-indeterminate");
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let mut server = Server::start(&captures, &engine, "mcp-indeterminate");
    server.initialize();
    let subject = dir
        .join("captures")
        .join("tcp-truncated.pcap")
        .display()
        .to_string();

    let accepted = server.call_tool(
        "troubleshooting_analyze",
        serde_json::json!({"capture_id": subject}),
    );
    assert!(
        accepted["success"].as_bool().unwrap_or(false),
        "the diagnosis was accepted: {accepted}"
    );
    let task_id = accepted["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("troubleshooting_analyze accepted a task: {accepted}"))
        .to_owned();
    let finished = await_task(&mut server, &task_id);
    assert_eq!(
        finished["data"]["status"].as_str(),
        Some("completed"),
        "the run ended and is reportable: {finished}"
    );

    let result = server.request(
        "resources/read",
        serde_json::json!({"uri": format!("pcap://tasks/{task_id}/result")}),
    );
    let text = result["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the diagnosis result is readable: {result}"));
    let report = serde_json::from_str::<serde_json::Value>(text)
        .unwrap_or_else(|failure| panic!("the diagnosis result is JSON ({failure}): {text}"));
    assert_eq!(
        report["success"],
        serde_json::Value::Bool(true),
        "INDETERMINATE rides inside a successful envelope, never as a call failure: {report}"
    );
    assert_eq!(
        report["data"]["overall_status"].as_str(),
        Some("INDETERMINATE"),
        "and the status is stated in the SD vocabulary: {report}"
    );
    assert_eq!(
        report["metadata"]["completeness"].as_str(),
        Some("partial"),
        "the truncated reading is what bounds the answer: {report}"
    );

    server.disconnect();
    let exit = server.wait_to_exit();
    assert!(exit.success(), "the run leaves no process behind: {exit}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// §13.4 workflow B, the TCP connection failure: the six-step chain from
/// capture_get_info through the asynchronous analyses to a cited, re-readable
/// piece of evidence, against a real engine where one is installed.
#[tokio::test]
async fn workflow_b_tcp_failure_travels_the_full_diagnosis_chain() {
    let Some(engine) = installed_engine() else {
        eprintln!(
            "SKIP: no TShark found (set R_TSHARK_BINARY to run the §13.4 workflow B \
             over tcp-failed-handshake.pcap)"
        );
        return;
    };
    let dir = temp_dir("mcp-workflow-b");
    let captures = dir.join("captures");
    std::fs::create_dir_all(&captures).expect("create the capture root");
    samples(&captures);
    let mut server = Server::start(&captures, &engine, "mcp-workflow-b");
    server.initialize();
    let subject = dir
        .join("captures")
        .join("tcp-failed-handshake.pcap")
        .display()
        .to_string();

    // Step 1: what the capture is.
    let info = server.call_tool(
        "capture_get_info",
        serde_json::json!({"capture_id": subject}),
    );
    assert!(
        info["success"].as_bool().unwrap_or(false),
        "the chain starts from a measured capture: {info}"
    );

    // Step 2: flow analysis, polled to its end.
    let flows = server.call_tool("flow_analyze", serde_json::json!({"capture_id": subject}));
    let flow_task = flows["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("flow_analyze accepted: {flows}"))
        .to_owned();
    await_task(&mut server, &flow_task);

    // Step 3: the session view answers synchronously.
    let sessions = server.call_tool(
        "session_analyze",
        serde_json::json!({"capture_id": subject}),
    );
    assert!(
        sessions["success"].as_bool().unwrap_or(false),
        "the sessions answer without a task: {sessions}"
    );

    // Step 4: the detection run.
    let detection = server.call_tool("anomaly_detect", serde_json::json!({"capture_id": subject}));
    let anomaly_task = detection["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("anomaly_detect accepted: {detection}"))
        .to_owned();
    await_task(&mut server, &anomaly_task);

    // Step 5: the diagnosis over the finished detection.
    let diagnosis = server.call_tool(
        "troubleshooting_analyze",
        serde_json::json!({"capture_id": subject}),
    );
    let diagnosis_task = diagnosis["data"]["task_id"]
        .as_str()
        .unwrap_or_else(|| panic!("troubleshooting_analyze accepted: {diagnosis}"))
        .to_owned();
    let finished = await_task(&mut server, &diagnosis_task);
    assert_eq!(
        finished["data"]["status"].as_str(),
        Some("completed"),
        "the diagnosis judged: {finished}"
    );

    // The chain's product: a localized conclusion whose hypotheses, findings
    // and timeline are readable, with evidence a client can ask for by id.
    let result = server.request(
        "resources/read",
        serde_json::json!({"uri": format!("pcap://tasks/{diagnosis_task}/result")}),
    );
    let text = result["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the diagnosis result is readable: {result}"));
    let report = serde_json::from_str::<serde_json::Value>(text)
        .unwrap_or_else(|failure| panic!("the diagnosis result is JSON ({failure}): {text}"));
    assert_eq!(
        report["data"]["overall_status"].as_str(),
        Some("FAULT_IDENTIFIED"),
        "a failed handshake is localized, not left indeterminate: {report}"
    );
    let hypotheses = report["data"]["hypotheses"]
        .as_array()
        .unwrap_or_else(|| panic!("the hypotheses are stated: {report}"));
    assert!(
        !hypotheses.is_empty(),
        "the diagnosis generated candidates: {report}"
    );
    let findings = report["data"]["findings"]
        .as_array()
        .unwrap_or_else(|| panic!("the findings are stated: {report}"));
    assert!(
        !findings.is_empty(),
        "one conclusion was localized: {report}"
    );
    assert_eq!(
        findings[0]["fault_domain"].as_str(),
        Some("NETWORK_PATH"),
        "an unanswered handshake names the path it died on: {report}"
    );

    // Step 6: the evidence the conclusion cites, read back by its id.
    let evidence_refs = report["data"]["evidence_refs"]
        .as_array()
        .unwrap_or_else(|| panic!("the citations are stated: {report}"));
    let cited = evidence_refs
        .first()
        .and_then(|row| row["evidence_id"].as_str())
        .unwrap_or_else(|| panic!("a citation carries its id: {report}"))
        .to_owned();
    let evidence = server.call_tool("evidence_get", serde_json::json!({"evidence_id": cited}));
    assert!(
        evidence["success"].as_bool().unwrap_or(false),
        "the cited evidence reads back: {evidence}"
    );
    assert_eq!(
        evidence["data"]["evidence_id"], cited,
        "and it is the same evidence the diagnosis cited"
    );

    server.disconnect();
    let exit = server.wait_to_exit();
    assert!(exit.success(), "the chain leaves no process behind: {exit}");
    let _ = std::fs::remove_dir_all(&dir);
}
