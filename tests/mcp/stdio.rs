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
