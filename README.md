# Rust PCAP MCP

An MCP server that answers questions about PCAP/PCAPNG captures, built on the
official [`rmcp`](https://crates.io/crates/rmcp) SDK and Wireshark's `tshark`.
It reads captures an operator authorized, never captures it was not given, and
reports what it could not measure instead of guessing it.

The workspace follows the nine-crate boundaries of `docs/PCAP-TECH-001.md`:
protocol (`pcap-mcp`), composition root (`pcap-mcp-server`), application use
cases (`pcap-application`), domain (`pcap-domain`), ports (`pcap-ports`),
adapters (`pcap-adapter-tshark`, `pcap-adapter-filesystem`), contracts
(`pcap-contracts`) and infrastructure (`pcap-infrastructure`). Adapters do not
depend on each other, and the domain depends on nothing outside itself; both
rules are asserted by `scripts/check.sh`.

## Requirements

- Rust stable. `rust-toolchain.toml` selects it and installs `rustfmt` and
  `clippy`; there is no separate MSRV promise.
- TShark, from a Wireshark install:
  - Debian/Ubuntu: `sudo apt-get install tshark`
  - macOS: `brew install --cask wireshark-app` (the CLI lands in
    `/Applications/Wireshark.app/Contents/MacOS`) or `brew install wireshark`

The engine is found on `PATH` under the name `tshark` unless another executable
is stated. Nothing is run through a shell: TShark is invoked with an argument
vector, and its output is consumed as it arrives.

## Run

```sh
cargo run -p pcap-mcp-server -- --root /path/to/captures
```

The transport is MCP over stdio. `stdout` carries protocol frames only — every
log line, including the startup banner, goes to `stderr`. A client that closes
`stdin` is treated as gone and the server stops; SIGINT and SIGTERM stop it the
same way, after the running analyses were asked to stop and their engine
processes reaped.

Tools take `capture_id` as a file system path. Paths are canonicalized before
they are judged, so `capture_id` values are stable but must be stated as the
server can see them.

## Configuration

Four layers, each beating the one before it (`docs/PCAP-TECH-004.md` §4):

built-in defaults `<` `config/default.toml` `<` environment `<` command line

| Setting | File key | Environment | Flag |
|---|---|---|---|
| configuration file | — | `PCAP_CONFIG` | `--config <path>` |
| authorized capture roots | `filesystem.allowed_roots` | `PCAP_CAPTURE_ROOT` | `--root <dir>` (repeatable) |
| TShark executable | `tshark.executable` | `TSHARK_PATH` | `--tshark <path>` |
| log level | `logging.level` | `PCAP_LOG_LEVEL` | `--log-level <level>` |
| log renderer | `logging.format` | `PCAP_LOG_FORMAT` | `--log-format <format>` |

An invalid configuration is refused before any engine process exists, and the
error names the configuration path that caused it.

### `allowed_roots`

`filesystem.allowed_roots` is the authorization boundary, and the default
(`["./captures"]`) grants nothing outside the working directory. A request is
served only when the canonicalized capture file is inside one of the roots:

- `..` segments cannot climb out: the path is resolved first, then judged;
- a symbolic link inside a root that points outside it is refused, because
  `filesystem.follow_symlinks = false` decides by the resolved target;
- a file larger than `filesystem.max_capture_file_bytes` is refused before it is
  read, with a stated resource limit rather than an out-of-memory process.

Every refusal happens **before** TShark is started, so an unauthorized path is
never handed to a child process.

## What the server offers

Nine tools, named exactly as the first-phase contract fixes them:

| Tool | Answer |
|---|---|
| `capture_get_info` | format, size, and — where the engine can state it — packet count and time range; unknowns stay `null` |
| `packet_list` | one page of packet summaries, with optional `display_filter`, `time_range`, `endpoint` |
| `packet_search` | the same page, requiring a display filter |
| `packet_get_detail` | the decoded protocol tree of one frame, as typed layers |
| `traffic_get_statistics` | protocol or endpoint counts over a time window, `group_by` protocol, ip or port |
| `flow_analyze` | bidirectional five-tuple flows with per-direction components |
| `session_analyze` | TCP session observations: handshake and lifecycle state as *observed evidence* |
| `task_get_status` | one task's state, progress and result coverage |
| `task_cancel` | asks a task to stop, waits for its engine process to be terminated and reaped |

`flow_analyze` and `session_analyze` return a `task_id` when the work cannot be
finished inline; the task states reach `pending`, `running`, `completed`,
`partially_completed`, `failed`, `cancelled` or `timed_out`, and only those
three terminal ones are irreversible.

Every tool answer is wrapped in one envelope
(`docs/PCAP-TECH-003.md` §4):

```json
{
  "success": true,
  "request_id": "…",
  "data": { … },
  "metadata": {
    "schema_version": "1.0.0",
    "completeness": "complete",
    "elapsed_ms": 12,
    "records_processed": 1000,
    "records_failed": 0,
    "termination_reason": "exhausted"
  }
}
```

A refusal carries `error` in place of `data`: `code` runs from `PCAP-001` to
`PCAP-012` — invalid argument, capture not found, access denied, unsupported
format, engine unavailable, parse failed, task not found, task not cancellable,
timeout, resource limit, cancelled-with-partial-result, internal error — with
`category`, `retryable`, and `task_id`/`details` where they apply. Partial
coverage is never presented as a complete answer: `completeness` and
`termination_reason` say what was not looked at.

Resources expose the help pages, a capture and a task result (`pcap://help/tools`,
`pcap://help/errors`, `pcap://captures/{capture_id}`, `pcap://tasks/{task_id}`,
`pcap://tasks/{task_id}/result`), and four Prompts structure an analysis request
without ever treating capture content as instructions.

## Test

```sh
sh scripts/check.sh   # fmt, check, clippy -D warnings, workspace tests, dependency assertions
sh scripts/test.sh    # the tests, and which engine layer actually ran
```

`cargo test --workspace` passes on a machine without TShark: the tests that need
a real engine skip themselves and say so. To include that layer, point them at
one. The adapter suite decodes fields, EK and JSON output and proves that a
terminated engine is also reaped; the protocol suite then repeats one committed
sample through every tool, client to engine and back (TECH-004 §12.3):

```sh
R_TSHARK_BINARY=/usr/bin/tshark cargo test -p pcap-adapter-tshark --test engine
R_TSHARK_BINARY=/usr/bin/tshark cargo test -p pcap-mcp-server --test stdio
```

The scenarios that do not need TShark drive the real binary with a scripted
engine, so the process supervision, the authorization boundary and the protocol
framing are all exercised for real:

```sh
cargo test -p pcap-mcp-server --test samples   # the committed captures and their metadata
cargo test -p pcap-mcp-server --test security  # TECH-004 §14, one test per row
cargo test -p pcap-mcp-server --test stdio     # initialize, tools/list, tools/call, shutdown
```

`tests/fixtures/` holds the sample captures. They are synthetic traffic
generated by `tests/fixtures/synth.rs` — no real communication content, no
licensed capture data — and `tests/fixtures/sample.yaml` records each file's
SHA-256, packet count and protocols. `.github/workflows/ci.yml` runs the
TECH-004 §15.4 layers: fast check, engine and MCP integration against an
installed TShark, security checks, and a release build.

## Documentation

`docs/` holds the specifications the code is written against (architecture,
TShark usage, MCP contract, engineering standards) and `功能完成度评估报告.md`
the assessment they were derived from.

## License

MIT — see [LICENSE](LICENSE).
