//! Machinery shared by the workspace-level security and protocol tests.
//!
//! Everything here exists to make one claim checkable from the outside: what the
//! server actually wrote, which process the operating system still knows about,
//! which arguments a child actually received. Nothing in this file decides a
//! policy; the assertions live in the tests that use it.
#![allow(dead_code)]

use crate::synth;
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

/// How long a scripted process is given to disappear before a test calls it a
/// leak. Generous on purpose: the claim being tested is that it does disappear.
const REAP_TIMEOUT: Duration = Duration::from_secs(3);

/// The repository root, which is where `config/` and `tests/` live.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("a crate sits inside crates/")
        .to_path_buf()
}

/// A fresh directory per test, so a leftover from an earlier run cannot decide
/// the outcome of this one.
pub fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r-tshark-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create a temporary directory");
    dir
}

/// Writes an executable script and returns its path.
pub fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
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

/// One fields-mode record, as `SUMMARY_FIELDS` would deliver it.
fn record_printf(number: u64) -> String {
    format!(
        "printf '{number}\\t1700000000.{number:06}\\t54\\t54\\tFrame:Ethernet:IPv4:TCP\\\
         t10.0.0.1\\t10.0.0.2\\n'\n"
    )
}

/// A stand-in engine that answers every question a scan asks of it.
///
/// It states a version, announces its own pid, prints `records` records and then
/// either leaves or stays. `announcer` scripts must be `exec`-safe: the process
/// the adapter supervises has to be the process that holds the pipes, or killing
/// the wrapper would prove nothing. `stay` is the shell argument that keeps the
/// engine alive long enough for a deadline or a cancellation to be observed.
pub fn engine(dir: &Path, name: &str, records: u64, stay: Option<&str>) -> PathBuf {
    let mut body = String::from("#!/bin/sh\n");
    body.push_str(
        "if [ \"$1\" = --version ]; then printf 'TShark (Wireshark) 2.4.0\\n'; exit 0; fi\n",
    );
    body.push_str(&format!(
        "printf '%s\\n' $$ > '{}'\n",
        dir.join(format!("{name}.pid")).display()
    ));
    body.push_str(&format!(
        "printf '%s\\n' \"$@\" > '{}'\n",
        dir.join(format!("{name}.argv")).display()
    ));
    for number in 1..=records {
        body.push_str(&record_printf(number));
        if let Some(seconds) = stay {
            body.push_str(&format!("sleep {seconds}\n"));
        }
    }
    body.push_str("exit 0\n");
    script(dir, name, &body)
}

/// The PID a scripted engine reported about itself, once it exists.
///
/// Only valid where the caller has already seen output: a blocking wait would
/// stop a current-thread runtime from ever running the task that starts the
/// engine. Use [`announced_pid`] when the process has not been observed yet.
pub fn reported_pid(dir: &Path, name: &str) -> u32 {
    wait_for_pid(&dir.join(format!("{name}.pid")), 300)
}

/// The PID of an engine that has not necessarily started yet, waiting on the
/// runtime rather than blocking it.
pub async fn announced_pid(dir: &Path, name: &str) -> u32 {
    let path = dir.join(format!("{name}.pid"));
    for _ in 0..600 {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                return pid;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the scripted engine never reported its pid");
}

fn wait_for_pid(path: &Path, polls: u32) -> u32 {
    for _ in 0..polls {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                return pid;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the scripted engine never reported its pid");
}

/// The argument vector a scripted engine actually received, one entry per line.
pub fn recorded_argv(dir: &Path, name: &str) -> Vec<String> {
    let path = dir.join(format!("{name}.argv"));
    for _ in 0..300 {
        if let Ok(text) = std::fs::read_to_string(&path) {
            return text.lines().map(str::to_owned).collect();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the scripted engine never recorded its arguments");
}

/// True while the operating system still knows the process.
///
/// A reaped child disappears from `ps`; a zombie would still be listed, which is
/// exactly the leak TECH-002 §6.3 forbids.
#[cfg(unix)]
pub fn alive(pid: u32) -> bool {
    let stated = pid.to_string();
    let output = std::process::Command::new("ps")
        .args(["-p", &stated])
        .output()
        .expect("ps is available on unix");
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .skip(1)
            .any(|line| line.contains(&stated))
}

/// Waits until the process is gone, or fails with the pid still running.
#[cfg(unix)]
pub async fn assert_reaped(pid: u32) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while alive(pid) {
        if std::time::Instant::now() >= deadline {
            panic!("process {pid} outlived its stop after {REAP_TIMEOUT:?} of patience");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Writes every committed sample into `dir` and returns their paths.
pub fn samples(dir: &Path) -> Vec<PathBuf> {
    synth::write_into(dir)
        .into_iter()
        .map(|fixture| dir.join(fixture.file))
        .collect()
}

/// The engine a test can drive for real, if this machine has one.
///
/// `R_TSHARK_BINARY` names it, which is how CI pins the version it means; with
/// no variable, a `tshark` on the PATH is used. `None` is the answer that lets a
/// test say it skipped instead of pretending it ran: the scripted engines stay
/// the default because a stand-in can promise an output a real engine cannot.
pub fn installed_engine() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("R_TSHARK_BINARY") {
        let path = PathBuf::from(explicit);
        return path.is_file().then_some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join("tshark"))
        .find(|candidate| candidate.is_file())
}

/// One JSON-RPC exchange with the server over its real stdio transport.
///
/// Stdout is read on a helper thread so a server that never answers makes this
/// test fail with a stated reason instead of hanging the whole suite. Stderr is
/// redirected to a file, because "stdout carries protocol only" can only be
/// proven by looking at the two separately.
pub struct Server {
    child: Child,
    /// `None` once the client has left, which is what closes the pipe.
    stdin: Option<ChildStdin>,
    replies: mpsc::Receiver<Option<String>>,
    stderr: PathBuf,
    next_id: i64,
}

impl Server {
    /// Starts the binary against one capture root and one scripted engine, at
    /// the verbosity a running client would see.
    pub fn start(captures: &Path, executable: &Path, tag: &str) -> Self {
        Self::start_at(captures, executable, tag, "debug", &[])
    }

    /// The same, with the log level and the process environment chosen by the
    /// caller. A test that claims something never reaches the log has to state
    /// at which verbosity it looked, because the transport library's own debug
    /// output echoes the request a client sent.
    pub fn start_at(
        captures: &Path,
        executable: &Path,
        tag: &str,
        level: &str,
        envs: &[(&str, &str)],
    ) -> Self {
        let log = temp_dir(&format!("{tag}-stderr"));
        let stderr_path = log.join("server.log");
        let stderr = std::fs::File::create(&stderr_path).expect("open the log file");
        let mut command = Command::new(env!("CARGO_BIN_EXE_pcap-mcp-server"));
        command.args([
            "--config",
            &repo_root()
                .join("config/default.toml")
                .display()
                .to_string(),
            "--root",
            &captures.display().to_string(),
            "--tshark",
            &executable.display().to_string(),
            "--log-level",
            level,
        ]);
        for (key, value) in envs {
            command.env(*key, *value);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("the built server binary starts");
        let stdin = child.stdin.take().expect("stdin is piped");
        let stdout = child.stdout.take().expect("stdout is piped");
        let (sender, replies) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                // A line per message, because that is how the transport frames
                // them; an empty read is the server closing stdout.
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        let _ = sender.send(None);
                        break;
                    }
                    Ok(_) => {
                        if sender.send(Some(line)).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            child,
            stdin: Some(stdin),
            replies,
            stderr: stderr_path,
            next_id: 0,
        }
    }

    /// The MCP handshake every later message depends on.
    pub fn initialize(&mut self) -> serde_json::Value {
        let reply = self.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "20250618",
                "capabilities": {},
                "clientInfo": {"name": "r-tshark-smoke", "version": env!("CARGO_PKG_VERSION")},
            }),
        );
        assert!(
            reply.get("result").is_some(),
            "initialize was not accepted: {reply}"
        );
        self.notify("notifications/initialized");
        reply
    }

    /// Sends one line, exactly as a client would.
    pub fn send(&mut self, text: &str) {
        let stdin = self.stdin.as_mut().expect("the client is connected");
        writeln!(stdin, "{text}").expect("the server's stdin is open");
        stdin.flush().expect("the line was flushed");
    }

    /// Reads one framed message, failing loudly rather than waiting forever.
    pub fn receive(&mut self) -> serde_json::Value {
        match self
            .replies
            .recv_timeout(Duration::from_secs(30))
            .expect("a stdout line within 30s")
        {
            Some(line) => serde_json::from_str(line.trim())
                .unwrap_or_else(|failure| panic!("stdout is not JSON-RPC: {failure}: {line}")),
            None => panic!("the server closed stdout before answering"),
        }
    }

    /// One request and its reply.
    pub fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(
            &serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
                .to_string(),
        );
        loop {
            let reply = self.receive();
            // A notification or a server-initiated message may interleave; only
            // an answer carrying this id ends the exchange.
            if reply.get("id").and_then(serde_json::Value::as_i64) == Some(id) {
                return reply;
            }
        }
    }

    /// One notification, which by protocol gets no answer.
    pub fn notify(&mut self, method: &str) {
        self.send(
            &serde_json::json!({"jsonrpc": "2.0", "method": method, "params": {}}).to_string(),
        );
    }

    /// Calls one tool and returns the rendered text of its first content block.
    pub fn call_tool(&mut self, name: &str, arguments: serde_json::Value) -> serde_json::Value {
        let reply = self.request(
            "tools/call",
            serde_json::json!({"name": name, "arguments": arguments}),
        );
        let result = reply
            .get("result")
            .cloned()
            .unwrap_or_else(|| panic!("{name} returned no result: {reply}"));
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{name} answered with no text: {result}"));
        serde_json::from_str(text).unwrap_or_else(|failure| {
            panic!("{name} rendered text that is not the envelope ({failure}): {text}")
        })
    }

    /// Everything the server wrote to stderr so far.
    pub fn log(&mut self) -> String {
        std::fs::read_to_string(&self.stderr).unwrap_or_default()
    }

    /// Closes the protocol channel, which is how a real client disconnects.
    pub fn disconnect(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.flush();
        }
    }

    /// Waits for the process to leave on its own, reporting its exit.
    pub fn wait_to_exit(&mut self) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            match self.child.try_wait().expect("the child is our own") {
                Some(status) => return status,
                None if std::time::Instant::now() >= deadline => {
                    let _ = self.child.kill();
                    panic!("the server stayed alive past the stop it was asked for");
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    /// Sends the server the signal an operator would use to stop it.
    #[cfg(unix)]
    pub fn signal(&self, name: &str) {
        let stated = self.child.id().to_string();
        let status = Command::new("kill")
            .args([name, &stated])
            .status()
            .expect("kill is available on unix");
        assert!(status.success(), "{name} did not reach process {stated}");
    }

    /// Kills the server if it is still running, so no test leaks a process.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}
