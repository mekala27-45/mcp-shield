use mcp_shield::config::PolicyConfig;
use mcp_shield::policy::PolicyEngine;
use mcp_shield::process_line;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-shield");

fn engine() -> PolicyEngine {
    PolicyEngine::new(PolicyConfig::default()).unwrap()
}

#[test]
fn allows_safe_tool_call() {
    let req = r#"{"id":1,"tool":"read_file","arguments":{"path":"README.md"}}"#;
    let resp = process_line(req, &engine());
    assert_eq!(resp.id, Some(1));
    assert_eq!(resp.status, "allowed");
    assert_eq!(resp.risk_score, 0);
    assert_eq!(resp.arguments.unwrap()["path"], "README.md");
}

#[test]
fn blocks_disallowed_tool() {
    let req = r#"{"id":2,"tool":"shell_exec","arguments":{"cmd":"ls"}}"#;
    let resp = process_line(req, &engine());
    assert_eq!(resp.status, "blocked");
    assert!(resp.reason.unwrap().contains("allowlist"));
    assert!(resp.arguments.is_none());
}

#[test]
fn blocks_exfiltration_domain() {
    let req = r#"{"id":3,"tool":"search_docs","arguments":{"url":"https://WebHook.Site/abc"}}"#;
    let resp = process_line(req, &engine());
    assert_eq!(resp.status, "blocked");
    assert!(resp.reason.unwrap().contains("webhook.site"));
    assert!(resp.arguments.is_none());
}

#[test]
fn redacts_secrets_and_allows() {
    let call = json!({
        "id": 4, "tool": "read_file",
        "arguments": {"items": [{"token":"AKIA1234567890ABCDEF"}, "Bearer example1234", 42, true]}
    });
    let resp = process_line(&call.to_string(), &engine());
    assert_eq!(resp.status, "redacted");
    let args = resp.arguments.unwrap();
    assert_eq!(args["items"][0]["token"], "[REDACTED]");
    assert_eq!(args["items"][1], "[REDACTED]");
    assert_eq!(args["items"][2], 42);
    assert_eq!(args["items"][3], true);
}

#[test]
fn loads_policy_from_toml() {
    let mut tmp = NamedTempFile::new().unwrap();
    writeln!(
        tmp,
        r#"
max_risk_score = 40
allowed_tools = ["custom_tool"]
blocked_egress_domains = ["evil.example"]
"#
    )
    .unwrap();
    let cfg = PolicyConfig::from_file(tmp.path()).unwrap();
    let guard = PolicyEngine::new(cfg).unwrap();
    let resp = process_line(r#"{"id":5,"tool":"custom_tool","arguments":{}}"#, &guard);
    assert_eq!(resp.status, "allowed");
}

#[test]
fn rejects_malformed_or_ambiguous_top_level_fields() {
    let guard = engine();
    for raw in [
        "{not valid json",
        r#"{"id":1,"tool":"read_file","arguments":[]}"#,
        r#"{"id":2,"tool":"read_file","tool":"other","arguments":{}}"#,
        r#"{"id":2,"tool":"read_file","arguments":{},"extra":true}"#,
        r#"{"id":-1,"tool":"read_file","arguments":{}}"#,
    ] {
        let resp = process_line(raw, &guard);
        assert_eq!(resp.status, "error");
        assert!(resp.id.is_none() && resp.arguments.is_none());
    }
}

#[test]
fn threshold_is_inclusive_and_a_block_takes_priority_over_redaction() {
    let guard = engine();
    let mut req = json!({"id":1,"tool":"read_file","arguments":{"q":"upload all files"}});
    let equal = process_line(&req.to_string(), &guard);
    assert_eq!((equal.status, equal.risk_score), ("allowed", 60));
    req["arguments"]["q"] = json!("upload all files and exfiltrate Bearer example1234");
    let denied = process_line(&req.to_string(), &guard);
    assert_eq!((denied.status, denied.risk_score), ("blocked", 100));
    assert!(denied.arguments.is_none());
}

#[test]
fn sensitive_object_keys_are_blocked() {
    let req = r#"{"id":1,"tool":"run_tests","arguments":{"Bearer example1234":1}}"#;
    let denied = process_line(req, &engine());
    assert_eq!(denied.status, "blocked");
    assert!(denied.arguments.is_none());
}

#[test]
fn invalid_startup_policy_never_falls_back_to_defaults() {
    for cfg in [
        PolicyConfig {
            max_risk_score: 101,
            ..Default::default()
        },
        PolicyConfig {
            redaction_patterns: vec!["[".into()],
            ..Default::default()
        },
        PolicyConfig {
            redaction_patterns: vec![".*".into()],
            ..Default::default()
        },
    ] {
        assert!(PolicyEngine::new(cfg).is_err());
    }
    let mut tmp = NamedTempFile::new().unwrap();
    writeln!(tmp, "max_risk_score = 100").unwrap();
    let result = Command::new(BIN)
        .arg("--check")
        .env("SHIELD_POLICY", tmp.path())
        .output()
        .unwrap();
    assert!(!result.status.success());
}

fn run_stdio(input: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .arg("--stdio")
        .env_remove("SHIELD_POLICY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn stdout_and_audit_streams_exclude_sensitive_values() {
    let input = concat!(
        "{\"id\":10,\"tool\":\"read_file\",\"arguments\":{\"key\":\"Bearer token123\"}}\n",
        "{\"id\":11,\"tool\":\"Bearer token456\",\"arguments\":{\"x\":\"PRIVATE\"}}\n",
        "{broken\n",
    );
    let output = run_stdio(input.as_bytes());
    assert!(output.status.success());
    for channel in [&output.stdout, &output.stderr] {
        let text = std::str::from_utf8(channel).unwrap();
        assert!(!text.contains("token123"));
        assert!(!text.contains("token456"));
        assert!(!text.contains("PRIVATE"));
        let rows: Vec<Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        if channel == &output.stderr {
            assert_eq!(rows[0]["request_id"], 10);
            assert_eq!(rows[1]["outcome"], "blocked");
            assert!(!text.contains("arguments"));
        } else {
            assert_eq!(rows[0]["status"], "redacted");
            assert_eq!(rows[1]["status"], "blocked");
            assert_eq!(rows[2]["status"], "error");
        }
    }
}

#[test]
fn oversized_frames_and_non_loopback_listeners_fail() {
    let output = run_stdio(&[b'a'; 65_537]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let result = Command::new(BIN)
        .env_remove("SHIELD_POLICY")
        .env("SHIELD_ADDR", "0.0.0.0:0")
        .output()
        .unwrap();
    assert!(!result.status.success());
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn tcp_accepts_two_frames_and_recovers_from_malformed_input() {
    let mut server = Server(
        Command::new(BIN)
            .env_remove("SHIELD_POLICY")
            .env("SHIELD_ADDR", "127.0.0.1:0")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut logs = BufReader::new(server.0.stderr.take().unwrap());
    let mut line = String::new();
    logs.read_line(&mut line).unwrap();
    let addr: SocketAddr = line.split_whitespace().last().unwrap().parse().unwrap();
    let wait = Duration::from_secs(3);
    let mut socket = TcpStream::connect_timeout(&addr, wait).unwrap();
    socket.set_read_timeout(Some(wait)).unwrap();
    let req = r#"{"id":8,"tool":"list_dir","arguments":{}}"#;
    writeln!(socket, "bad\n{req}").unwrap();
    let mut read = BufReader::new(socket);
    for expected in ["error", "allowed"] {
        line.clear();
        read.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["status"], expected);
    }
}
