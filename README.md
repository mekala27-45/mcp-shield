# mcp-shield

I wanted to inspect an agent's tool request before handing it to an executor. This Rust service checks a tool allowlist, looks for risky phrases and blocked domains, and removes matching credentials from the arguments it returns.

The interface is one JSON object per line over standard I/O or loopback TCP. It accepts a compact tool request, not a complete MCP JSON-RPC session. An MCP client adapter can pass the tool name and arguments here before dispatch. The guard never invokes a tool.

[Policy](config/policy.toml) · [Integration tests](tests/shield_integration.rs) · [CI](https://github.com/mekala27-45/mcp-shield/actions/workflows/ci.yml)

## Try one request

Install Rust with rustup. The repository pins the compiler, direct dependencies and Cargo lockfile.

```sh
git clone https://github.com/mekala27-45/mcp-shield.git
cd mcp-shield
cargo run --locked --quiet -- --check
echo '{"id":1,"tool":"read_file","arguments":{"path":"README.md"}}' | cargo run --locked --quiet -- --stdio
```

The response on stdout is deterministic.

```json
{"id":1,"status":"allowed","risk_score":0,"arguments":{"path":"README.md"}}
```

A separate audit line on stderr contains the timestamp, request ID, score and outcome. It omits the raw tool name and arguments. The TCP server also writes a startup line with its listening address.

## Connect a client

Run `cargo run --locked --release` to listen at `127.0.0.1:8787`. Set `SHIELD_ADDR` to another numeric loopback address to change the listener. Set `SHIELD_POLICY` to a TOML file to replace the embedded policy. Run `--check` after a policy change and restart the process to load it.

```powershell
$env:SHIELD_ADDR = '127.0.0.1:8787'
$env:SHIELD_POLICY = 'config/policy.toml'
cargo run --locked -- --check
cargo run --locked --release
```

Use a nonnegative integer ID, an exact tool name and an arguments object. Send UTF-8 lines up to 65,536 bytes each, including the newline. The service caps TCP sessions at 64 and limits each frame read and response write to 15 seconds. Invalid UTF-8, an oversized frame or a timeout closes that stream. A malformed JSON request gets an error and the connection can continue.

| Status | Caller action |
| --- | --- |
| `allowed` | Dispatch the returned arguments if the caller's own authorization checks pass. |
| `redacted` | Use only the returned arguments. Matching strings become `[REDACTED]`. |
| `blocked` | Stop. The response has no arguments. |
| `error` | Reject malformed input. A missing response must also stop dispatch. |

## Decision order

1. [Decode](src/lib.rs) the request and [score](src/inspector.rs) its arguments. Each phrase contributes once. The score saturates at 100.
2. [Check policy](src/policy.rs). Reject unlisted tools, scores strictly greater than the configured maximum, and blocked domain text. A score of 60 passes a maximum of 60 if the other checks pass.
3. Walk nested objects and arrays. Replace a matching string as a unit. Block sensitive object keys to avoid name collisions. A block takes precedence over a redaction.
4. [Write the audit event](src/telemetry.rs) before sending the response. Audit I/O failure stops that request.

The domain check is a case-insensitive substring test. It can match a mention in prose and does not resolve hosts, redirects or encoded URLs. Phrase scoring and regular expressions are heuristics. Keep execution authorization, path restrictions and network controls in the downstream system. The TCP listener assumes trusted local clients.

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

The tests include process-level checks for stdout and stderr separation, an oversized frame, invalid configuration and a two-request exchange over an ephemeral TCP port.
