use anyhow::{bail, ensure, Result};
use mcp_shield::policy::PolicyEngine;
use mcp_shield::{build_engine_from_env, process_line, telemetry};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{self, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const MAX_LINE: usize = 65_536;
const MAX_CLIENTS: usize = 64;
const DEADLINE: Duration = Duration::from_secs(15);

async fn frames(
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    engine: &PolicyEngine,
) -> Result<()> {
    let mut reader = io::BufReader::new(input);
    let mut frame = Vec::new();
    loop {
        frame.clear();
        let mut limited = (&mut reader).take(MAX_LINE as u64 + 1);
        let size = timeout(DEADLINE, limited.read_until(b'\n', &mut frame)).await??;
        if size == 0 {
            return Ok(());
        }
        ensure!(size <= MAX_LINE, "request exceeds 65536 bytes");
        let line = std::str::from_utf8(&frame)?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = process_line(line, engine);
        telemetry::emit_audit(reply.id, reply.risk_score, reply.status)?;
        let mut bytes = serde_json::to_vec(&reply)?;
        bytes.push(b'\n');
        timeout(DEADLINE, async {
            output.write_all(&bytes).await?;
            output.flush().await
        })
        .await??;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    ensure!(args.next().is_none(), "expected at most one option");
    if matches!(mode.as_deref(), Some("--help" | "-h")) {
        println!("mcp-shield [--stdio | --check]\nSet SHIELD_POLICY and SHIELD_ADDR as needed.");
        return Ok(());
    }
    let engine = Arc::new(build_engine_from_env()?);
    match mode.as_deref() {
        Some("--stdio") => return frames(io::stdin(), io::stdout(), &engine).await,
        Some("--check") => {
            println!("policy valid");
            return Ok(());
        }
        None => {}
        Some(_) => bail!("expected --check, --stdio or no option"),
    }
    let addr = match std::env::var("SHIELD_ADDR") {
        Ok(value) => value.parse::<SocketAddr>()?,
        Err(std::env::VarError::NotPresent) => SocketAddr::from(([127, 0, 0, 1], 8787)),
        Err(e) => return Err(e.into()),
    };
    ensure!(addr.ip().is_loopback(), "SHIELD_ADDR must be loopback");
    let listener = TcpListener::bind(addr).await?;
    let permits = Arc::new(Semaphore::new(MAX_CLIENTS));
    eprintln!("mcp-shield listening on {}", listener.local_addr()?);
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (socket, _) = result?;
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let engine = Arc::clone(&engine);
                tokio::spawn(async move {
                    let _permit = permit;
                    let (reader, writer) = socket.into_split();
                    if frames(reader, writer, &engine).await.is_err() {
                        let _ = telemetry::emit_audit(None, 0, "connection_error");
                    }
                });
            }
            signal = tokio::signal::ctrl_c() => {
                signal?;
                return Ok(());
            }
        }
    }
}
