use serde::Serialize;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
pub struct AuditEvent<'a> {
    pub ts_ms: u128,
    pub request_id: Option<u64>,
    pub risk_score: u8,
    pub outcome: &'a str,
}

pub fn emit_audit(request_id: Option<u64>, risk_score: u8, outcome: &str) -> io::Result<()> {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let event = AuditEvent {
        ts_ms,
        request_id,
        risk_score,
        outcome,
    };
    let mut stderr = io::stderr().lock();
    serde_json::to_writer(&mut stderr, &event)?;
    writeln!(stderr)
}
