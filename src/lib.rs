pub mod config;
pub mod inspector;
pub mod policy;
pub mod telemetry;

use config::PolicyConfig;
use policy::{Decision, PolicyEngine};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    pub id: u64,
    pub tool: String,
    pub arguments: Value,
}

#[derive(Debug, Serialize)]
pub struct ShieldResponse {
    pub id: Option<u64>,
    pub status: &'static str,
    pub risk_score: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
}

pub fn process_line(line: &str, engine: &PolicyEngine) -> ShieldResponse {
    let mut req = match serde_json::from_str::<ToolRequest>(line) {
        Ok(r) if r.arguments.is_object() => r,
        _ => {
            return ShieldResponse {
                id: None,
                status: "error",
                risk_score: 0,
                reason: Some("invalid tool request".into()),
                hits: Vec::new(),
                arguments: None,
            };
        }
    };
    let (risk_score, hits) = inspector::score_payload(&req.arguments.to_string());
    let (status, reason, arguments) =
        match engine.evaluate_tool_call(&req.tool, &mut req.arguments, risk_score) {
            Decision::Allow => ("allowed", None, Some(req.arguments)),
            Decision::RedactAndAllow => (
                "redacted",
                Some("sensitive pattern redacted".into()),
                Some(req.arguments),
            ),
            Decision::Block(reason) => ("blocked", Some(reason), None),
        };
    ShieldResponse {
        id: Some(req.id),
        status,
        risk_score,
        reason,
        hits,
        arguments,
    }
}

pub fn build_engine_from_env() -> anyhow::Result<PolicyEngine> {
    let cfg = match std::env::var_os("SHIELD_POLICY") {
        Some(path) => PolicyConfig::from_file(path)?,
        None => PolicyConfig::default(),
    };
    PolicyEngine::new(cfg)
}
