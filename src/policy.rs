use crate::config::PolicyConfig;
use anyhow::{ensure, Result};
use regex::RegexSet;
use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    RedactAndAllow,
    Block(String),
}

pub struct PolicyEngine {
    cfg: PolicyConfig,
    patterns: RegexSet,
    domains: Vec<String>,
}

impl PolicyEngine {
    pub fn new(cfg: PolicyConfig) -> Result<Self> {
        ensure!(cfg.max_risk_score <= 100, "risk threshold exceeds 100");
        for name in &cfg.allowed_tools {
            ensure!(!name.is_empty() && name.trim() == name, "invalid tool name");
        }
        let mut domains = Vec::new();
        for domain in &cfg.blocked_egress_domains {
            let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                !normalized.is_empty() && normalized.trim() == normalized,
                "invalid domain"
            );
            domains.push(normalized);
        }
        domains.sort();
        let patterns = RegexSet::new(&cfg.redaction_patterns)?;
        ensure!(!patterns.is_match(""), "pattern matches empty text");
        Ok(Self {
            cfg,
            patterns,
            domains,
        })
    }

    pub fn evaluate_tool_call(
        &self,
        tool_name: &str,
        arguments: &mut Value,
        score: u8,
    ) -> Decision {
        if !self.cfg.allowed_tools.contains(tool_name) {
            return Decision::Block("tool is not in allowlist".into());
        }
        if score > self.cfg.max_risk_score {
            return Decision::Block("risk score exceeds threshold".into());
        }
        let text = arguments.to_string().to_ascii_lowercase();
        for domain in &self.domains {
            if text.contains(domain) {
                return Decision::Block(format!("blocked egress target '{domain}'"));
            }
        }
        match self.redact(arguments) {
            Err(()) => Decision::Block("sensitive argument key".into()),
            Ok(true) => Decision::RedactAndAllow,
            Ok(false) => Decision::Allow,
        }
    }

    // Never rewrite serialized JSON. A matching object key cannot be replaced
    // without a possible collision, so fail closed on that request.
    fn redact(&self, value: &mut Value) -> Result<bool, ()> {
        let mut changed = false;
        match value {
            Value::String(s) if self.patterns.is_match(s) => {
                *s = "[REDACTED]".into();
                changed = true;
            }
            Value::Array(items) => {
                for item in items {
                    changed |= self.redact(item)?;
                }
            }
            Value::Object(map) => {
                for (key, item) in map {
                    if self.patterns.is_match(key) {
                        return Err(());
                    }
                    changed |= self.redact(item)?;
                }
            }
            _ => {}
        }
        Ok(changed)
    }
}
