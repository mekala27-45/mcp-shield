use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub allowed_tools: HashSet<String>,
    pub blocked_egress_domains: HashSet<String>,
    pub max_risk_score: u8,
    #[serde(default = "default_redaction_patterns")]
    pub redaction_patterns: Vec<String>,
}

fn default_redaction_patterns() -> Vec<String> {
    vec![
        r"(?i)AKIA[0-9A-Z]{16}".into(),
        r"(?i)sk-[a-zA-Z0-9_-]{20,}".into(),
        r"(?i)ghp_[a-zA-Z0-9]{36}".into(),
        r"(?i)bearer\s+[a-z0-9\-._~+/]+=*".into(),
    ]
}

impl Default for PolicyConfig {
    fn default() -> Self {
        toml::from_str(include_str!("../config/policy.toml")).expect("valid bundled policy")
    }
}

impl PolicyConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file {}", path.display()))?;
        toml::from_str(&raw).context("invalid policy TOML")
    }
}
