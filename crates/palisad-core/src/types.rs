use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardType {
    ToolAbuse,
    PromptInjection,
    McpPoisoning,
    DataExfiltration,
    PrivilegeEscalation,
    Anomaly,
    ToolChainAbuse,
    Behavioral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn points(self) -> u32 {
        match self {
            Severity::Low => 10,
            Severity::Medium => 25,
            Severity::High => 50,
            Severity::Critical => 80,
        }
    }

    pub fn max(self, other: Severity) -> Severity {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    fn rank(self) -> u8 {
        match self {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
            Severity::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Deny,
    Warn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardSource {
    LocalDetection,
    MeshPeer,
    ControlPlane,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionLayer {
    ExactHash,
    Policy,
    ShardMatch,
    Similarity,
    Heuristic,
    Behavior,
    SessionRisk,
    VerdictCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Clean,
    Suspicious,
    Malicious,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatShard {
    pub id: String,
    pub version: u32,
    #[serde(rename = "type")]
    pub kind: ShardType,
    pub signature: ShardSignature,
    pub severity: Severity,
    pub confidence: f64,
    pub metadata: ShardMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ShardSignature {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(default)]
    pub sketch: Vec<u32>,
    pub indicators: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardMetadata {
    pub source: ShardSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub ttl_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reputation: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyPack {
    pub version: String,
    pub default_action: Action,
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "match")]
    pub match_spec: MatchCriteria,
    pub action: Action,
    pub severity: Severity,
    #[serde(default)]
    pub shard_on_match: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MatchCriteria {
    #[serde(default)]
    pub tool: Option<ToolMatch>,
    #[serde(default)]
    pub args: Option<HashMap<String, ArgMatcher>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ToolMatch {
    One(String),
    Many { one_of: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArgMatcher {
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub one_of: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub tool: String,
    #[serde(default)]
    pub args: Value,
    pub session_id: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub code: String,
    pub layer: DetectionLayer,
    pub severity: Severity,
    pub risk_points: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationResult {
    pub action: Action,
    pub allowed: bool,
    pub disposition: Disposition,
    pub reason: String,
    pub matched_rules: Vec<String>,
    pub matched_shards: Vec<String>,
    pub risk_score: f64,
    pub severity: Severity,
    pub confidence: u8,
    pub evidence: Vec<Evidence>,
    pub layers_hit: Vec<DetectionLayer>,
    pub from_cache: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_shard: Option<ThreatShard>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionState {
    pub id: String,
    pub agent_id: String,
    pub started_at: DateTime<Utc>,
    pub risk_score: f64,
    pub invocation_count: u64,
    pub blocked_count: u64,
    pub shard_matches: Vec<String>,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub agent_id: String,
    pub tool: String,
    pub args: Value,
    pub action: Action,
    pub allowed: bool,
    pub reason: String,
    pub risk_score: f64,
    pub matched_rules: Vec<String>,
    pub matched_shards: Vec<String>,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers_hit: Vec<DetectionLayer>,
    #[serde(default)]
    pub from_cache: bool,
}

pub const RISK_BLOCK_ALL: f64 = 0.8;
