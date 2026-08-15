use crate::types::{DetectionLayer, Evidence, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerRecord {
    pub name: String,
    #[serde(default)]
    pub pinned_hash: Option<String>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default = "trusted")]
    pub trust_level: String,
    #[serde(default = "enabled_true")]
    pub enabled: bool,
}

fn trusted() -> String {
    "trusted".into()
}
fn enabled_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct McpDecision {
    pub allowed: bool,
    pub reason: String,
    pub evidence: Vec<Evidence>,
    pub severity: Severity,
}

#[derive(Default)]
pub struct McpGateway {
    servers: std::collections::HashMap<String, McpServerRecord>,
}

impl McpGateway {
    pub fn register(&mut self, server: McpServerRecord) {
        self.servers.insert(server.name.clone(), server);
    }

    pub fn list(&self) -> Vec<McpServerRecord> {
        self.servers.values().cloned().collect()
    }

    pub fn evaluate_connect(&self, server: &str, hash: Option<&str>) -> McpDecision {
        let Some(record) = self.servers.get(server) else {
            return McpDecision {
                allowed: false,
                reason: format!("Unknown MCP server: {server}"),
                evidence: vec![Evidence {
                    code: "mcp.unknown_server".into(),
                    layer: DetectionLayer::Policy,
                    severity: Severity::High,
                    risk_points: 60,
                    description: format!(
                        "MCP server \"{server}\" is not in the enterprise allowlist"
                    ),
                }],
                severity: Severity::High,
            };
        };
        if !record.enabled {
            return McpDecision {
                allowed: false,
                reason: format!("MCP server \"{server}\" is disabled"),
                evidence: vec![],
                severity: Severity::Medium,
            };
        }
        if let (Some(pinned), Some(got)) = (&record.pinned_hash, hash) {
            if pinned != got {
                return McpDecision {
                    allowed: false,
                    reason: "MCP supply-chain hash mismatch".into(),
                    evidence: vec![Evidence {
                        code: "mcp.hash_mismatch".into(),
                        layer: DetectionLayer::Policy,
                        severity: Severity::Critical,
                        risk_points: 90,
                        description: "MCP server hash does not match pinned supply-chain hash"
                            .into(),
                    }],
                    severity: Severity::Critical,
                };
            }
        }
        McpDecision {
            allowed: true,
            reason: format!("Allowed MCP server: {server}"),
            evidence: vec![],
            severity: Severity::Low,
        }
    }
}
