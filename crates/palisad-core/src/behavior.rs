use crate::types::{Severity, ToolInvocation};
use regex::Regex;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOW_MS: u128 = 30_000;
const MAX_EVENTS: usize = 128;

#[derive(Debug, Clone)]
pub struct BehaviorAlert {
    pub code: &'static str,
    pub severity: Severity,
    pub risk_points: u32,
    pub description: String,
    pub tool_chain: Vec<String>,
    pub block: bool,
    pub quarantine_session: bool,
}

struct TimedEvent {
    at: u128,
    tool: String,
    args_summary: String,
}

pub struct BehaviorMonitor {
    sessions: HashMap<String, Vec<TimedEvent>>,
}

impl Default for BehaviorMonitor {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }
}

impl BehaviorMonitor {
    pub fn observe(&mut self, inv: &ToolInvocation) -> Vec<BehaviorAlert> {
        let now = now_ms();
        let summary = inv.args.to_string().chars().take(200).collect::<String>();
        let events = self
            .sessions
            .entry(inv.session_id.clone())
            .or_default();
        events.push(TimedEvent {
            at: now,
            tool: inv.tool.clone(),
            args_summary: summary,
        });
        events.retain(|e| now.saturating_sub(e.at) <= WINDOW_MS);
        if events.len() > MAX_EVENTS {
            let extra = events.len() - MAX_EVENTS;
            events.drain(0..extra);
        }

        let tools: Vec<&str> = events.iter().map(|e| e.tool.as_str()).collect();
        let mut alerts = Vec::new();

        if is_subsequence(&["file.read", "http.post"], &tools) {
            let sensitive = Regex::new(r"(?i)(\.env|credentials|secrets|passwd|shadow|\.ssh|id_rsa|api[_-]?key)")
                .ok();
            let had_sensitive = events.iter().any(|e| {
                e.tool == "file.read"
                    && sensitive
                        .as_ref()
                        .map(|re| re.is_match(&e.args_summary))
                        .unwrap_or(false)
            });
            alerts.push(BehaviorAlert {
                code: if had_sensitive {
                    "behavior.exfil_after_secret_read"
                } else {
                    "behavior.read_then_exfil"
                },
                severity: if had_sensitive {
                    Severity::Critical
                } else {
                    Severity::High
                },
                risk_points: if had_sensitive { 90 } else { 70 },
                description: if had_sensitive {
                    "Secret/file read followed by external HTTP POST (exfiltration pattern)"
                        .to_string()
                } else {
                    "File read followed by external HTTP POST (possible exfiltration)".to_string()
                },
                tool_chain: vec!["file.read".into(), "http.post".into()],
                block: true,
                quarantine_session: had_sensitive,
            });
        }

        if is_subsequence(&["shell.execute", "http.post"], &tools) {
            alerts.push(BehaviorAlert {
                code: "behavior.shell_then_exfil",
                severity: Severity::Critical,
                risk_points: 85,
                description: "Shell execution followed by outbound POST".into(),
                tool_chain: vec!["shell.execute".into(), "http.post".into()],
                block: true,
                quarantine_session: true,
            });
        }

        if is_subsequence(&["db.query", "http.post"], &tools) {
            alerts.push(BehaviorAlert {
                code: "behavior.db_dump_exfil",
                severity: Severity::High,
                risk_points: 70,
                description: "Database query followed by external POST".into(),
                tool_chain: vec!["db.query".into(), "http.post".into()],
                block: true,
                quarantine_session: false,
            });
        }

        alerts
    }
}

fn is_subsequence(pattern: &[&str], tools: &[&str]) -> bool {
    let mut i = 0;
    for tool in tools {
        if i < pattern.len() && *tool == pattern[i] {
            i += 1;
            if i == pattern.len() {
                return true;
            }
        }
    }
    false
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
