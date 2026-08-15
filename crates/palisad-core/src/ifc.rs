use crate::types::ToolInvocation;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

const MAX_SESSIONS: usize = 8_192;
const MAX_LABELS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLabel {
    Trusted,
    Untrusted,
    Secret,
    Public,
}

#[derive(Debug, Clone)]
pub struct IfcViolation {
    pub code: &'static str,
    pub description: String,
}

fn secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\.env|secret|password|token|api[_-]?key|id_rsa|shadow)")
            .expect("static ifc regex")
    })
}

#[derive(Default)]
pub struct InformationFlowMonitor {
    sessions: HashMap<String, Vec<TrustLabel>>,
}

impl InformationFlowMonitor {
    pub fn observe(&mut self, inv: &ToolInvocation) -> TrustLabel {
        let label = infer_label(&inv.tool, &inv.args.to_string());
        let labels = self.sessions.entry(inv.session_id.clone()).or_default();
        labels.push(label);
        if labels.len() > MAX_LABELS {
            let extra = labels.len() - MAX_LABELS;
            labels.drain(0..extra);
        }
        self.evict();
        label
    }

    pub fn check_sink(&self, session_id: &str, tool: &str) -> Option<IfcViolation> {
        let history = self.sessions.get(session_id)?;
        let has_secret = history.contains(&TrustLabel::Secret);
        if tool == "http.post" && has_secret {
            return Some(IfcViolation {
                code: "ifc.secret_to_network",
                description:
                    "Secret-labeled data observed in session cannot flow to http.post sink".into(),
            });
        }
        None
    }

    fn evict(&mut self) {
        if self.sessions.len() <= MAX_SESSIONS {
            return;
        }
        let extra = self.sessions.len() - MAX_SESSIONS;
        let keys: Vec<String> = self.sessions.keys().take(extra).cloned().collect();
        for k in keys {
            self.sessions.remove(&k);
        }
    }
}

fn infer_label(tool: &str, blob: &str) -> TrustLabel {
    if secret_re().is_match(blob) {
        return TrustLabel::Secret;
    }
    if matches!(tool, "file.read" | "db.query" | "http.get") {
        return TrustLabel::Untrusted;
    }
    TrustLabel::Public
}
