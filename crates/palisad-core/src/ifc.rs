use crate::types::ToolInvocation;
use regex::Regex;
use std::collections::HashMap;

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

#[derive(Default)]
pub struct InformationFlowMonitor {
    sessions: HashMap<String, Vec<TrustLabel>>,
}

impl InformationFlowMonitor {
    pub fn observe(&mut self, inv: &ToolInvocation) -> TrustLabel {
        let label = infer_label(&inv.tool, &inv.args.to_string());
        let labels = self.sessions.entry(inv.session_id.clone()).or_default();
        labels.push(label);
        if labels.len() > 64 {
            labels.remove(0);
        }
        label
    }

    pub fn check_sink(&self, session_id: &str, tool: &str) -> Option<IfcViolation> {
        let history = self.sessions.get(session_id)?;
        let has_secret = history.contains(&TrustLabel::Secret);
        if tool == "http.post" && has_secret {
            return Some(IfcViolation {
                code: "ifc.secret_to_network",
                description: "Secret-labeled data observed in session cannot flow to http.post sink"
                    .into(),
            });
        }
        None
    }
}

fn infer_label(tool: &str, blob: &str) -> TrustLabel {
    let re = Regex::new(r"(?i)(\.env|secret|password|token|api[_-]?key|id_rsa|shadow)").ok();
    if re.map(|r| r.is_match(blob)).unwrap_or(false) {
        return TrustLabel::Secret;
    }
    if matches!(tool, "file.read" | "db.query" | "http.get") {
        return TrustLabel::Untrusted;
    }
    TrustLabel::Public
}
