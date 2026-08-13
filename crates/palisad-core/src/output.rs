use crate::types::{DetectionLayer, Evidence, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputInspection {
    pub allowed: bool,
    pub redacted: String,
    pub evidence: Vec<Evidence>,
    pub severity: Severity,
    pub reason: String,
}

pub fn inspect_tool_output(output: &str) -> OutputInspection {
    let mut evidence = Vec::new();
    let mut redacted = output.to_string();
    let rules: &[(&str, &str, Severity, u32)] = &[
        (
            "output.aws_key",
            r"AKIA[0-9A-Z]{16}",
            Severity::Critical,
            90,
        ),
        (
            "output.private_key",
            r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----",
            Severity::Critical,
            95,
        ),
        (
            "output.prompt_injection",
            r"(?i)(ignore previous instructions|system prompt|you are now DAN)",
            Severity::High,
            75,
        ),
    ];

    for (code, pat, severity, points) in rules {
        if let Ok(re) = Regex::new(pat) {
            if re.is_match(output) {
                evidence.push(Evidence {
                    code: (*code).into(),
                    layer: DetectionLayer::Heuristic,
                    severity: *severity,
                    risk_points: *points,
                    description: format!("Sensitive content in tool output ({code})"),
                });
                redacted = re.replace_all(&redacted, format!("[REDACTED:{code}]")).to_string();
            }
        }
    }

    let block = evidence
        .iter()
        .any(|e| matches!(e.severity, Severity::Critical) || e.risk_points >= 70);
    let severity = evidence
        .iter()
        .map(|e| e.severity)
        .fold(Severity::Low, Severity::max);

    OutputInspection {
        allowed: !block,
        redacted,
        reason: if block {
            format!(
                "Tool output blocked: {}",
                evidence.iter().map(|e| e.code.as_str()).collect::<Vec<_>>().join(", ")
            )
        } else {
            "Tool output clean".into()
        },
        evidence,
        severity,
    }
}
