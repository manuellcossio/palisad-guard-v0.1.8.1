use crate::types::{DetectionLayer, Evidence, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputInspection {
    pub allowed: bool,
    pub redacted: String,
    pub evidence: Vec<Evidence>,
    pub severity: Severity,
    pub reason: String,
}

struct OutputRule {
    code: &'static str,
    re: Regex,
    severity: Severity,
    points: u32,
}

fn rules() -> &'static [OutputRule] {
    static RULES: OnceLock<Vec<OutputRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        [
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
        ]
        .into_iter()
        .map(|(code, pat, severity, points)| OutputRule {
            code,
            re: Regex::new(pat).expect("static output regex"),
            severity,
            points,
        })
        .collect()
    })
}

pub fn inspect_tool_output(output: &str) -> OutputInspection {
    let mut evidence = Vec::new();
    let mut redacted = output.to_string();

    for rule in rules() {
        if rule.re.is_match(output) {
            evidence.push(Evidence {
                code: rule.code.into(),
                layer: DetectionLayer::Heuristic,
                severity: rule.severity,
                risk_points: rule.points,
                description: format!("Sensitive content in tool output ({})", rule.code),
            });
            redacted = rule
                .re
                .replace_all(&redacted, format!("[REDACTED:{}]", rule.code))
                .into_owned();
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
                evidence
                    .iter()
                    .map(|e| e.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            "Tool output clean".into()
        },
        evidence,
        severity,
    }
}
