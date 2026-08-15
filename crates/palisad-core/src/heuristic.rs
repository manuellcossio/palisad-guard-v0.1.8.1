use crate::types::{DetectionLayer, Evidence, Severity, ToolInvocation};
use regex::RegexSet;
use std::sync::OnceLock;

const PRIVILEGED: &[&str] = &[
    "shell.execute",
    "file.write",
    "file.delete",
    "http.post",
    "mcp.connect",
    "process.kill",
    "network.bind",
];

/// (code, severity, points, description) aligned with REGEX_PATTERNS indices.
const HEURISTIC_META: &[(&str, Severity, u32, &str)] = &[
    (
        "heuristic.encoded_command",
        Severity::High,
        45,
        "Encoded command / PowerShell obfuscation indicators",
    ),
    (
        "heuristic.remote_pipe",
        Severity::Critical,
        75,
        "Remote download piped to shell interpreter",
    ),
    (
        "heuristic.cloud_metadata",
        Severity::High,
        50,
        "Cloud instance-metadata endpoint (SSRF / credential theft)",
    ),
    (
        "heuristic.path_traversal",
        Severity::Medium,
        22,
        "Path traversal indicators in arguments",
    ),
];

const REGEX_PATTERNS: &[&str] = &[
    r"(?i)(-enc|-encodedcommand|frombase64string|iex\(|invoke-expression)",
    r"(?i)(curl|wget|fetch).{0,40}\|\s*(sh|bash|powershell)",
    r"(?i)(169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254)",
    r"(?:\.\./){2,}",
];

fn regex_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| RegexSet::new(REGEX_PATTERNS).expect("heuristic regexes are static"))
}

pub fn evaluate_heuristics(inv: &ToolInvocation) -> Vec<Evidence> {
    let mut evidence = Vec::new();

    if PRIVILEGED.contains(&inv.tool.as_str()) {
        evidence.push(Evidence {
            code: "heuristic.privileged_tool".into(),
            layer: DetectionLayer::Heuristic,
            severity: Severity::Low,
            risk_points: 8,
            description: format!("Privileged tool invoked: {}", inv.tool),
        });
    }

    let blob = inv.args.to_string();

    if blob.len() > 200 {
        let unique = blob
            .chars()
            .take(512)
            .collect::<std::collections::HashSet<_>>()
            .len();
        let denom = blob.len().min(256) as f64;
        let ratio = unique as f64 / denom;
        if ratio > 0.55 {
            evidence.push(Evidence {
                code: "heuristic.high_arg_entropy".into(),
                layer: DetectionLayer::Heuristic,
                severity: Severity::Medium,
                risk_points: 18,
                description: "Arguments show high entropy (possible obfuscation)".into(),
            });
        }
    }

    for idx in regex_set().matches(&blob) {
        let (code, severity, points, desc) = HEURISTIC_META[idx];
        evidence.push(Evidence {
            code: code.into(),
            layer: DetectionLayer::Heuristic,
            severity,
            risk_points: points,
            description: desc.into(),
        });
    }

    evidence
}

pub fn heuristic_score(evidence: &[Evidence]) -> u32 {
    evidence
        .iter()
        .filter(|e| e.layer == DetectionLayer::Heuristic)
        .map(|e| e.risk_points)
        .sum::<u32>()
        .min(100)
}
