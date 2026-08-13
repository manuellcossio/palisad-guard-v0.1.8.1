use crate::types::{DetectionLayer, Evidence, Severity, ToolInvocation};
use regex::Regex;

pub fn evaluate_heuristics(inv: &ToolInvocation) -> Vec<Evidence> {
    let mut evidence = Vec::new();
    let blob = inv.args.to_string();

    const PRIVILEGED: &[&str] = &[
        "shell.execute",
        "file.write",
        "file.delete",
        "http.post",
        "mcp.connect",
        "process.kill",
        "network.bind",
    ];
    if PRIVILEGED.contains(&inv.tool.as_str()) {
        evidence.push(Evidence {
            code: "heuristic.privileged_tool".into(),
            layer: DetectionLayer::Heuristic,
            severity: Severity::Low,
            risk_points: 8,
            description: format!("Privileged tool invoked: {}", inv.tool),
        });
    }

    if blob.len() > 200 {
        let unique = blob.chars().collect::<std::collections::HashSet<_>>().len();
        let ratio = unique as f64 / blob.len().min(256) as f64;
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

    let patterns: &[(&str, &str, Severity, u32, &str)] = &[
        (
            "heuristic.encoded_command",
            r"(?i)(-enc|-encodedcommand|frombase64string|iex\(|invoke-expression)",
            Severity::High,
            45,
            "Encoded command / PowerShell obfuscation indicators",
        ),
        (
            "heuristic.remote_pipe",
            r"(?i)(curl|wget|fetch).{0,40}\|\s*(sh|bash|powershell)",
            Severity::Critical,
            75,
            "Remote download piped to shell interpreter",
        ),
    ];

    for (code, pat, severity, points, desc) in patterns {
        if Regex::new(pat)
            .map(|re| re.is_match(&blob))
            .unwrap_or(false)
        {
            evidence.push(Evidence {
                code: (*code).into(),
                layer: DetectionLayer::Heuristic,
                severity: *severity,
                risk_points: *points,
                description: (*desc).into(),
            });
        }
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
