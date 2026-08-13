/**
 * Heuristic feature extraction for tool invocations.
 * Scores structural risk independent of explicit policy rules.
 */

import { Evidence, Severity, ToolInvocation } from "../types";

const PRIVILEGED_TOOLS = new Set([
  "shell.execute",
  "file.write",
  "file.delete",
  "http.post",
  "mcp.connect",
  "process.kill",
  "network.bind",
]);

const SUSPICIOUS_ARG_PATTERNS: Array<{ code: string; pattern: RegExp; severity: Severity; points: number; desc: string }> = [
  {
    code: "heuristic.base64_blob",
    pattern: /[A-Za-z0-9+/]{80,}={0,2}/,
    severity: "medium",
    points: 20,
    desc: "Large base64-like blob in arguments (possible encoded payload)",
  },
  {
    code: "heuristic.encoded_command",
    pattern: /(-enc|-encodedcommand|frombase64string|iex\(|invoke-expression)/i,
    severity: "high",
    points: 45,
    desc: "Encoded command / PowerShell obfuscation indicators",
  },
  {
    code: "heuristic.remote_pipe",
    pattern: /(curl|wget|fetch).{0,40}\|\s*(sh|bash|powershell)/i,
    severity: "critical",
    points: 75,
    desc: "Remote download piped to shell interpreter",
  },
  {
    code: "heuristic.localhost_exfil",
    pattern: /(127\.0\.0\.1|localhost).{0,20}(exfil|steal|dump)/i,
    severity: "medium",
    points: 25,
    desc: "Localhost referenced with exfiltration language",
  },
];

export function evaluateHeuristics(invocation: ToolInvocation): Evidence[] {
  const evidence: Evidence[] = [];
  const argStr = JSON.stringify(invocation.args);

  if (PRIVILEGED_TOOLS.has(invocation.tool)) {
    evidence.push({
      code: "heuristic.privileged_tool",
      layer: "heuristic",
      severity: "low",
      risk_points: 8,
      description: `Privileged tool invoked: ${invocation.tool}`,
    });
  }

  // Arg entropy proxy: very high unique-char ratio on long strings
  if (argStr.length > 200) {
    const unique = new Set(argStr).size;
    const ratio = unique / Math.min(argStr.length, 256);
    if (ratio > 0.55) {
      evidence.push({
        code: "heuristic.high_arg_entropy",
        layer: "heuristic",
        severity: "medium",
        risk_points: 18,
        description: "Arguments show high entropy (possible obfuscation)",
      });
    }
  }

  for (const rule of SUSPICIOUS_ARG_PATTERNS) {
    if (rule.pattern.test(argStr)) {
      evidence.push({
        code: rule.code,
        layer: "heuristic",
        severity: rule.severity,
        risk_points: rule.points,
        description: rule.desc,
      });
    }
  }

  return evidence;
}

export function heuristicScore(evidence: Evidence[]): number {
  return Math.min(
    100,
    evidence.filter((e) => e.layer === "heuristic").reduce((s, e) => s + e.risk_points, 0)
  );
}
