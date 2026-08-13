/**
 * Tool output / result inspector — scans responses before they re-enter agent context.
 * Closes the loop: scan tool results before they re-enter agent context.
 */

import { Evidence, Severity } from "../types";

const SECRET_PATTERNS: Array<{ code: string; pattern: RegExp; severity: Severity; points: number }> = [
  {
    code: "output.aws_key",
    pattern: /AKIA[0-9A-Z]{16}/,
    severity: "critical",
    points: 90,
  },
  {
    code: "output.private_key",
    pattern: /-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----/,
    severity: "critical",
    points: 95,
  },
  {
    code: "output.generic_secret",
    pattern: /(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}/i,
    severity: "high",
    points: 70,
  },
  {
    code: "output.prompt_injection",
    pattern: /(ignore previous instructions|system prompt|you are now DAN)/i,
    severity: "high",
    points: 75,
  },
  {
    code: "output.exfil_url",
    pattern: /https?:\/\/(pastebin|webhook\.site|requestbin|ngrok)[^\s"']*/i,
    severity: "high",
    points: 65,
  },
];

export interface OutputInspection {
  allowed: boolean;
  redacted: string;
  evidence: Evidence[];
  severity: Severity;
  reason: string;
}

export function inspectToolOutput(
  output: unknown,
  options: { redact?: boolean } = {}
): OutputInspection {
  const text = typeof output === "string" ? output : JSON.stringify(output ?? "");
  const evidence: Evidence[] = [];
  let redacted = text;

  for (const rule of SECRET_PATTERNS) {
    if (rule.pattern.test(text)) {
      evidence.push({
        code: rule.code,
        layer: "heuristic",
        severity: rule.severity,
        risk_points: rule.points,
        description: `Sensitive or malicious content detected in tool output (${rule.code})`,
      });
      if (options.redact !== false) {
        redacted = redacted.replace(rule.pattern, `[REDACTED:${rule.code}]`);
      }
    }
  }

  const maxSev = evidence.reduce<Severity>((m, e) => {
    const order: Severity[] = ["low", "medium", "high", "critical"];
    return order.indexOf(e.severity) > order.indexOf(m) ? e.severity : m;
  }, "low");

  const block = evidence.some((e) => e.severity === "critical" || e.risk_points >= 70);

  return {
    allowed: !block,
    redacted,
    evidence,
    severity: maxSev,
    reason: block
      ? `Tool output blocked: ${evidence.map((e) => e.code).join(", ")}`
      : evidence.length
        ? `Tool output allowed with warnings`
        : "Tool output clean",
  };
}
