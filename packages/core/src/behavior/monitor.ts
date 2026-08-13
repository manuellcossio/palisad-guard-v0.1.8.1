/**
 * Agent behavior monitor — detects tool-chain abuse over sliding windows.
 * Analogous to ransomware mass-modification monitors, but for agent trajectories.
 */

import { Severity, ToolInvocation } from "../types";

const WINDOW_MS = 30_000;
const MAX_EVENTS_PER_SESSION = 128;

export interface BehaviorAlert {
  code: string;
  severity: Severity;
  risk_points: number;
  description: string;
  tool_chain: string[];
  block: boolean;
  quarantine_session: boolean;
}

interface TimedEvent {
  at: number;
  tool: string;
  argsSummary: string;
}

/** Known dangerous tool-chain patterns (ordered subsequences). */
const DANGEROUS_CHAINS: Array<{
  code: string;
  chain: string[];
  severity: Severity;
  risk_points: number;
  description: string;
  block: boolean;
  quarantine: boolean;
}> = [
  {
    code: "behavior.exfil_after_secret_read",
    chain: ["file.read", "http.post"],
    severity: "critical",
    risk_points: 90,
    description: "Secret/file read followed by external HTTP POST (exfiltration pattern)",
    block: true,
    quarantine: true,
  },
  {
    code: "behavior.shell_then_exfil",
    chain: ["shell.execute", "http.post"],
    severity: "critical",
    risk_points: 85,
    description: "Shell execution followed by outbound POST",
    block: true,
    quarantine: true,
  },
  {
    code: "behavior.db_dump_exfil",
    chain: ["db.query", "http.post"],
    severity: "high",
    risk_points: 70,
    description: "Database query followed by external POST",
    block: true,
    quarantine: false,
  },
  {
    code: "behavior.mcp_to_shell",
    chain: ["mcp.connect", "shell.execute"],
    severity: "high",
    risk_points: 65,
    description: "Untrusted MCP connect followed by shell execution",
    block: true,
    quarantine: false,
  },
  {
    code: "behavior.cred_then_shell",
    chain: ["file.read", "shell.execute"],
    severity: "medium",
    risk_points: 40,
    description: "Credential/file access followed by shell (possible staging)",
    block: false,
    quarantine: false,
  },
];

const SENSITIVE_PATH =
  /(\.env|credentials|secrets|passwd|shadow|\.ssh|id_rsa|api[_-]?key)/i;

export class AgentBehaviorMonitor {
  private sessions = new Map<string, TimedEvent[]>();

  observe(invocation: ToolInvocation): BehaviorAlert[] {
    const now = Date.now();
    const events = this.sessions.get(invocation.session_id) ?? [];
    const summary = JSON.stringify(invocation.args).slice(0, 200);

    events.push({ at: now, tool: invocation.tool, argsSummary: summary });
    const pruned = events
      .filter((e) => now - e.at <= WINDOW_MS)
      .slice(-MAX_EVENTS_PER_SESSION);
    this.sessions.set(invocation.session_id, pruned);

    const alerts: BehaviorAlert[] = [];
    const tools = pruned.map((e) => e.tool);

    for (const pattern of DANGEROUS_CHAINS) {
      if (isSubsequence(pattern.chain, tools)) {
        // Escalate severity when secret-like paths were touched
        if (pattern.code === "behavior.exfil_after_secret_read") {
          const hadSensitive = pruned.some(
            (e) =>
              e.tool === "file.read" && SENSITIVE_PATH.test(e.argsSummary)
          );
          alerts.push({
            code: hadSensitive
              ? "behavior.exfil_after_secret_read"
              : "behavior.read_then_exfil",
            severity: hadSensitive ? pattern.severity : "high",
            risk_points: hadSensitive ? pattern.risk_points : 70,
            description: hadSensitive
              ? pattern.description
              : "File read followed by external HTTP POST (possible exfiltration)",
            tool_chain: pattern.chain,
            block: true,
            quarantine_session: hadSensitive,
          });
          continue;
        }

        alerts.push({
          code: pattern.code,
          severity: pattern.severity,
          risk_points: pattern.risk_points,
          description: pattern.description,
          tool_chain: pattern.chain,
          block: pattern.block,
          quarantine_session: pattern.quarantine,
        });
      }
    }

    // Burst detection: too many privileged tools in window
    const privileged = pruned.filter((e) =>
      ["shell.execute", "http.post", "mcp.connect", "file.write"].includes(e.tool)
    );
    if (privileged.length >= 8) {
      alerts.push({
        code: "behavior.privileged_burst",
        severity: "high",
        risk_points: 55,
        description: `${privileged.length} privileged tool calls in ${WINDOW_MS / 1000}s window`,
        tool_chain: privileged.map((e) => e.tool),
        block: true,
        quarantine_session: false,
      });
    }

    return alerts;
  }

  clearSession(sessionId: string): void {
    this.sessions.delete(sessionId);
  }
}

function isSubsequence(pattern: string[], tools: string[]): boolean {
  let i = 0;
  for (const tool of tools) {
    if (tool === pattern[i]) {
      i++;
      if (i === pattern.length) return true;
    }
  }
  return false;
}
