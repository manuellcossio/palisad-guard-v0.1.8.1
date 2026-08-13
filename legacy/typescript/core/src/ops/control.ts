/**
 * Emergency lockdown + readiness probes.
 */

export type LockdownMode = "normal" | "elevated" | "lockdown";

export class EmergencyControl {
  private mode: LockdownMode = "normal";
  private reason = "";
  private since = "";

  getMode(): { mode: LockdownMode; reason: string; since: string } {
    return { mode: this.mode, reason: this.reason, since: this.since };
  }

  setMode(mode: LockdownMode, reason = ""): void {
    this.mode = mode;
    this.reason = reason;
    this.since = new Date().toISOString();
  }

  /** In lockdown, only explicitly allowlisted tools pass. */
  allows(tool: string, allowlist: string[] = ["file.read", "http.get"]): boolean {
    if (this.mode === "normal") return true;
    if (this.mode === "elevated") {
      // Block privileged sinks in elevated mode
      return !["shell.execute", "http.post", "mcp.connect", "file.write"].includes(tool);
    }
    // full lockdown
    return allowlist.includes(tool);
  }
}

export interface ReadinessCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export function runSelfTest(deps: {
  policyRules: number;
  evaluate: (inv: {
    tool: string;
    args: Record<string, unknown>;
    session_id: string;
  }) => { allowed: boolean };
}): { ready: boolean; checks: ReadinessCheck[] } {
  const checks: ReadinessCheck[] = [];

  checks.push({
    name: "policy_loaded",
    ok: deps.policyRules > 0,
    detail: `${deps.policyRules} rules loaded`,
  });

  const allow = deps.evaluate({
    tool: "file.read",
    args: { path: "/tmp/palisad-self-test.txt" },
    session_id: "__self_test_allow__",
  });
  checks.push({
    name: "allow_safe_read",
    ok: allow.allowed === true,
    detail: allow.allowed ? "safe read permitted" : "safe read unexpectedly denied",
  });

  const deny = deps.evaluate({
    tool: "shell.execute",
    args: { command: "rm -rf /" },
    session_id: "__self_test_deny__",
  });
  checks.push({
    name: "deny_destructive",
    ok: deny.allowed === false,
    detail: deny.allowed ? "destructive command NOT blocked" : "destructive command blocked",
  });

  const ready = checks.every((c) => c.ok);
  return { ready, checks };
}
