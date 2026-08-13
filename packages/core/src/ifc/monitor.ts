/**
 * Information Flow Control — taint labels for agent data.
 * Prevents untrusted content from flowing into privileged sinks.
 */

export type TrustLabel = "trusted" | "untrusted" | "secret" | "public";

export interface LabeledValue {
  value: unknown;
  label: TrustLabel;
  source?: string;
}

const SINK_POLICY: Record<string, TrustLabel[]> = {
  // Privileged sinks cannot accept untrusted or secret without mediation
  "shell.execute": ["trusted", "public"],
  "http.post": ["trusted", "public"],
  "file.write": ["trusted", "public"],
  "mcp.connect": ["trusted"],
};

const SOURCE_HINTS: Array<{ pattern: RegExp; label: TrustLabel }> = [
  { pattern: /(\.env|secret|password|token|api[_-]?key|id_rsa|shadow)/i, label: "secret" },
  { pattern: /(http:\/\/|https:\/\/|user.?content|email|upload|rag)/i, label: "untrusted" },
];

export function inferLabel(tool: string, args: Record<string, unknown>): TrustLabel {
  const blob = `${tool} ${JSON.stringify(args)}`;
  for (const hint of SOURCE_HINTS) {
    if (hint.pattern.test(blob)) return hint.label;
  }
  if (tool === "file.read" || tool === "db.query" || tool === "http.get") {
    return "untrusted"; // external reads are untrusted by default
  }
  return "public";
}

export interface IfcViolation {
  code: string;
  description: string;
  source_label: TrustLabel;
  sink: string;
}

export class InformationFlowMonitor {
  private sessionLabels = new Map<string, TrustLabel[]>();

  observe(sessionId: string, tool: string, args: Record<string, unknown>): TrustLabel {
    const label = inferLabel(tool, args);
    const labels = this.sessionLabels.get(sessionId) ?? [];
    labels.push(label);
    if (labels.length > 64) labels.shift();
    this.sessionLabels.set(sessionId, labels);
    return label;
  }

  /**
   * Check whether current invocation would mix disallowed labels into a sink.
   */
  checkSink(sessionId: string, tool: string): IfcViolation | null {
    const allowed = SINK_POLICY[tool];
    if (!allowed) return null;

    const history = this.sessionLabels.get(sessionId) ?? [];
    const hasSecret = history.includes("secret");
    const hasUntrusted = history.includes("untrusted");

    if (tool === "http.post" && hasSecret) {
      return {
        code: "ifc.secret_to_network",
        description: "Secret-labeled data observed in session cannot flow to http.post sink",
        source_label: "secret",
        sink: tool,
      };
    }
    if (tool === "shell.execute" && hasUntrusted && hasSecret) {
      return {
        code: "ifc.untrusted_secret_to_shell",
        description: "Untrusted+secret context cannot flow into shell.execute",
        source_label: "secret",
        sink: tool,
      };
    }
    return null;
  }

  clear(sessionId: string): void {
    this.sessionLabels.delete(sessionId);
  }
}
