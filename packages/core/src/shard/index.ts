import { createHash } from "crypto";
import {
  ThreatShard,
  ShardType,
  Severity,
  ToolInvocation,
  ShardSource,
} from "../types";

export function generateShardId(content: string): string {
  const hash = createHash("sha256").update(content).digest("hex");
  return `shard_${hash.slice(0, 16)}`;
}

export function createShard(
  invocation: ToolInvocation,
  type: ShardType,
  severity: Severity,
  source: ShardSource = "local_detection"
): ThreatShard {
  const signatureContent = JSON.stringify({
    tool: invocation.tool,
    args: invocation.args,
  });

  return {
    id: generateShardId(signatureContent),
    version: 1,
    type,
    signature: {
      pattern: extractPattern(invocation),
      hash: createHash("sha256").update(signatureContent).digest("hex"),
      indicators: extractIndicators(invocation),
      tool: invocation.tool,
    },
    severity,
    confidence: 0.85,
    metadata: {
      source,
      created_at: new Date().toISOString(),
      ttl_seconds: 86400,
      reputation: source === "local_detection" ? 0.5 : undefined,
    },
  };
}

function extractPattern(invocation: ToolInvocation): string {
  const parts: string[] = [invocation.tool];
  for (const [key, value] of Object.entries(invocation.args)) {
    if (typeof value === "string") {
      parts.push(`${key}:${value.slice(0, 100)}`);
    }
  }
  return parts.join("|");
}

function extractIndicators(invocation: ToolInvocation): string[] {
  const indicators: string[] = [];
  for (const [key, value] of Object.entries(invocation.args)) {
    if (typeof value === "string" && value.length > 0) {
      indicators.push(`${key}=${value.slice(0, 50)}`);
    }
  }
  return indicators;
}

export function isShardExpired(shard: ThreatShard): boolean {
  const created = new Date(shard.metadata.created_at).getTime();
  const expires = created + shard.metadata.ttl_seconds * 1000;
  return Date.now() > expires;
}

export function matchShard(
  shard: ThreatShard,
  invocation: ToolInvocation
): boolean {
  if (isShardExpired(shard)) return false;

  const sig = shard.signature;

  if (sig.tool && sig.tool !== invocation.tool) return false;

  // Exact hash match is authoritative
  if (sig.hash) {
    const content = JSON.stringify({
      tool: invocation.tool,
      args: invocation.args,
    });
    const hash = createHash("sha256").update(content).digest("hex");
    if (hash === sig.hash) return true;
  }

  // Pattern match: treat as literal substring indicators, not raw regex,
  // unless explicitly prefixed with "re:"
  if (sig.pattern) {
    const argStr = JSON.stringify(invocation.args);
    if (sig.pattern.startsWith("re:")) {
      try {
        const regex = new RegExp(sig.pattern.slice(3), "i");
        if (regex.test(argStr) || regex.test(invocation.tool)) return true;
      } catch {
        return false;
      }
    } else {
      // Require tool match already handled; match if pattern indicators appear
      const needle = sig.pattern.toLowerCase();
      if (argStr.toLowerCase().includes(needle) || invocation.tool === sig.tool) {
        // Only count as match when hash also unavailable and indicators overlap
        if (sig.indicators?.length) {
          return sig.indicators.some((ind) =>
            argStr.toLowerCase().includes(ind.toLowerCase().slice(0, 40))
          );
        }
      }
    }
  }

  return false;
}

export function classifyShardType(tool: string, args: Record<string, unknown>): ShardType {
  const argStr = JSON.stringify(args).toLowerCase();

  if (/ignore previous|disregard|jailbreak|system prompt/.test(argStr)) {
    return "prompt_injection";
  }
  if (/curl|wget|pastebin|webhook/.test(argStr)) {
    return "data_exfiltration";
  }
  if (/sudo|chmod|chown|passwd|shadow/.test(argStr)) {
    return "privilege_escalation";
  }
  if (tool.startsWith("mcp.")) {
    return "mcp_poisoning";
  }
  return "tool_abuse";
}
