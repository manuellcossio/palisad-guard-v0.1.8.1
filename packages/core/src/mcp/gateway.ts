/**
 * MCP Gateway — allowlist, server pinning, and tool mediation for MCP servers.
 * Primary enterprise surface for agent supply-chain risk.
 */

import { createHash } from "crypto";
import { Evidence, Severity } from "../types";

export interface McpServerRecord {
  name: string;
  /** Expected content/binary hash of the MCP server package */
  pinned_hash?: string;
  allowed_tools: string[];
  trust_level: "trusted" | "untrusted" | "community";
  enabled: boolean;
}

export interface McpConnectRequest {
  server: string;
  url?: string;
  hash?: string;
  tools?: string[];
}

export interface McpDecision {
  allowed: boolean;
  reason: string;
  evidence: Evidence[];
  severity: Severity;
}

export class McpGateway {
  private servers = new Map<string, McpServerRecord>();

  register(server: McpServerRecord): void {
    this.servers.set(server.name, server);
  }

  registerMany(servers: McpServerRecord[]): void {
    for (const s of servers) this.register(s);
  }

  list(): McpServerRecord[] {
    return Array.from(this.servers.values());
  }

  evaluateConnect(req: McpConnectRequest): McpDecision {
    const evidence: Evidence[] = [];
    const record = this.servers.get(req.server);

    if (!record) {
      evidence.push({
        code: "mcp.unknown_server",
        layer: "policy",
        severity: "high",
        risk_points: 60,
        description: `MCP server "${req.server}" is not in the enterprise allowlist`,
      });
      return {
        allowed: false,
        reason: `Unknown MCP server: ${req.server}`,
        evidence,
        severity: "high",
      };
    }

    if (!record.enabled) {
      return {
        allowed: false,
        reason: `MCP server "${req.server}" is disabled`,
        evidence: [
          {
            code: "mcp.disabled",
            layer: "policy",
            severity: "medium",
            risk_points: 40,
            description: "Server disabled by policy",
          },
        ],
        severity: "medium",
      };
    }

    if (record.pinned_hash && req.hash && req.hash !== record.pinned_hash) {
      evidence.push({
        code: "mcp.hash_mismatch",
        layer: "policy",
        severity: "critical",
        risk_points: 90,
        description: "MCP server hash does not match pinned supply-chain hash (possible rug pull)",
      });
      return {
        allowed: false,
        reason: "MCP supply-chain hash mismatch",
        evidence,
        severity: "critical",
      };
    }

    if (record.trust_level === "untrusted") {
      evidence.push({
        code: "mcp.untrusted",
        layer: "heuristic",
        severity: "medium",
        risk_points: 25,
        description: "Connecting to untrusted MCP server — elevated monitoring",
      });
    }

    return {
      allowed: true,
      reason: `Allowed MCP server: ${req.server} (${record.trust_level})`,
      evidence,
      severity: "low",
    };
  }

  evaluateToolCall(server: string, tool: string): McpDecision {
    const record = this.servers.get(server);
    if (!record) {
      return {
        allowed: false,
        reason: `Unknown MCP server: ${server}`,
        evidence: [],
        severity: "high",
      };
    }
    if (
      record.allowed_tools.length > 0 &&
      !record.allowed_tools.includes(tool) &&
      !record.allowed_tools.includes("*")
    ) {
      return {
        allowed: false,
        reason: `Tool "${tool}" not permitlisted on MCP server "${server}"`,
        evidence: [
          {
            code: "mcp.tool_not_allowed",
            layer: "policy",
            severity: "high",
            risk_points: 55,
            description: `Tool ${tool} outside allowlist`,
          },
        ],
        severity: "high",
      };
    }
    return {
      allowed: true,
      reason: "MCP tool permitted",
      evidence: [],
      severity: "low",
    };
  }

  static hashManifest(manifest: unknown): string {
    return createHash("sha256").update(JSON.stringify(manifest)).digest("hex");
  }
}
