/**
 * Approval queue — human-in-the-loop for high-risk agent actions.
 * Enterprise control: risky tools wait for security officer decision.
 */

import { ToolInvocation, Severity } from "../types";
import { randomUUID } from "crypto";

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired";

export interface ApprovalRequest {
  id: string;
  tenant_id: string;
  session_id: string;
  agent_id: string;
  tool: string;
  args: Record<string, unknown>;
  severity: Severity;
  reason: string;
  risk_score: number;
  status: ApprovalStatus;
  created_at: string;
  expires_at: string;
  decided_by?: string;
  decided_at?: string;
  decision_note?: string;
}

export interface ApprovalQueueConfig {
  ttlMs: number;
  maxPending: number;
}

export class ApprovalQueue {
  private pending = new Map<string, ApprovalRequest>();
  private history: ApprovalRequest[] = [];
  private readonly config: ApprovalQueueConfig;

  constructor(config: Partial<ApprovalQueueConfig> = {}) {
    this.config = {
      ttlMs: config.ttlMs ?? 15 * 60_000,
      maxPending: config.maxPending ?? 500,
    };
  }

  enqueue(
    invocation: ToolInvocation,
    meta: {
      tenant_id: string;
      severity: Severity;
      reason: string;
      risk_score: number;
    }
  ): ApprovalRequest {
    this.expireStale();
    if (this.pending.size >= this.config.maxPending) {
      throw new Error("Approval queue saturated");
    }

    const now = Date.now();
    const req: ApprovalRequest = {
      id: `apr_${randomUUID()}`,
      tenant_id: meta.tenant_id,
      session_id: invocation.session_id,
      agent_id: invocation.agent_id ?? "unknown",
      tool: invocation.tool,
      args: invocation.args,
      severity: meta.severity,
      reason: meta.reason,
      risk_score: meta.risk_score,
      status: "pending",
      created_at: new Date(now).toISOString(),
      expires_at: new Date(now + this.config.ttlMs).toISOString(),
    };
    this.pending.set(req.id, req);
    return req;
  }

  decide(
    id: string,
    decision: "approved" | "denied",
    decidedBy: string,
    note?: string
  ): ApprovalRequest | undefined {
    const req = this.pending.get(id);
    if (!req || req.status !== "pending") return undefined;
    if (Date.now() > Date.parse(req.expires_at)) {
      req.status = "expired";
      this.pending.delete(id);
      this.history.push(req);
      return req;
    }
    req.status = decision;
    req.decided_by = decidedBy;
    req.decided_at = new Date().toISOString();
    req.decision_note = note;
    this.pending.delete(id);
    this.history.push(req);
    if (this.history.length > 5000) this.history.shift();
    return req;
  }

  get(id: string): ApprovalRequest | undefined {
    return this.pending.get(id) ?? this.history.find((h) => h.id === id);
  }

  listPending(tenantId?: string): ApprovalRequest[] {
    this.expireStale();
    const all = Array.from(this.pending.values());
    return tenantId ? all.filter((r) => r.tenant_id === tenantId) : all;
  }

  private expireStale(): void {
    const now = Date.now();
    for (const [id, req] of this.pending) {
      if (now > Date.parse(req.expires_at)) {
        req.status = "expired";
        this.pending.delete(id);
        this.history.push(req);
      }
    }
  }
}
