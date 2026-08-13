/**
 * Multi-tenant identity model for Palisad Guard control plane.
 */

export interface Tenant {
  id: string;
  name: string;
  created_at: string;
  plan: "free" | "team" | "enterprise";
  settings: TenantSettings;
}

export interface TenantSettings {
  default_action: "allow" | "deny";
  require_approval_above: "medium" | "high" | "critical";
  mesh_enabled: boolean;
  retention_days: number;
}

export interface AgentRegistration {
  id: string;
  tenant_id: string;
  name?: string;
  version: string;
  hostname?: string;
  labels: Record<string, string>;
  last_seen: string;
  status: "online" | "stale" | "offline";
  policy_version?: string;
  shard_count?: number;
}

export interface ApiKey {
  id: string;
  tenant_id: string;
  label: string;
  /** sha256 of secret — never store plaintext */
  key_hash: string;
  created_at: string;
  last_used_at?: string;
  scopes: Array<"read" | "write" | "admin" | "approve">;
}

export const DEFAULT_TENANT_SETTINGS: TenantSettings = {
  default_action: "deny",
  require_approval_above: "critical",
  mesh_enabled: true,
  retention_days: 90,
};
