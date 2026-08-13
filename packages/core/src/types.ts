export type ShardType =
  | "tool_abuse"
  | "prompt_injection"
  | "mcp_poisoning"
  | "data_exfiltration"
  | "privilege_escalation"
  | "anomaly"
  | "tool_chain_abuse"
  | "behavioral";

export type Severity = "low" | "medium" | "high" | "critical";
export type Action = "allow" | "deny" | "warn";
export type ShardSource = "local_detection" | "mesh_peer" | "control_plane";

export type DetectionLayer =
  | "exact_hash"
  | "policy"
  | "shard_match"
  | "similarity"
  | "heuristic"
  | "behavior"
  | "session_risk"
  | "verdict_cache";

export type Disposition = "clean" | "suspicious" | "malicious" | "error";

export interface ThreatShard {
  id: string;
  version: number;
  type: ShardType;
  signature: ShardSignature;
  severity: Severity;
  confidence: number;
  metadata: ShardMetadata;
}

export interface ShardSignature {
  pattern?: string;
  hash?: string;
  /** MinHash-style sketch for near-duplicate matching */
  sketch?: number[];
  indicators: string[];
  tool?: string;
  /** Ordered tool-chain pattern, e.g. ["file.read", "http.post"] */
  tool_chain?: string[];
}

export interface ShardMetadata {
  source: ShardSource;
  source_id?: string;
  created_at: string;
  ttl_seconds: number;
  reputation?: number;
}

export interface PolicyPack {
  version: string;
  default_action: Action;
  rules: PolicyRule[];
}

export interface PolicyRule {
  id: string;
  description?: string;
  match: MatchCriteria;
  action: Action;
  severity: Severity;
  shard_on_match?: boolean;
}

export interface MatchCriteria {
  tool?: string | { one_of: string[] };
  args?: Record<string, ArgMatcher>;
}

export interface ArgMatcher {
  pattern?: string;
  one_of?: string[];
  _any?: { pattern: string };
}

export interface ToolInvocation {
  tool: string;
  args: Record<string, unknown>;
  session_id: string;
  agent_id?: string;
  tenant_id?: string;
  timestamp?: string;
}

export interface TrajectoryEvent {
  tool: string;
  action: Action;
  severity: Severity;
  timestamp: string;
  rule_id?: string;
  shard_id?: string;
  layer?: DetectionLayer;
}

export interface SessionState {
  id: string;
  agent_id: string;
  started_at: string;
  risk_score: number;
  invocation_count: number;
  blocked_count: number;
  shard_matches: string[];
  trajectory: TrajectoryEvent[];
  /** Session quarantined after critical tool-chain abuse */
  quarantined?: boolean;
}

export interface Evidence {
  code: string;
  layer: DetectionLayer;
  severity: Severity;
  risk_points: number;
  description: string;
}

export interface EvaluationResult {
  action: Action;
  allowed: boolean;
  disposition: Disposition;
  reason: string;
  matched_rules: string[];
  matched_shards: string[];
  risk_score: number;
  severity: Severity;
  confidence: number;
  evidence: Evidence[];
  layers_hit: DetectionLayer[];
  from_cache: boolean;
  new_shard?: ThreatShard;
  elapsed_ms: number;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  session_id: string;
  agent_id: string;
  tool: string;
  args: Record<string, unknown>;
  action: Action;
  allowed: boolean;
  reason: string;
  risk_score: number;
  matched_rules: string[];
  matched_shards: string[];
  severity: Severity;
  disposition?: Disposition;
  evidence?: Evidence[];
  layers_hit?: DetectionLayer[];
  from_cache?: boolean;
}

export const SEVERITY_MULTIPLIER: Record<Severity, number> = {
  low: 1.0,
  medium: 2.0,
  high: 4.0,
  critical: 8.0,
};

export const RISK_THRESHOLDS = {
  ELEVATED_LOGGING: 0.3,
  REQUIRE_APPROVAL: 0.6,
  BLOCK_ALL: 0.8,
};

export const SEVERITY_POINTS: Record<Severity, number> = {
  low: 10,
  medium: 25,
  high: 50,
  critical: 80,
};
