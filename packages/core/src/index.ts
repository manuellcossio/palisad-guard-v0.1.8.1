import { parse } from "yaml";
import { readFileSync } from "fs";
import { PolicyPack } from "./types";
import { PolicyEvaluator } from "./evaluator";
import { DetectionCascade } from "./cascade";

export * from "./types";
export { PolicyEvaluator } from "./evaluator";
export type { PolicyMatch } from "./evaluator";
export { RiskScorer } from "./risk/scorer";
export {
  createShard,
  matchShard,
  generateShardId,
  isShardExpired,
  classifyShardType,
} from "./shard";
export { DetectionCascade, createDetectionCascade } from "./cascade";
export type { CascadeOptions } from "./cascade";
export { AgentBehaviorMonitor } from "./behavior/monitor";
export type { BehaviorAlert } from "./behavior/monitor";
export { SimilarityEngine, computeSketch, sketchSimilarity } from "./similarity";
export { VerdictCache } from "./cache/verdict";
export { CircuitBreaker } from "./circuit/breaker";
export { evaluateHeuristics, heuristicScore } from "./heuristic";
export { MetricsRegistry, globalMetrics } from "./telemetry/metrics";
export {
  generateSigningKeyPair,
  signPayload,
  verifyEnvelope,
} from "./crypto/signing";
export type { KeyPair, SignedEnvelope } from "./crypto/signing";
export { ApprovalQueue } from "./approval/queue";
export type { ApprovalRequest, ApprovalStatus } from "./approval/queue";
export { McpGateway } from "./mcp/gateway";
export type { McpServerRecord, McpConnectRequest, McpDecision } from "./mcp/gateway";
export { RateBudget } from "./budget/rate";
export type {
  Tenant,
  TenantSettings,
  AgentRegistration,
  ApiKey,
} from "./tenancy/types";
export { DEFAULT_TENANT_SETTINGS } from "./tenancy/types";
export { InformationFlowMonitor, inferLabel } from "./ifc/monitor";
export type { TrustLabel, IfcViolation } from "./ifc/monitor";
export { inspectToolOutput } from "./output/inspector";
export type { OutputInspection } from "./output/inspector";
export { AuditChain } from "./audit/chain";
export type { ChainedAuditRecord } from "./audit/chain";
export { EmergencyControl, runSelfTest } from "./ops/control";
export type { LockdownMode, ReadinessCheck } from "./ops/control";

export function loadPolicyFromFile(path: string): PolicyPack {
  const content = readFileSync(path, "utf-8");
  return parse(content) as PolicyPack;
}

export function loadPolicyFromString(content: string): PolicyPack {
  return parse(content) as PolicyPack;
}

export function createEvaluator(policy: PolicyPack): PolicyEvaluator {
  return new PolicyEvaluator(policy);
}

export function createEvaluatorFromFile(path: string): PolicyEvaluator {
  const policy = loadPolicyFromFile(path);
  return new PolicyEvaluator(policy);
}

export function createCascadeFromFile(path: string): DetectionCascade {
  return new DetectionCascade(loadPolicyFromFile(path));
}
