/**
 * Palisad Detection Cascade — proprietary multi-layer runtime engine.
 *
 * Layer order for Palisad agent runtime enforcement:
 *   0. Verdict cache
 *   1. Session risk / quarantine
 *   2. Exact shard hash
 *   3. Policy rules
 *   4. Similarity (near-duplicate threats)
 *   5. Heuristics
 *   6. Behavior (tool-chain windows)
 *   → Evidence cascade → disposition → allow/deny + optional adaptive shard
 */

import {
  Action,
  DetectionLayer,
  Disposition,
  EvaluationResult,
  Evidence,
  PolicyPack,
  Severity,
  ThreatShard,
  ToolInvocation,
  SEVERITY_POINTS,
} from "../types";
import { PolicyEvaluator } from "../evaluator";
import { RiskScorer } from "../risk/scorer";
import { createShard, classifyShardType, matchShard } from "../shard";
import { computeSketch, SimilarityEngine } from "../similarity";
import { AgentBehaviorMonitor } from "../behavior/monitor";
import { evaluateHeuristics, heuristicScore } from "../heuristic";
import { VerdictCache } from "../cache/verdict";
import { CircuitBreaker } from "../circuit/breaker";
import { RateBudget } from "../budget/rate";
import { McpGateway } from "../mcp/gateway";
import { MetricsRegistry, globalMetrics } from "../telemetry/metrics";
import { InformationFlowMonitor } from "../ifc/monitor";
import { EmergencyControl } from "../ops/control";

const HEURISTIC_BLOCK_THRESHOLD = 60;
const SUSPICIOUS_THRESHOLD = 35;

export interface CascadeOptions {
  metrics?: MetricsRegistry;
  mcp?: McpGateway;
  budget?: RateBudget;
  tenantId?: string;
  emergency?: EmergencyControl;
}

export class DetectionCascade {
  private policyEval: PolicyEvaluator;
  private riskScorer: RiskScorer;
  private similarity = new SimilarityEngine();
  private behavior = new AgentBehaviorMonitor();
  private ifc = new InformationFlowMonitor();
  private cache = new VerdictCache();
  private meshBreaker = new CircuitBreaker({ maxMatchRate: 0.9, minObservations: 15 });
  private shards = new Map<string, ThreatShard>();
  private shardGeneration = 0;
  private policyVersion = "1";
  private policyRuleCount = 0;
  private metrics: MetricsRegistry;
  private mcp: McpGateway;
  private budget: RateBudget;
  private tenantId: string;
  private emergency: EmergencyControl;

  constructor(policy: PolicyPack, options: CascadeOptions = {}) {
    this.riskScorer = new RiskScorer();
    this.policyEval = new PolicyEvaluator(policy, this.riskScorer);
    this.policyVersion = policy.version;
    this.policyRuleCount = policy.rules.length;
    this.metrics = options.metrics ?? globalMetrics;
    this.mcp = options.mcp ?? new McpGateway();
    this.budget = options.budget ?? new RateBudget();
    this.tenantId = options.tenantId ?? "default";
    this.emergency = options.emergency ?? new EmergencyControl();
  }

  getMcpGateway(): McpGateway {
    return this.mcp;
  }

  getEmergency(): EmergencyControl {
    return this.emergency;
  }

  getPolicyRuleCount(): number {
    return this.policyRuleCount;
  }

  setPolicy(policy: PolicyPack): void {
    this.policyEval.setPolicy(policy);
    this.policyVersion = policy.version;
    this.policyRuleCount = policy.rules.length;
    this.cache.invalidate();
  }

  addShard(shard: ThreatShard): void {
    const isMesh = shard.metadata.source === "mesh_peer";
    if (isMesh && this.meshBreaker.isOpen()) {
      return; // drop mesh intel while breaker open
    }
    if (isMesh) {
      const tripped = this.meshBreaker.observe(true);
      if (tripped) return;
    }

    this.shards.set(shard.id, shard);
    this.policyEval.addShard(shard);
    if (!shard.signature.sketch) {
      // keep as-is; similarity profiles loaded separately
    } else {
      this.similarity.addProfile(shard, shard.signature.sketch);
    }
    this.shardGeneration++;
    this.cache.invalidate();
  }

  addShards(shards: ThreatShard[]): void {
    for (const s of shards) this.addShard(s);
    this.similarity.loadFromShards([...this.shards.values()]);
  }

  getShards(): ThreatShard[] {
    return Array.from(this.shards.values());
  }

  getRiskScorer(): RiskScorer {
    return this.riskScorer;
  }

  getCacheStats() {
    return this.cache.stats();
  }

  evaluate(invocation: ToolInvocation): EvaluationResult {
    const started = Date.now();
    const evidence: Evidence[] = [];
    const layersHit: DetectionLayer[] = [];
    const budgetKey = `${invocation.tenant_id ?? this.tenantId}:${invocation.agent_id ?? "default"}`;

    this.metrics.incr("palisad_invocations_total", {
      tenant: invocation.tenant_id ?? this.tenantId,
      tool: invocation.tool,
    });

    // --- Budget gate ---
    const budgetHit = this.budget.check(budgetKey);
    if (budgetHit) {
      this.metrics.incr("palisad_budget_blocks_total", {
        tenant: invocation.tenant_id ?? this.tenantId,
      });
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: budgetHit,
          matched_rules: [],
          matched_shards: [],
          severity: "high",
          confidence: 99,
          evidence: [
            {
              code: "budget.exceeded",
              layer: "session_risk",
              severity: "high",
              risk_points: 80,
              description: budgetHit,
            },
          ],
          layers_hit: ["session_risk"],
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        "",
        false,
        budgetKey
      );
    }

    // --- Session quarantine / hard risk (before trajectory detectors) ---
    const sessionEarly = this.riskScorer.getOrCreateSession(
      invocation.session_id,
      invocation.agent_id
    );
    if (sessionEarly.quarantined || this.riskScorer.shouldBlockSession(sessionEarly)) {
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: sessionEarly.quarantined
            ? "Session is quarantined after prior tool-chain abuse"
            : `Session risk ${sessionEarly.risk_score.toFixed(2)} exceeds block threshold`,
          matched_rules: [],
          matched_shards: sessionEarly.shard_matches,
          severity: "critical",
          confidence: 95,
          evidence: [
            {
              code: "session.quarantined_or_high_risk",
              layer: "session_risk",
              severity: "critical",
              risk_points: 100,
              description: "Session locked",
            },
          ],
          layers_hit: ["session_risk"],
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        "",
        false,
        budgetKey
      );
    }

    // --- Always observe trajectory (even if later layers deny) ---
    this.ifc.observe(invocation.session_id, invocation.tool, invocation.args);
    const earlyBehaviorAlerts = this.behavior.observe(invocation);

    // --- Emergency lockdown ---
    if (!this.emergency.allows(invocation.tool)) {
      const mode = this.emergency.getMode();
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: `Emergency ${mode.mode}: tool ${invocation.tool} blocked (${mode.reason || "lockdown"})`,
          matched_rules: ["emergency.lockdown"],
          matched_shards: [],
          severity: "critical",
          confidence: 100,
          evidence: [
            {
              code: "emergency.lockdown",
              layer: "session_risk",
              severity: "critical",
              risk_points: 100,
              description: `Mode=${mode.mode}`,
            },
          ],
          layers_hit: ["session_risk"],
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        "",
        true,
        budgetKey
      );
    }

    // --- Early behavior block (tool-chain) — before IFC/policy ---
    const earlyBlock = earlyBehaviorAlerts.find((a) => a.block);
    if (earlyBlock) {
      layersHit.push("behavior");
      for (const alert of earlyBehaviorAlerts) {
        evidence.push({
          code: alert.code,
          layer: "behavior",
          severity: alert.severity,
          risk_points: alert.risk_points,
          description: alert.description,
        });
      }
      const sessionEarly = this.riskScorer.getOrCreateSession(
        invocation.session_id,
        invocation.agent_id
      );
      if (earlyBlock.quarantine_session) sessionEarly.quarantined = true;

      const newShard = createShard(
        invocation,
        "tool_chain_abuse",
        earlyBlock.severity
      );
      newShard.signature.tool_chain = earlyBlock.tool_chain;
      newShard.signature.sketch = computeSketch(invocation);
      newShard.type = "behavioral";
      this.shards.set(newShard.id, newShard);
      this.similarity.addProfile(newShard, newShard.signature.sketch!);
      this.shardGeneration++;

      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: earlyBlock.description,
          matched_rules: [],
          matched_shards: [],
          severity: earlyBlock.severity,
          confidence: 88,
          evidence,
          layers_hit: layersHit,
          from_cache: false,
          new_shard: newShard,
          elapsed_ms: Date.now() - started,
        },
        "",
        true,
        budgetKey
      );
    }

    // --- IFC sink check ---
    const ifcHit = this.ifc.checkSink(invocation.session_id, invocation.tool);
    if (ifcHit) {
      if (ifcHit.code === "ifc.secret_to_network") {
        const s = this.riskScorer.getOrCreateSession(
          invocation.session_id,
          invocation.agent_id
        );
        s.quarantined = true;
      }
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: ifcHit.description,
          matched_rules: [ifcHit.code],
          matched_shards: [],
          severity: "critical",
          confidence: 93,
          evidence: [
            {
              code: ifcHit.code,
              layer: "behavior",
              severity: "critical",
              risk_points: 90,
              description: ifcHit.description,
            },
          ],
          layers_hit: ["behavior"],
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        "",
        true,
        budgetKey
      );
    }

    // --- MCP connect / tool mediation ---
    if (invocation.tool === "mcp.connect") {
      const mcpDecision = this.mcp.evaluateConnect({
        server: String(invocation.args.server ?? ""),
        url: invocation.args.url ? String(invocation.args.url) : undefined,
        hash: invocation.args.hash ? String(invocation.args.hash) : undefined,
      });
      evidence.push(...mcpDecision.evidence);
      if (!mcpDecision.allowed) {
        layersHit.push("policy");
        return this.finalize(
          invocation,
          {
            action: "deny",
            allowed: false,
            disposition: "malicious",
            reason: mcpDecision.reason,
            matched_rules: ["mcp.gateway"],
            matched_shards: [],
            severity: mcpDecision.severity,
            confidence: 92,
            evidence,
            layers_hit: layersHit,
            from_cache: false,
            elapsed_ms: Date.now() - started,
          },
          "",
          true,
          budgetKey
        );
      }
    }
    if (invocation.tool.startsWith("mcp.") && invocation.tool !== "mcp.connect") {
      const server = String(invocation.args.server ?? "");
      const toolName = String(invocation.args.tool ?? invocation.tool.replace(/^mcp\./, ""));
      const mcpTool = this.mcp.evaluateToolCall(server, toolName);
      if (!mcpTool.allowed) {
        evidence.push(...mcpTool.evidence);
        return this.finalize(
          invocation,
          {
            action: "deny",
            allowed: false,
            disposition: "malicious",
            reason: mcpTool.reason,
            matched_rules: ["mcp.tool_allowlist"],
            matched_shards: [],
            severity: mcpTool.severity,
            confidence: 90,
            evidence,
            layers_hit: ["policy"],
            from_cache: false,
            elapsed_ms: Date.now() - started,
          },
          "",
          true,
          budgetKey
        );
      }
    }

    // --- Layer 0: cache ---
    const cacheKey = VerdictCache.fingerprint(
      invocation,
      this.policyVersion,
      this.shardGeneration
    );
    const cached = this.cache.get(cacheKey);
    if (cached) {
      this.metrics.incr("palisad_cache_hits_total");
      this.budget.record(budgetKey, !cached.allowed);
      return { ...cached, elapsed_ms: Date.now() - started };
    }
    this.metrics.incr("palisad_cache_misses_total");

    // --- Layer 2: exact shard hash / pattern ---
    const matchedShards: string[] = [];
    if (!this.meshBreaker.isOpen()) {
      for (const shard of this.shards.values()) {
        if (matchShard(shard, invocation)) {
          matchedShards.push(shard.id);
          layersHit.push("shard_match");
          evidence.push({
            code: `shard.${shard.type}`,
            layer: "shard_match",
            severity: shard.severity,
            risk_points: SEVERITY_POINTS[shard.severity],
            description: `Matched threat shard ${shard.id} (${shard.type})`,
          });
          if (shard.metadata.source === "mesh_peer") {
            this.meshBreaker.observe(true);
          }
        }
      }
    }

    if (matchedShards.length > 0) {
      const top = this.shards.get(matchedShards[0])!;
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: `Matched threat shard: ${top.id} (${top.type})`,
          matched_rules: [],
          matched_shards: matchedShards,
          severity: top.severity,
          confidence: Math.round(top.confidence * 100),
          evidence,
          layers_hit: layersHit,
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        cacheKey,
        true,
        budgetKey
      );
    }

    // --- Layer 3: policy rules (pure match, no session side effects) ---
    const policyResult = this.policyEval.matchPolicy(invocation);
    if (policyResult.matched_rules.length > 0) {
      layersHit.push("policy");
      for (const ruleId of policyResult.matched_rules) {
        evidence.push({
          code: `policy.${ruleId}`,
          layer: "policy",
          severity: policyResult.severity,
          risk_points: policyResult.allowed
            ? 0
            : SEVERITY_POINTS[policyResult.severity],
          description: policyResult.reason,
        });
      }
    }

    if (!policyResult.allowed && policyResult.action === "deny") {
      let newShard: ThreatShard | undefined;
      if (policyResult.shard_on_match) {
        newShard = createShard(
          invocation,
          classifyShardType(invocation.tool, invocation.args),
          policyResult.severity
        );
        newShard = {
          ...newShard,
          signature: {
            ...newShard.signature,
            sketch: computeSketch(invocation),
          },
        };
        this.shards.set(newShard.id, newShard);
        this.similarity.addProfile(newShard, newShard.signature.sketch!);
        this.shardGeneration++;
      }

      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: policyResult.reason,
          matched_rules: policyResult.matched_rules,
          matched_shards: [],
          severity: policyResult.severity,
          confidence: 90,
          evidence,
          layers_hit: layersHit,
          from_cache: false,
          new_shard: newShard,
          elapsed_ms: Date.now() - started,
        },
        cacheKey,
        true,
        budgetKey
      );
    }

    // --- Layer 4: similarity ---
    const simMatches = this.similarity.scan(invocation);
    if (simMatches.length > 0) {
      layersHit.push("similarity");
      const top = simMatches[0];
      evidence.push({
        code: "similarity.near_duplicate",
        layer: "similarity",
        severity: "high",
        risk_points: Math.round(top.score * 70),
        description: `Near-duplicate of known threat ${top.shard_id} (score ${top.score.toFixed(2)})`,
      });
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: evidence[evidence.length - 1].description,
          matched_rules: policyResult.matched_rules,
          matched_shards: [top.shard_id],
          severity: "high",
          confidence: Math.round(top.score * 100),
          evidence,
          layers_hit: layersHit,
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        cacheKey,
        true,
        budgetKey
      );
    }

    // --- Layer 5: heuristics ---
    const heur = evaluateHeuristics(invocation);
    if (heur.length > 0) {
      layersHit.push("heuristic");
      evidence.push(...heur);
    }
    const hScore = heuristicScore(evidence);

    // Behavior already observed + enforced earlier in the pipeline.
    // Attach any non-blocking informational context was already handled.

    if (hScore >= HEURISTIC_BLOCK_THRESHOLD) {
      return this.finalize(
        invocation,
        {
          action: "deny",
          allowed: false,
          disposition: "malicious",
          reason: `Heuristic risk score ${hScore} exceeds block threshold`,
          matched_rules: policyResult.matched_rules,
          matched_shards: [],
          severity: "high",
          confidence: Math.min(95, hScore),
          evidence,
          layers_hit: [...new Set(layersHit)],
          from_cache: false,
          elapsed_ms: Date.now() - started,
        },
        cacheKey,
        true,
        budgetKey
      );
    }

    // Allowed path — may still be suspicious
    const totalPoints = evidence.reduce((s, e) => s + e.risk_points, 0);
    const disposition: Disposition =
      totalPoints >= SUSPICIOUS_THRESHOLD ? "suspicious" : "clean";
    const action: Action =
      disposition === "suspicious" && policyResult.action === "allow"
        ? "warn"
        : policyResult.allowed
          ? "allow"
          : "deny";

    return this.finalize(
      invocation,
      {
        action: action === "warn" ? "allow" : action,
        allowed: action !== "deny",
        disposition,
        reason:
          disposition === "suspicious"
            ? `Allowed with warning — cumulative evidence score ${totalPoints}`
            : policyResult.reason || "Allowed",
        matched_rules: policyResult.matched_rules,
        matched_shards: [],
        severity: maxSeverity(evidence, policyResult.severity),
        confidence: disposition === "clean" ? 70 : 55,
        evidence,
        layers_hit: [...new Set(layersHit)],
        from_cache: false,
        elapsed_ms: Date.now() - started,
      },
      cacheKey,
      true
    );
  }

  private finalize(
    invocation: ToolInvocation,
    partial: Omit<EvaluationResult, "risk_score"> & { risk_score?: number },
    cacheKey: string,
    updateSession: boolean,
    budgetKey?: string
  ): EvaluationResult {
    let risk = partial.risk_score ?? 0;
    if (updateSession) {
      const updated = this.riskScorer.updateSession(
        invocation.session_id,
        {
          tool: invocation.tool,
          action: partial.action,
          severity: partial.severity,
          rule_id: partial.matched_rules[0],
          shard_id: partial.matched_shards[0],
        },
        invocation.agent_id
      );
      risk = updated.risk_score;
    }

    const result: EvaluationResult = {
      ...partial,
      risk_score: risk,
      elapsed_ms: partial.elapsed_ms || 0,
    };

    if (budgetKey) {
      this.budget.record(budgetKey, !result.allowed);
    }

    this.metrics.incr("palisad_decisions_total", {
      action: result.action,
      disposition: result.disposition,
    });
    this.metrics.observe("palisad_evaluate_ms", result.elapsed_ms);

    if (cacheKey) {
      this.cache.set(cacheKey, result);
    }
    return result;
  }
}

function maxSeverity(evidence: Evidence[], fallback: Severity): Severity {
  const order: Severity[] = ["low", "medium", "high", "critical"];
  let max = fallback;
  for (const e of evidence) {
    if (order.indexOf(e.severity) > order.indexOf(max)) max = e.severity;
  }
  return max;
}

/** Back-compat factory used by agent-node */
export function createDetectionCascade(policy: PolicyPack): DetectionCascade {
  return new DetectionCascade(policy);
}
