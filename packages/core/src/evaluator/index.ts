import {
  PolicyPack,
  PolicyRule,
  ToolInvocation,
  EvaluationResult,
  ArgMatcher,
  Action,
  Severity,
  ThreatShard,
} from "../types";
import { matchShard, createShard, classifyShardType } from "../shard";
import { RiskScorer } from "../risk/scorer";

export interface PolicyMatch {
  action: Action;
  allowed: boolean;
  reason: string;
  matched_rules: string[];
  severity: Severity;
  deny_rule?: PolicyRule;
  shard_on_match: boolean;
}

export class PolicyEvaluator {
  private policy: PolicyPack;
  private shards: Map<string, ThreatShard> = new Map();
  private riskScorer: RiskScorer;

  constructor(policy: PolicyPack, riskScorer?: RiskScorer) {
    this.policy = policy;
    this.riskScorer = riskScorer ?? new RiskScorer();
  }

  getRiskScorer(): RiskScorer {
    return this.riskScorer;
  }

  setPolicy(policy: PolicyPack): void {
    this.policy = policy;
  }

  addShard(shard: ThreatShard): void {
    this.shards.set(shard.id, shard);
  }

  addShards(shards: ThreatShard[]): void {
    for (const shard of shards) {
      this.addShard(shard);
    }
  }

  getShards(): ThreatShard[] {
    return Array.from(this.shards.values());
  }

  /** Pure policy match — no session mutation. Used by DetectionCascade. */
  matchPolicy(invocation: ToolInvocation): PolicyMatch {
    const matchedRules: string[] = [];
    let denyRule: PolicyRule | undefined;
    let allowRule: PolicyRule | undefined;

    for (const rule of this.policy.rules) {
      if (this.matchesRule(rule, invocation)) {
        matchedRules.push(rule.id);
        if (rule.action === "deny") {
          denyRule = rule;
        } else if (rule.action === "allow") {
          allowRule = rule;
        }
      }
    }

    let finalAction: Action = this.policy.default_action;
    let finalSeverity: Severity = "low";
    if (denyRule) {
      finalAction = "deny";
      finalSeverity = denyRule.severity;
    } else if (allowRule) {
      finalAction = "allow";
      finalSeverity = allowRule.severity;
    }

    const allowed = finalAction === "allow";
    const reason = allowed
      ? matchedRules.length > 0
        ? `Allowed by rule: ${matchedRules.join(", ")}`
        : "Allowed by default policy"
      : denyRule
        ? `Blocked by rule: ${denyRule.id} — ${denyRule.description ?? ""}`
        : `Blocked by default policy (${this.policy.default_action})`;

    return {
      action: finalAction,
      allowed,
      reason: reason.trim(),
      matched_rules: matchedRules,
      severity: finalSeverity,
      deny_rule: denyRule,
      shard_on_match: Boolean(denyRule?.shard_on_match),
    };
  }

  /** Legacy single-shot evaluate (policy + shards + session). Prefer DetectionCascade. */
  evaluate(invocation: ToolInvocation): EvaluationResult {
    const started = Date.now();
    const session = this.riskScorer.getOrCreateSession(
      invocation.session_id,
      invocation.agent_id
    );

    if (this.riskScorer.shouldBlockSession(session)) {
      return this.toResult({
        action: "deny",
        allowed: false,
        reason: `Session risk score ${session.risk_score.toFixed(2)} exceeds block threshold`,
        matched_rules: [],
        matched_shards: session.shard_matches,
        risk_score: session.risk_score,
        severity: "critical",
        started,
      });
    }

    const matchedShards: string[] = [];
    for (const shard of this.shards.values()) {
      if (matchShard(shard, invocation)) {
        matchedShards.push(shard.id);
      }
    }

    if (matchedShards.length > 0) {
      const topShard = this.shards.get(matchedShards[0])!;
      const updated = this.riskScorer.updateSession(
        invocation.session_id,
        {
          tool: invocation.tool,
          action: "deny",
          severity: topShard.severity,
          shard_id: topShard.id,
          event_type: "shard_match",
        },
        invocation.agent_id
      );

      return this.toResult({
        action: "deny",
        allowed: false,
        reason: `Matched threat shard: ${topShard.id} (${topShard.type})`,
        matched_rules: [],
        matched_shards: matchedShards,
        risk_score: updated.risk_score,
        severity: topShard.severity,
        started,
      });
    }

    const match = this.matchPolicy(invocation);
    const updated = this.riskScorer.updateSession(
      invocation.session_id,
      {
        tool: invocation.tool,
        action: match.action,
        severity: match.severity,
        rule_id: match.matched_rules[0],
      },
      invocation.agent_id
    );

    let newShard: ThreatShard | undefined;
    if (!match.allowed && match.shard_on_match) {
      newShard = createShard(
        invocation,
        classifyShardType(invocation.tool, invocation.args),
        match.severity
      );
      this.addShard(newShard);
    }

    return this.toResult({
      action: match.action,
      allowed: match.allowed,
      reason: match.reason,
      matched_rules: match.matched_rules,
      matched_shards: [],
      risk_score: updated.risk_score,
      severity: match.severity,
      new_shard: newShard,
      started,
    });
  }

  private toResult(partial: {
    action: Action;
    allowed: boolean;
    reason: string;
    matched_rules: string[];
    matched_shards: string[];
    risk_score: number;
    severity: Severity;
    new_shard?: ThreatShard;
    started: number;
  }): EvaluationResult {
    return {
      action: partial.action,
      allowed: partial.allowed,
      disposition: partial.allowed ? "clean" : "malicious",
      reason: partial.reason,
      matched_rules: partial.matched_rules,
      matched_shards: partial.matched_shards,
      risk_score: partial.risk_score,
      severity: partial.severity,
      confidence: partial.allowed ? 70 : 90,
      evidence: [],
      layers_hit: ["policy"],
      from_cache: false,
      new_shard: partial.new_shard,
      elapsed_ms: Date.now() - partial.started,
    };
  }

  private matchesRule(rule: PolicyRule, invocation: ToolInvocation): boolean {
    const { match } = rule;

    if (match.tool) {
      if (!this.matchTool(match.tool, invocation.tool)) return false;
    }

    if (match.args) {
      if (!this.matchArgs(match.args, invocation)) return false;
    }

    return true;
  }

  private matchTool(
    criteria: string | { one_of: string[] },
    tool: string
  ): boolean {
    if (typeof criteria === "string") {
      return criteria === tool;
    }
    return criteria.one_of.includes(tool);
  }

  private matchArgs(
    criteria: Record<string, ArgMatcher>,
    invocation: ToolInvocation
  ): boolean {
    for (const [key, matcher] of Object.entries(criteria)) {
      if (key === "_any") continue;

      const value = invocation.args[key];
      if (value === undefined) return false;

      if (!this.matchValue(matcher, value)) return false;
    }

    const anyMatcher = criteria._any;
    if (anyMatcher) {
      const allValues = JSON.stringify(invocation.args);
      if (anyMatcher.pattern) {
        try {
          const regex = new RegExp(anyMatcher.pattern, "i");
          if (!regex.test(allValues)) return false;
        } catch {
          return false;
        }
      }
    }

    return true;
  }

  private matchValue(matcher: ArgMatcher, value: unknown): boolean {
    const strValue = String(value);

    if (matcher.one_of) {
      return matcher.one_of.includes(strValue);
    }

    if (matcher.pattern) {
      try {
        const regex = new RegExp(matcher.pattern, "i");
        return regex.test(strValue);
      } catch {
        return false;
      }
    }

    return true;
  }
}
