/**
 * Verdict cache keyed by invocation fingerprint + policy generation.
 * Avoids re-evaluating identical hot-path calls.
 */

import { createHash } from "crypto";
import { EvaluationResult, ToolInvocation } from "../types";

export interface CacheEntry {
  result: EvaluationResult;
  expiresAt: number;
}

export class VerdictCache {
  private store = new Map<string, CacheEntry>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private hits = 0;
  private misses = 0;

  constructor(ttlMs = 30_000, maxEntries = 10_000) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
  }

  static fingerprint(
    invocation: ToolInvocation,
    policyVersion: string,
    shardGeneration: number
  ): string {
    const payload = JSON.stringify({
      tool: invocation.tool,
      args: invocation.args,
      policyVersion,
      shardGeneration,
    });
    return createHash("sha256").update(payload).digest("hex").slice(0, 32);
  }

  get(key: string): EvaluationResult | undefined {
    const entry = this.store.get(key);
    if (!entry) {
      this.misses++;
      return undefined;
    }
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      this.misses++;
      return undefined;
    }
    this.hits++;
    return { ...entry.result, from_cache: true };
  }

  set(key: string, result: EvaluationResult): void {
    // Never cache denies with new shards (side effects) or session-risk blocks
    if (result.new_shard || result.layers_hit.includes("session_risk")) {
      return;
    }
    if (this.store.size >= this.maxEntries) {
      const first = this.store.keys().next().value;
      if (first) this.store.delete(first);
    }
    this.store.set(key, {
      result: { ...result, from_cache: false },
      expiresAt: Date.now() + this.ttlMs,
    });
  }

  invalidate(): void {
    this.store.clear();
  }

  stats(): { hits: number; misses: number; size: number } {
    return { hits: this.hits, misses: this.misses, size: this.store.size };
  }
}
