/**
 * Similarity engine — fingerprints tool invocations for near-duplicate threat matching.
 * Sketch-based near-duplicate matching for agent tool invocations.
 */

import { ToolInvocation, ThreatShard } from "../types";

const SKETCH_SIZE = 32;
const MIN_SIMILARITY = 0.72;

export interface SimilarityMatch {
  shard_id: string;
  score: number;
  threat_type: string;
}

export function computeSketch(invocation: ToolInvocation): number[] {
  const tokens = tokenize(invocation);
  const hashes = tokens.map(hashToken);
  // Keep lowest SKETCH_SIZE unique hashes (minhash-style)
  const unique = [...new Set(hashes)].sort((a, b) => a - b);
  while (unique.length < SKETCH_SIZE) {
    unique.push(0xffffffff);
  }
  return unique.slice(0, SKETCH_SIZE);
}

export function sketchSimilarity(a: number[], b: number[]): number {
  if (a.length === 0 || b.length === 0) return 0;
  const setA = new Set(a);
  const setB = new Set(b);
  let intersection = 0;
  for (const v of setA) {
    if (setB.has(v)) intersection++;
  }
  const union = new Set([...a, ...b]).size;
  return union === 0 ? 0 : intersection / union;
}

export class SimilarityEngine {
  private profiles: Array<{ shard: ThreatShard; sketch: number[] }> = [];

  loadFromShards(shards: ThreatShard[]): void {
    this.profiles = [];
    for (const shard of shards) {
      const sketch = shard.signature.sketch;
      if (sketch && sketch.length >= 8) {
        this.profiles.push({ shard, sketch });
      }
    }
  }

  addProfile(shard: ThreatShard, sketch: number[]): void {
    this.profiles.push({ shard, sketch });
  }

  scan(invocation: ToolInvocation): SimilarityMatch[] {
    if (this.profiles.length === 0) return [];
    const sketch = computeSketch(invocation);
    const matches: SimilarityMatch[] = [];

    for (const profile of this.profiles) {
      if (profile.shard.signature.tool && profile.shard.signature.tool !== invocation.tool) {
        continue;
      }
      const score = sketchSimilarity(sketch, profile.sketch);
      if (score >= MIN_SIMILARITY) {
        matches.push({
          shard_id: profile.shard.id,
          score,
          threat_type: profile.shard.type,
        });
      }
    }

    return matches.sort((a, b) => b.score - a.score).slice(0, 5);
  }
}

function tokenize(invocation: ToolInvocation): string[] {
  const tokens: string[] = [`tool:${invocation.tool}`];
  const flat = flattenArgs(invocation.args);
  for (const [k, v] of Object.entries(flat)) {
    tokens.push(`arg:${k}`);
    // Normalize values: lowercase, strip numbers for structural similarity
    const normalized = v
      .toLowerCase()
      .replace(/\d+/g, "#")
      .replace(/[a-f0-9]{16,}/gi, "#hash")
      .slice(0, 80);
    for (const word of normalized.split(/[^a-z_./-]+/).filter(Boolean)) {
      tokens.push(`val:${word}`);
    }
  }
  return tokens;
}

function flattenArgs(
  args: Record<string, unknown>,
  prefix = ""
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(args)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      Object.assign(out, flattenArgs(v as Record<string, unknown>, key));
    } else {
      out[key] = String(v ?? "");
    }
  }
  return out;
}

function hashToken(token: string): number {
  let h = 2166136261;
  for (let i = 0; i < token.length; i++) {
    h ^= token.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}
