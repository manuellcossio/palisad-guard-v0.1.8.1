# ADR-0001: Multi-layer Detection Cascade

## Status

Accepted

## Context

Single-regex / single-model guards fail on agentic attacks that unfold across tools and turns. Cascaded detectors with evidence aggregation outperform monolithic scanners for multi-step agent workflows.

## Decision

Implement `DetectionCascade` in **Rust** (`palisad-core`) as the sole runtime decision orchestrator with ordered layers:

0. Verdict cache  
1. Session risk / quarantine / budgets  
2. Exact shard match  
3. Policy YAML  
4. Similarity sketches  
5. Heuristics  
6. Behavior (tool-chain windows)  
(+ MCP gateway gates for `mcp.*`)

Each layer contributes `Evidence`; final disposition is derived, not guessed.

## Consequences

- Predictable latency profile (cache + policy fast path)
- Explainable decisions for auditors
- Extensible without rewriting the agent binary
- Requires careful layer ordering to avoid shadowing behavior (policy default-deny must not prevent behavior on allowed tools)
