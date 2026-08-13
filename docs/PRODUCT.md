# Palisad Guard — Product Overview

**Version: v0.2.0** (native Rust runtime + Python SDK).

## Mission

Make autonomous AI agents safe enough to operate on the systems that matter — finance, infrastructure, healthcare, government — without sacrificing velocity.

Palisad Guard is the **runtime security control plane for agentic AI**: not a chatbot filter, not a model firewall, not a traditional antivirus. It sits at the moment of *action* and decides whether an agent may execute a tool, connect to an MCP server, or continue a dangerous trajectory.

## Why this exists

AI agents change the threat model:

1. **They act**, not just speak — shell, DB, email, payments, cloud APIs.
2. **They chain steps** — attacks unfold across turns (prompt injection → tool → exfil).
3. **They move faster than humans** — thousands of decisions per hour.
4. **Their supply chain is open** — MCP servers, plugins, RAG corpora, third-party tools.
5. **Identity is fuzzy** — agents are neither employees nor classic service accounts.

Traditional AV waits for vendor signature pushes. Traditional IAM encodes static roles. Neither matches agent runtime reality.

## Product pillars

| Pillar | Promise |
|--------|---------|
| **Enforce at execution** | Nothing privileged runs without evaluation |
| **Stateful over trajectories** | Risk accumulates across the session, not one prompt |
| **Adaptive intel (GuardMesh)** | Novel threats become shards and propagate in seconds |
| **Enterprise governable** | Tenancy, approvals, audit, budgets, MCP allowlists |
| **Operator-friendly** | YAML policies, native binaries, Python SDK, Prometheus metrics |
| **Native performance** | Rust agent/API/mesh — not an interpreter sidecar |

## Ideal customers

- Platforms shipping customer-facing agents with tool access
- Enterprises adopting MCP / OpenAI Agents / LangChain in production
- Regulated industries that need attributable audit of every agent action
- Security teams that already run EDR/XDR and need the **agent layer** covered

## Positioning

> **Palisad Guard** is to AI agents what an adaptive endpoint agent is to hosts — except the “process” is a tool call, the “file” is an MCP server, and the “outbreak” is a poisoned trajectory shared across a fleet.

## Packaging

| Edition | Includes |
|---------|----------|
| **Core (v0.2.0)** | Rust `palisad-agent` + DetectionCascade, YAML policies, SQLite audit, Python SDK, local GuardMesh |
| **Cloud Control Plane** | Multi-tenant `palisad-api`, fleet, approvals, Ed25519 shards, metrics |
| **Enterprise (roadmap)** | On-prem hardening, SSO, SIEM export, air-gapped mesh, custom policy packs, SLA |

## Non-goals (near term)

- Replacing network firewalls or classic EDR
- Training foundation models
- Guaranteeing zero false positives on open-ended natural language alone
- Becoming a general LLM observability product

## Success metrics

- p99 evaluation latency < 10ms for cached / policy-only paths
- Critical tool-chain abuse catch rate > 95% on internal red-team suites
- Shard propagation < 30s across a 100-node mesh
- Audit completeness: 100% of mediated invocations logged
