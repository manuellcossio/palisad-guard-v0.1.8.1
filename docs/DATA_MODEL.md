# Data Model

## Core runtime objects

### ToolInvocation
Request entering the cascade.

| Field | Type | Notes |
|-------|------|-------|
| tool | string | e.g. `shell.execute`, `mcp.connect` |
| args | object | Tool arguments |
| session_id | string | Trajectory key |
| agent_id | string? | Fleet identity |
| tenant_id | string? | Multi-tenant isolation |
| timestamp | string? | ISO-8601 |

### EvaluationResult
Cascade output.

| Field | Type | Notes |
|-------|------|-------|
| action | allow\|deny\|warn | Enforcement decision |
| allowed | bool | Convenience |
| disposition | clean\|suspicious\|malicious\|error | Semantic class |
| reason | string | Human-readable |
| matched_rules | string[] | Policy hits |
| matched_shards | string[] | Intel hits |
| risk_score | 0..1 | Session cumulative |
| severity | enum | Max relevant severity |
| confidence | 0..100 | Detector confidence |
| evidence | Evidence[] | Layered rationale |
| layers_hit | DetectionLayer[] | Which layers fired |
| from_cache | bool | Hot path |
| new_shard | ThreatShard? | Adaptive intel to gossip |
| elapsed_ms | number | Latency |

### Evidence
Atomic finding.

| Field | Type |
|-------|------|
| code | string (stable ID) |
| layer | DetectionLayer |
| severity | Severity |
| risk_points | number |
| description | string |

### ThreatShard
Adaptive threat fingerprint shared on GuardMesh.

| Field | Type |
|-------|------|
| id | `shard_<hash16>` |
| type | tool_abuse, prompt_injection, behavioral, … |
| signature.pattern/hash/sketch/tool_chain | matchers |
| severity, confidence | scoring |
| metadata.source | local_detection \| mesh_peer \| control_plane |
| metadata.ttl_seconds | expiry |

### PolicyPack
YAML-serializable rule set.

```yaml
version: "1"
default_action: deny
rules:
  - id: block_destructive_shell
    match: { tool: shell.execute, args: { command: { pattern: "rm\\s+-rf" } } }
    action: deny
    severity: critical
    shard_on_match: true
```

### SessionState
Per-session risk accumulator + optional quarantine flag.

## Control plane objects

| Object | Purpose |
|--------|---------|
| Tenant | Org boundary + settings |
| AgentRegistration | Fleet member heartbeat |
| ApiKey | Scoped auth (hashed) |
| ApprovalRequest | HITL queue item |
| McpServerRecord | Allowlisted MCP server + pin |
| SignedEnvelope\<T\> | Ed25519 wrapped artifact |
| AuditEvent | Immutable-ish decision log |

## Generations & cache invalidation

VerdictCache keys include:

```
sha256(tool + args + policy_version + shard_generation)
```

Any policy update or shard ingest bumps generation / invalidates cache.
