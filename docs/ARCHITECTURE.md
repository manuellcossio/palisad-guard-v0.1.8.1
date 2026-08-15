# Palisad Guard — Enterprise Architecture

> Canonical technical architecture for Palisad Guard v0.2.0 (native Rust, SQLite persistence, Ed25519 mesh).  
> Related: [INDEX.md](INDEX.md) · [DATA_MODEL.md](DATA_MODEL.md) · [THREAT_MODEL.md](THREAT_MODEL.md)

## 1. Design goals

1. **Sub-10ms** policy/cache path for tool mediation  
2. **Explainable** enforcement (evidence trail)  
3. **Adaptive** threat sharing (GuardMesh)  
4. **Multi-tenant** enterprise control plane  
5. **Modular** detectors — add layers without rewriting the agent  
6. **Proprietary Palisad IP** — original runtime security stack for agents

## 2. Logical architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         CONTROL PLANE (API :8080)                        │
│  Tenants · API keys · Policies (signed) · Fleet · Approvals · MCP registry│
│  Audit persist (SQLite) · Metrics (/metrics) · Scoped API keys           │
└───────────────┬───────────────────────────────┬─────────────────────────┘
                │ policy/shard sync             │ approvals / config
┌───────────────▼───────────────┐   ┌───────────▼─────────────────────────┐
│     GUARDMESH RELAY (:8081)   │   │     SECURITY / SOC WORKFLOWS         │
│  Gossip · Dedup · Fan-out     │   │  HITL queue · SIEM export             │
└───────────────┬───────────────┘   └─────────────────────────────────────┘
                │ shards
┌───────────────▼─────────────────────────────────────────────────────────┐
│              DATA PLANE — Runtime Agent (:9090)                          │
│                                                                         │
│   RateBudget → MCP Gateway → DetectionCascade → Audit emit → Mesh publish│
│                                                                         │
│   Layers: Cache · Session/Quarantine · Shard · Policy · Similarity ·    │
│           Heuristic · Behavior                                          │
└───────────────┬─────────────────────────────────────────────────────────┘
                │ allow/deny
┌───────────────▼─────────────────────────────────────────────────────────┐
│  AI Agents (LangChain, OpenAI Agents, custom) + Palisad SDK              │
└─────────────────────────────────────────────────────────────────────────┘
```

## 3. DetectionCascade (core)

### Layer contract

Every layer may:

- **short-circuit** with deny/allow, or  
- **annotate** evidence and continue  

Ordering is an ADR ([0001](ADR/0001-detection-cascade.md)). Changing order is a versioned behavior change.

### Enterprise gates before classic layers

| Gate | Module | Failure mode |
|------|--------|--------------|
| Invocation / deny budgets | `RateBudget` | Deny |
| MCP connect / tool allowlist | `McpGateway` | Deny |
| Circuit breaker on mesh intel | `CircuitBreaker` | Drop mesh matches |

### Hot path

```
fingerprint(tool, args) → SHA-256  →  VerdictCache (generation-stamped LRU)
```

Policies are **compiled once** (regexes + tool index) at load. Exact shards are an O(1) hash map; similarity is Jaccard over sorted sketches, partitioned by tool. Cache entries are invalidated by bumping `shard_gen` on ingest rather than scanning.

Denies that emit shards or session-risk blocks are not served from a stale generation. Session, behavior, and IFC maps are bounded with eviction.

## 4. Crate map

| Crate / package | Language | Role |
|---------|----------|------|
| `palisad-core` | Rust | DetectionCascade, detectors, shards, IFC, audit |
| `palisad-api` | Rust | Control plane HTTP |
| `palisad-mesh` | Rust | GuardMesh gossip relay |
| `palisad-agent` | Rust | Runtime sidecar binary |
| `palisad-server` | Rust | TLS / CORS / bind helpers |
| `palisad-guard` | Python | Agent SDK (HTTP client) |

## 5. Control plane services

### Policy service
- Active pack + version history  
- Ed25519 signed envelopes on update  

### Shard service
- Ingest / list / batch / signed ingest  
- Feeds agents on sync interval  

### Fleet service
- Register, heartbeat, online/stale/offline classification  
- Summary dashboard payload  

### Approval service
- Queue high-risk actions for human decision  
- TTL expiry  

### MCP registry
- Enterprise allowlist + hash pinning  

## 6. Trust & tenancy

```
Tenant
  ├── ApiKeys (scoped)
  ├── Agents
  ├── Policies (versioned)
  ├── Approvals
  └── Settings (mesh, retention, approval threshold)
```

See [ADR-0003](ADR/0003-multi-tenant-control-plane.md).

## 7. Observability

- **MetricsRegistry** counters/gauges/histograms  
- Prometheus text at `GET /metrics` (API) and `GET /metrics` on the agent  
- Key series: `palisad_invocations_total`, `palisad_decisions_total`, `palisad_evaluate_us_sum`, `palisad_cache_hits_total`, `palisad_shard_blocks_total`, `palisad_budget_blocks_total`, `palisad_shards_ingested_total`

## 8. Scalability roadmap

| Concern | MVP | Enterprise GA |
|---------|-----|---------------|
| State | In-memory | Postgres + Redis |
| Mesh | HTTP relay | libp2p / NATS |
| Auth | API keys | OIDC / mTLS |
| Agent | Node + Go | Go-only hardened |
| Policy | YAML | YAML + OPA/Rego |
| Audit | JSON buffer | Kafka → SIEM |

## 9. Failure modes

| Failure | Behavior |
|---------|----------|
| Control plane down | Agent uses last policy + local shards |
| Mesh down | Local detection continues; publish retries best-effort |
| Detector panic | Isolate in future worker; today fail closed on explicit gates |
| Cache stampede | Bounded LRU (8k) with generation invalidation |

## 10. Sequence — blocked exfiltration

```mermaid
sequenceDiagram
    participant Agent
    participant Cascade
    participant Behavior
    participant Mesh
    participant API

    Agent->>Cascade: file.read(api_key)
    Cascade-->>Agent: allow (policy)
    Agent->>Cascade: http.post(external)
    Cascade->>Behavior: observe trajectory
    Behavior-->>Cascade: exfil chain alert
    Cascade-->>Agent: deny + quarantine
    Cascade->>Mesh: publish behavioral shard
    Cascade->>API: audit event
```
