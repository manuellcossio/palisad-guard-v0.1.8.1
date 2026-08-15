# Palisad Guard v0.2.0

**Runtime security for AI agents** — native Rust, enterprise-grade, adaptive, distributed.

Palisad Guard is the control plane and data-plane agent that mediates every tool call, MCP connection, and multi-step trajectory before execution. Threat intelligence propagates across the fleet through **GuardMesh** in seconds.

The product is a **Rust workspace**. Detection, agent, API, and mesh run as compiled binaries — not a TypeScript service. State persists in SQLite; GuardMesh gossip is Ed25519-signed; the control plane is multi-tenant with scoped API keys.

📚 **Documentation hub:** [docs/INDEX.md](docs/INDEX.md)

## Why Palisad

| Traditional defenses | Palisad Guard |
|---|---|
| Signature updates in hours | Adaptive **shards** via GuardMesh in seconds |
| File malware focus | Tool abuse, injection, MCP poisoning, exfil chains |
| Stateless prompt filters | Stateful session risk + quarantine |
| Single detector | Multi-layer **DetectionCascade** with evidence |
| Interpreter runtimes | Native Rust — low latency, real concurrency |

## Architecture

```
AI Agent + Python SDK
      │
      ▼
palisad-agent  — DetectionCascade (Rust)
  Budget · MCP Gateway · Cache · Policy · Similarity · Heuristics · Behavior · IFC
      │
      ├── palisad-mesh   GuardMesh threat gossip
      └── palisad-api    tenants, fleet, approvals, metrics
```

## Workspace

```
crates/palisad-core     DetectionCascade engine
crates/palisad-agent    Runtime sidecar (:9090)
crates/palisad-api      Control plane (:8080)
crates/palisad-mesh     GuardMesh relay (:8081)
packages/sdk-python     HTTP client SDK
policies/               YAML policy packs
docs/                   Full documentation set
```

## Quick start

Requires [Rust](https://rustup.rs) (stable).

```bash
make install
make dev
```

- Control plane: http://localhost:8080
- Mesh: http://localhost:8081
- Agent: http://localhost:9090
- Metrics: http://localhost:8080/metrics

```bash
curl -X POST http://localhost:9090/v1/invoke \
  -H 'Content-Type: application/json' \
  -d '{"tool":"shell.execute","args":{"command":"rm -rf /"},"session_id":"demo"}'
```

```bash
make test       # unit + SQLite/Ed25519/red-team corpus
make e2e        # live stack + persistence restart
make loadtest   # p50/p99 vs local agent
```

## Capabilities

- [x] Native Rust DetectionCascade with evidence trail
- [x] Adaptive shards + GuardMesh gossip
- [x] Behavior tool-chain detection + session quarantine
- [x] Similarity near-duplicate matching
- [x] MCP allowlist + supply-chain hash pinning
- [x] Per-tenant rate budgets
- [x] Information-flow (IFC) taint on secret → network
- [x] Human approval queue
- [x] Multi-tenant control plane + hashed API keys
- [x] Prometheus metrics (agent + API)
- [x] Hash-chained audit log
- [x] Emergency lockdown
- [x] Python SDK (fail-closed HTTP client)
- [x] SQLite WAL persistence + Ed25519 GuardMesh + scoped API keys
- [x] Compiled policy engine, O(1) shard lookup, generation-stamped LRU cache

## Docs

| Doc | Purpose |
|-----|---------|
| [docs/INDEX.md](docs/INDEX.md) | Hub |
| [docs/PRODUCT.md](docs/PRODUCT.md) | Product vision |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Threat model |
| [docs/API.md](docs/API.md) | API reference |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Runbook |
| [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) | Integration |
| [docs/CI.md](docs/CI.md) | GitHub Actions |

## License

Proprietary — Palisad / Manuel Cossio © 2026
