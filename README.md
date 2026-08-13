# Palisad Guard v0.1.8.1

**Runtime security for AI agents** — enterprise-grade, adaptive, distributed.

Palisad Guard is the control plane and data-plane agent that mediates every tool call, MCP connection, and multi-step trajectory before execution. Threat intelligence propagates across the fleet through **GuardMesh** in seconds.

📚 **Documentation hub:** [docs/INDEX.md](docs/INDEX.md)

## Why Palisad

| Traditional defenses | Palisad Guard |
|---|---|
| Signature updates in hours | Adaptive **shards** via GuardMesh in seconds |
| File malware focus | Tool abuse, injection, MCP poisoning, exfil chains |
| Stateless prompt filters | Stateful session risk + quarantine |
| Single detector | Multi-layer **DetectionCascade** with evidence |

## Architecture

```
AI Agent + SDK
      │
      ▼
Runtime Agent — DetectionCascade
  Budget · MCP Gateway · Cache · Policy · Similarity · Heuristics · Behavior
      │
      ├── GuardMesh (threat gossip)
      └── Control Plane (tenants, policies, fleet, approvals, metrics)
```

## Monorepo

```
packages/core         DetectionCascade + crypto + MCP + budgets + metrics
packages/api          Enterprise control plane
packages/mesh         GuardMesh relay
packages/agent-node   Runtime agent (dev)
packages/agent        Runtime agent (Go)
packages/sdk-python   Python SDK
policies/             Policy packs
docs/                 Full documentation set
```

## Quick start

```bash
make install
make dev
```

- Control plane: http://localhost:8080
- Mesh: http://localhost:8081
- Agent: http://localhost:9090
- Metrics: http://localhost:8080/metrics
- OpenAPI: http://localhost:8080/api/v1/openapi.json

```bash
curl -X POST http://localhost:9090/v1/invoke \
  -H 'Content-Type: application/json' \
  -d '{"tool":"shell.execute","args":{"command":"rm -rf /"},"session_id":"demo"}'
```

## Capabilities

- [x] Multi-layer DetectionCascade with evidence trail
- [x] Adaptive shards + GuardMesh gossip
- [x] Behavior tool-chain detection + session quarantine
- [x] Similarity near-duplicate matching
- [x] MCP allowlist + supply-chain hash pinning
- [x] Per-agent rate budgets
- [x] Ed25519 signed policy/shard envelopes
- [x] Human approval queue
- [x] Multi-tenant control plane + API keys
- [x] Prometheus metrics
- [x] Python SDK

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

## License

Proprietary — Palisad / Manuel Cossio © 2026
