# Palisad Guard — Documentation Hub

**Palisad Guard** is an enterprise runtime security platform for AI agents.  
It evaluates every tool invocation, MCP connection, and multi-step trajectory before execution — then shares adaptive threat intelligence across the fleet via GuardMesh.

| Audience | Start here |
|----------|------------|
| Executives / product | [PRODUCT.md](PRODUCT.md) |
| Security architects | [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md) |
| Platform engineers | [ARCHITECTURE.md](ARCHITECTURE.md), [DATA_MODEL.md](DATA_MODEL.md) |
| Operators / SRE | [OPERATIONS.md](OPERATIONS.md) |
| Developers integrating agents | [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md), [API.md](API.md) |
| Decision history | [ADR/](ADR/) |
| Competitive / market context | [ANALYSIS.md](ANALYSIS.md) |
| Timeline | [ROADMAP.md](ROADMAP.md) |
| CI template | [CI.md](CI.md) |

## System at a glance

```
AI Agent ──► SDK ──► Runtime Agent (DetectionCascade)
                            │
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
           Policies      GuardMesh     Audit/SIEM
              ▲             │
              └──── Control Plane API ◄── Security Team
```

## Quick links

- Local stack: `make install && make dev`
- Agent proxy: `http://localhost:9090`
- Control plane: `http://localhost:8080`
- Metrics: `GET /metrics`

## Version

Documentation tracks **Palisad Guard v0.2.0** — native Rust DetectionCascade, SQLite persistence, Ed25519 GuardMesh, scoped API keys, IFC, lockdown, hash-chained audit.
