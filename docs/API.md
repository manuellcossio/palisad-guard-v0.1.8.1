# Control Plane API Reference

Base URL (local): `http://localhost:8080`  
Auth: `Authorization: Bearer <api_key>` (optional in local dev unless `GUARD_REQUIRE_AUTH=1`)

Machine-readable: `GET /api/v1/openapi.json`

## Meta

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness + counts |
| GET | `/metrics` | Prometheus exposition |
| GET | `/api/v1/openapi.json` | OpenAPI stub |

## Tenancy

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/tenants` | admin | List tenants |
| POST | `/api/v1/tenants` | admin | Create `{ name, plan }` |

## Policies

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/policies/active` | read | Current PolicyPack |
| GET | `/api/v1/policies/versions` | read | Version history |
| POST | `/api/v1/policies` | write | Replace active policy (returns signed envelope) |
| POST | `/api/v1/policies/verify` | read | Verify SignedEnvelope\<PolicyPack\> |

## Threat shards

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/shards` | read | List shards |
| POST | `/api/v1/shards` | write | Ingest shard |
| POST | `/api/v1/shards/batch` | write | Bulk ingest |
| POST | `/api/v1/shards/signed` | write | Ingest verified signed shard |

## Audit

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/api/v1/events` | write | Ingest AuditEvent |
| GET | `/api/v1/events?limit=&session_id=` | read | Query events |

## Fleet

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/api/v1/agents/register` | write | Register agent |
| POST | `/api/v1/agents/:id/heartbeat` | write | Heartbeat |
| GET | `/api/v1/agents` | read | List with online/stale/offline |
| GET | `/api/v1/fleet/summary` | read | Aggregate fleet + metrics snapshot |

## Approvals (HITL)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/approvals` | approve | Pending queue |
| POST | `/api/v1/approvals` | write | Enqueue high-risk action |
| POST | `/api/v1/approvals/:id/decide` | approve | `{ decision: approved\|denied, note? }` |

## MCP registry

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/api/v1/mcp/servers` | read | Allowlist |
| POST | `/api/v1/mcp/servers` | admin | Register / update server |

## Runtime Agent (data plane)

Base: `http://localhost:9090`

| Method | Path | Description |
|--------|------|-------------|
| GET | `/v1/health` | Agent health + cache stats |
| POST | `/v1/invoke` | Evaluate tool invocation |
| GET | `/v1/session/:id` | Session risk state |
| GET | `/v1/shards` | Local shard cache |

### Invoke example

```bash
curl -s -X POST http://localhost:9090/v1/invoke \
  -H 'Content-Type: application/json' \
  -d '{
    "tool": "shell.execute",
    "args": { "command": "rm -rf /" },
    "session_id": "s-1",
    "agent_id": "agent-demo",
    "tenant_id": "tenant_default"
  }'
```

## Error model

- `400` invalid payload
- `401` missing/invalid API key
- `403` insufficient scope or blocked invocation (agent)
- `404` missing resource
- `503` approval queue saturated
