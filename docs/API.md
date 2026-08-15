# Control Plane API Reference

**Palisad Guard v0.2.0** — native Rust binaries: `palisad-api` (:8080), `palisad-mesh` (:8081), `palisad-agent` (:9090).

Auth: `Authorization: Bearer <api_key>` or `X-Api-Key`.  
With `PALISAD_REQUIRE_AUTH=1`, missing/invalid keys return **401**. In local dev (flag unset), a missing key is treated as demo admin on `tenant-demo`; a real key still isolates that tenant.

## Meta

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | public | Liveness + version |
| GET | `/metrics` | public | Prometheus gauges |

## Tenancy & keys (`palisad-api`)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/v1/tenants` | read | List tenants (non-admin: own tenant only) |
| POST | `/v1/tenants` | admin | Create `{ name }` |
| POST | `/v1/api-keys` | admin | Create key `{ tenant_id, scopes? }` — plaintext returned once |

Scopes: `read`, `write`, `admin`, `approve` (`admin` implies all).

## Fleet

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/v1/fleet/agents` | read | Agents for the caller's tenant |
| POST | `/v1/fleet/agents` | write | Register / upsert `{ id, hostname, status?, tenant_id? }` |
| GET | `/api/v1/fleet/summary` | read | `{ agents, count, online }` |

## Approvals (HITL)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/v1/approvals` | read | Queue (tenant-scoped) |
| POST | `/v1/approvals` | write | Enqueue `{ invocation, reason? }` |

## Threat shards (control plane)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/v1/shards` | read | Tenant shards + global (mesh) shards |
| POST | `/v1/shards` | write | Ingest shard (non-admin tagged to caller tenant) |

## GuardMesh (`palisad-mesh` :8081)

Gossip **must** be an Ed25519 `SignedEnvelope<ThreatShard>`. Unsigned or bad signatures → **401**.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness |
| POST | `/v1/gossip` | Ingest signed shard; fan-out to peers |
| GET | `/v1/shards` | Verified shard cache |
| GET / POST | `/v1/peers` | Peer list / add `{ url }` |

If `PALISAD_MESH_TOKEN` or `PALISAD_REQUIRE_AUTH` is set, mesh routes also require a bearer token.

## Runtime Agent (`palisad-agent` :9090)

Default bind: `127.0.0.1` (localhost sidecar). Persist: `$PALISAD_DATA_DIR/agent.db`.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` `/v1/health` | Liveness |
| GET | `/metrics` | Prometheus counters/gauges for the evaluate path |
| GET | `/v1/ready` | Ready + lockdown + audit tip + stats |
| POST | `/v1/invoke` | Evaluate tool invocation (403 if denied) |
| POST | `/v1/inspect-result` | Scan tool output (403 if blocked) |
| POST | `/v1/lockdown` | `{ mode: normal\|elevated\|lockdown, reason? }` |
| GET | `/v1/audit` | Recent hash-chained records |
| GET | `/v1/audit/verify` | `{ ok, tip }` |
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
    "tenant_id": "tenant-demo"
  }'
```

## Error model

- `400` invalid payload
- `401` missing/invalid API key or mesh signature
- `403` insufficient scope or blocked invocation
- `404` missing resource
