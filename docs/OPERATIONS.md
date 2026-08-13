# Operations Runbook

## Local development

```bash
make install
make dev          # API :8080, Mesh :8081, Agent :9090
make test
make example      # Python SDK demo
```

Environment variables:

| Variable | Default | Component |
|----------|---------|-----------|
| `GUARD_API_PORT` | 8080 | API |
| `GUARD_MESH_PORT` | 8081 | Mesh |
| `GUARD_AGENT_PORT` | 9090 | Agent |
| `GUARD_POLICY_PATH` | policies/default/... | API/Agent |
| `GUARD_API_URL` | http://localhost:8080 | Agent/Mesh |
| `GUARD_MESH_URL` | http://localhost:8081 | Agent |
| `GUARD_REQUIRE_AUTH` | unset | API auth enforcement |
| `GUARD_AGENT_ID` | auto | Agent identity |

On first API boot, a bootstrap API key is printed once: `pg_dev_...`.

## Health checks

```bash
curl -s localhost:8080/health
curl -s localhost:8081/health
curl -s localhost:9090/v1/health
curl -s localhost:8080/metrics
curl -s localhost:8080/api/v1/fleet/summary
```

## Alerting suggestions

| Signal | Condition | Action |
|--------|-----------|--------|
| `palisad_decisions_total{action=deny}` spike | > 5× baseline 5m | Investigate FP or attack |
| `palisad_budget_blocks_total` | any sustained | Agent runaway / malicious loop |
| Agent `status=offline` | > 5m | Page owner; check sidecar |
| Mesh circuit open | breaker tripped | Pause mesh ingest; review shards |
| Approval queue depth | > 50 | Scale reviewers / tighten auto-deny |

## Incident: suspected prompt-injection outbreak

1. Freeze policy updates.
2. Raise default disposition — push emergency policy deny on `http.post` if needed.
3. Quarantine affected `session_id`s (agents already self-quarantine on critical chains).
4. Export `/api/v1/events` for window; push IOCs as shards.
5. Verify GuardMesh propagation; if FP storm, rely on circuit breaker and pin trusted shards only.

## Incident: MCP supply-chain concern

1. Disable server in `/api/v1/mcp/servers` (`enabled: false`).
2. Pin expected hash before re-enable.
3. Rotate any secrets the agent could have accessed.

## Backup / restore (MVP)

State is in-memory. For durability before Postgres GA:

- Export policies: `GET /api/v1/policies/active` → Git
- Export shards: `GET /api/v1/shards` → object storage
- Export events: stream to SIEM

## Capacity notes

| Component | MVP scale | Next |
|-----------|-----------|------|
| API | Single process, in-memory | Postgres + replicas |
| Agent | One per host/pod | HPA on CPU/RPS |
| Mesh | HTTP fan-out | libp2p gossipsub |
| Verdict cache | 10k entries / agent | Redis shared (optional) |

## Deployment topologies

**Sidecar (recommended):** Guard agent container next to agent workload; localhost invoke.

**Gateway:** Central Guard for many agents (lower isolation, simpler ops).

**Docker Compose:** see `docker-compose.yml`.
