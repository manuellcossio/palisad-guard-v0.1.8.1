# Operations Runbook

Requires Rust stable (`rustup`). Binaries: `palisad-api`, `palisad-mesh`, `palisad-agent`.

```bash
make install
make dev          # API :8080, Mesh :8081, Agent :9090
make test
make e2e
make loadtest     # p50/p99 vs local agent (stack must be up)
make example
```

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `PALISAD_DATA_DIR` | `./data` | SQLite + Ed25519 keys |
| `PALISAD_API_PORT` | 8080 | API |
| `PALISAD_MESH_PORT` | 8081 | Mesh |
| `PALISAD_AGENT_PORT` | 9090 | Agent |
| `PALISAD_BIND` | agent `127.0.0.1`; api/mesh `0.0.0.0` | Listen address |
| `PALISAD_POLICY` / `GUARD_POLICY_PATH` | `policies/default/...` | Agent policy pack |
| `PALISAD_MESH_URL` | unset | Agent → mesh gossip |
| `PALISAD_MESH_TOKEN` | unset | Shared bearer for mesh (optional extra auth) |
| `PALISAD_AGENT_ID` | `agent-local` | Agent identity |
| `PALISAD_TENANT_ID` | `tenant-demo` | Tenant tag on persisted agent data |
| `PALISAD_REQUIRE_AUTH` / `GUARD_REQUIRE_AUTH` | unset | `1` = 401 without API key / mesh token |
| `PALISAD_CORS_ORIGINS` | empty (deny) | Comma-separated browser origins |
| `PALISAD_TLS_CERT` / `PALISAD_TLS_KEY` | unset | PEM paths for native TLS |
| `RUST_LOG` | info | tracing |

On first API boot a bootstrap **admin** key is printed and written to `$PALISAD_DATA_DIR/bootstrap.key` (mode 0600). Plaintext is **not** stored in SQLite.

## Health checks

```bash
curl -s localhost:8080/health
curl -s localhost:8081/health
curl -s localhost:9090/v1/health
curl -s localhost:9090/metrics
curl -s localhost:8080/metrics
curl -s localhost:8080/api/v1/fleet/summary
```

With `PALISAD_REQUIRE_AUTH=1`:

```bash
curl -s -H "Authorization: Bearer $PALISAD_KEY" localhost:8080/api/v1/fleet/summary
```

## Persistence / backup

State lives under `PALISAD_DATA_DIR`:

- `api.db`, `agent.db`, `mesh.db` (SQLite WAL)
- `keys/ed25519.key` + `ed25519.pub`

Backup: stop processes or `sqlite3 *.db '.backup ...'`, plus copy `keys/` and `bootstrap.key`. Restore the directory and restart.

## Alerting suggestions

| Signal | Condition | Action |
|--------|-----------|--------|
| `palisad_shards` drop after restart | persistence failure | Check `PALISAD_DATA_DIR` volume |
| Mesh `invalid_shard_signature` | spike | Compromised or misconfigured agent key |
| `palisad_budget_blocks` | any sustained | Agent runaway / malicious loop |
| Agent offline | > 5m | Page owner; check sidecar |

## Incident: suspected prompt-injection outbreak

1. Freeze policy updates.
2. `POST /v1/lockdown` `{ "mode": "elevated" }` on affected agents.
3. Quarantine is automatic on critical tool-chains.
4. Export audit: `GET /v1/audit` (agent) or copy `agent.db`.
5. Push verified shards only (signed gossip).

## Incident: MCP supply-chain concern

1. Disable the server in the agent MCP registry / policy.
2. Pin expected hash before re-enable.
3. Rotate any secrets the agent could have accessed.

## Capacity notes

| Component | Current | Next |
|-----------|---------|------|
| API / agent / mesh | SQLite WAL on local disk | Postgres + replicas |
| Agent | One per host/pod, localhost bind | HPA on CPU/RPS |
| Mesh | Signed HTTP fan-out | libp2p gossipsub |
| Verdict cache | in-process | Redis optional |

## Deployment topologies

**Sidecar (recommended):** Guard agent container next to the workload; invoke on localhost.

**Gateway:** Central Guard for many agents (lower isolation, simpler ops).

**Docker Compose:** `docker-compose.yml` — set `PALISAD_BIND=0.0.0.0` and a shared `PALISAD_DATA_DIR` volume so mesh can verify agent signatures.
