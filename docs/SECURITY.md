# Security Design

Palisad Guard **v0.2.0** — what the **Rust binaries actually enforce**.

## Principles

1. **Default deny** — unknown tools blocked unless policy allows.
2. **Fail closed on critical paths** — budget / MCP / quarantine / bad mesh signature deny.
3. **Defense in depth** — DetectionCascade layers; no single detector is authoritative alone.
4. **Evidence over vibes** — every decision carries structured `Evidence[]`.
5. **Least privilege** — MCP allowlists, rate budgets, session quarantine, scoped API keys.
6. **Integrity of intel** — Ed25519 signed GuardMesh envelopes; unsigned gossip is rejected.
7. **Durable audit** — hash-chained audit + shards + tenants + keys persist in SQLite (WAL).

## Cryptography (implemented)

| Artifact | Algorithm | Where |
|----------|-----------|--------|
| Mesh / shard envelope | Ed25519 (`palisad-core::crypto`) | Agent signs; mesh verifies against `PALISAD_DATA_DIR/keys/*.pub` |
| Content binding | SHA-256 of payload JSON | Inside signed envelope message |
| API keys | SHA-256 at rest | SQLite `api_keys.hash` — plaintext shown once (`bootstrap.key` mode 0600) |
| Audit chain | SHA-256 hash chain | `audit_records` table + in-memory verify |

Keys: `SigningIdentity::load_or_create($PALISAD_DATA_DIR/keys)`. Production: protect that directory; rotate by adding a new keypair and distributing the `.pub` to mesh `keys/`.

Optional TLS: set `PALISAD_TLS_CERT` + `PALISAD_TLS_KEY` (PEM). Otherwise terminate TLS at the load balancer / Caddy.

## Authentication (implemented)

- Header: `Authorization: Bearer <api_key>` or `X-Api-Key`
- Scopes: `read`, `write`, `admin`, `approve` (`admin` implies all; `write`/`approve` imply `read`)
- `PALISAD_REQUIRE_AUTH=1` or `GUARD_REQUIRE_AUTH=1` — unauthenticated API/mesh requests return **401** (except `/health`, `/metrics`)
- Without the flag (local dev): missing key is treated as demo **admin** on `tenant-demo`. Presenting a real key still isolates that tenant.
- GuardMesh: always requires a valid Ed25519 envelope. If `PALISAD_MESH_TOKEN` or `PALISAD_REQUIRE_AUTH` is set, gossip also requires the bearer token.

## Authorization model

| Action | Scope |
|--------|-------|
| Read policies, shards, events, fleet (own tenant) | `read` |
| Ingest shards, register agents, create approvals | `write` |
| Manage tenants, create API keys | `admin` |
| Decide approvals | `approve` or `admin` |

Non-admin list/ingest is filtered by `tenant_id`. Global (mesh) shards have `tenant_id = NULL` and are visible to every tenant.

## Persistence

| Process | File under `PALISAD_DATA_DIR` (default `./data`) |
|---------|-----------------------------------------------|
| `palisad-api` | `api.db` — tenants, keys, fleet, approvals, shards |
| `palisad-agent` | `agent.db` — audit chain + local shards |
| `palisad-mesh` | `mesh.db` — verified shards + peers |
| signing | `keys/ed25519.key` (0600) + `keys/ed25519.pub` |

Restarting a process reloads state. Corrupt audit chains are refused (fail closed).

## CORS / bind

- CORS: **denied by default**. Set `PALISAD_CORS_ORIGINS=https://app.example.com,...` to allow browsers.
- Agent bind default: `127.0.0.1` (localhost sidecar). Override with `PALISAD_BIND=0.0.0.0` in Docker.
- API / mesh default bind: `0.0.0.0`.

## Audit requirements

Every mediated invocation appends a `ChainedAuditRecord` (seq, prev_hash, hash, event) to SQLite.

## Hardening checklist

- [x] Persist audit / shards / tenants / keys (SQLite WAL)
- [x] Ed25519 signed GuardMesh gossip; reject unsigned
- [x] API key scopes + `PALISAD_REQUIRE_AUTH`
- [x] Tenant isolation on control-plane reads/writes
- [x] Restrictive CORS; optional native TLS
- [x] Agent listens on localhost by default
- [ ] Run Runtime Agent as non-root sidecar
- [ ] NetworkPolicy: agent egress only via Guard
- [ ] Enable `PALISAD_REQUIRE_AUTH=1` outside local dev
- [ ] Rotate API keys quarterly; rotate Ed25519 mesh keys
- [ ] Pin MCP server hashes
- [ ] Review policy packs via PR (GitOps)
- [ ] Scrape `/metrics` and alert on deny spikes
- [ ] Export audit stream to SIEM

## Vulnerability disclosure

Report security issues to `security@palisad.dev`. Do not file public issues for exploitable defects.
