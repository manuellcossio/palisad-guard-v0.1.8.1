# Security Design

## Principles

1. **Default deny** — unknown tools blocked unless policy allows.
2. **Fail closed on critical paths** — budget/MCP/quarantine failures deny.
3. **Defense in depth** — cascade layers; no single detector is authoritative alone for complex abuse.
4. **Evidence over vibes** — every decision carries structured Evidence[].
5. **Least privilege for agents** — MCP allowlists, rate budgets, session quarantine.
6. **Integrity of intel** — signed policy/shard envelopes (Ed25519).
7. **Human override for severity** — approval queue for critical ambiguous actions.

## Cryptography

| Artifact | Algorithm | Purpose |
|----------|-----------|---------|
| Policy / shard envelope | Ed25519 | Authenticity + integrity |
| Content binding | SHA-256 | Detect payload swap post-sign |
| API keys | SHA-256 at rest | Never store plaintext secrets |
| Invocation fingerprint | SHA-256 | Verdict cache key |

Key generation: `generateSigningKeyPair()` in `@palisad/core`.  
Production: load keys from KMS/HSM; rotate with `key_id`.

## Authentication (control plane)

- Header: `Authorization: Bearer <api_key>` or `X-Api-Key`
- Scopes: `read`, `write`, `admin`, `approve`
- `GUARD_REQUIRE_AUTH=1` enforces keys (recommended outside local dev)

## Authorization model

| Action | Scope |
|--------|-------|
| Read policies, shards, events, fleet | `read` |
| Ingest shards, register agents, emit events | `write` |
| Manage tenants, MCP registry | `admin` |
| Decide approvals | `approve` or `admin` |

## Audit requirements

Every mediated invocation should produce an `AuditEvent` including:

- tool, args (consider redaction for secrets)
- action, disposition, severity, risk_score
- matched_rules / matched_shards
- evidence[] and layers_hit[]
- from_cache flag

Retention: tenant setting `retention_days` (default 90).

## Hardening checklist

- [ ] Run Runtime Agent as non-root sidecar
- [ ] NetworkPolicy: agent egress only via Guard
- [ ] Enable `GUARD_REQUIRE_AUTH=1`
- [ ] Rotate API keys quarterly
- [ ] Pin MCP server hashes
- [ ] Review policy packs via PR (GitOps)
- [ ] Scrape `/metrics` and alert on deny spikes
- [ ] Export audit stream to SIEM

## Vulnerability disclosure

Report security issues to `security@palisad.dev` (placeholder). Do not file public issues for exploitable defects.
