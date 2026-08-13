# ADR-0003: Multi-tenant Control Plane

## Status

Accepted

## Context

Enterprise buyers require isolation between business units, scoped API keys, fleet views, and human approval workflows.

## Decision

Introduce first-class `Tenant`, `ApiKey` (SHA-256 at rest), `FleetAgent`, and `ApprovalQueue` in `palisad-api`. State is durable SQLite WAL (`PALISAD_DATA_DIR/api.db`); Postgres remains the scale-out path.

Auth scopes: `read | write | admin | approve`. Enforce with `PALISAD_REQUIRE_AUTH=1` outside local dev. List/ingest is tenant-scoped unless the caller is `admin`.

## Consequences

- Enables SaaS and on-prem multi-org deployments
- Restart no longer wipes tenants, keys, fleet, or shards
- Sets contract for future SSO/OIDC without redesigning resources
