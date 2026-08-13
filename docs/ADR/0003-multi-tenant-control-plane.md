# ADR-0003: Multi-tenant Control Plane

## Status

Accepted

## Context

Enterprise buyers require isolation between business units, scoped API keys, fleet views, and human approval workflows.

## Decision

Introduce first-class `Tenant`, `ApiKey` (hashed), `AgentRegistration`, `ApprovalQueue`, and MCP registry in the control plane API. MVP stores state in-memory with a clear swap path to Postgres.

Auth scopes: `read | write | admin | approve`.

## Consequences

- Enables SaaS and on-prem multi-org deployments
- In-memory MVP is not durable — operators must GitOps policies / export shards until DB lands
- Sets contract for future SSO/OIDC without redesigning resources
