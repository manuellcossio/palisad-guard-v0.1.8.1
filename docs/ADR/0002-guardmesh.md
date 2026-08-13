# ADR-0002: GuardMesh Adaptive Threat Gossip

## Status

Accepted

## Context

Central signature feeds are too slow for zero-day agent abuse. Palisad ships GuardMesh as a first-class, always-on threat gossip fabric for the agent fleet.

## Decision

- On high-confidence local denies (`shard_on_match` or behavioral block), emit a `ThreatShard` with hash + sketch + indicators.
- Publish to mesh relay; peers ingest into local cascade.
- Protect with circuit breakers against FP storms / poisoned peers.
- Sign gossip with Ed25519 (`SignedEnvelope<ThreatShard>`). Mesh **rejects** unsigned or unknown keys.
- Persist verified shards in SQLite (`mesh.db`). Share `PALISAD_DATA_DIR/keys/*.pub` as the trust root.

## Consequences

- Novel threats propagate in seconds across the fleet; forged shards do not.
- Requires reputation / breaker logic from day one
- MVP uses HTTP relay; interface preserved for libp2p migration
