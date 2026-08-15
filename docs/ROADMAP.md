# Palisad Guard — Roadmap

## Phase 0: MVP (Current)

**Goal**: Functional runtime protection with policy enforcement and shard gossip — **native Rust**.

- [x] Core policy engine with YAML rules (`palisad-core`)
- [x] Threat shard format and matching
- [x] Session risk scoring + quarantine
- [x] Runtime agent sidecar (`palisad-agent`)
- [x] Control plane API (`palisad-api`)
- [x] GuardMesh HTTP relay (`palisad-mesh`)
- [x] Python SDK (HTTP client)
- [x] Example agent integration
- [x] Default policy pack (OWASP-aligned)
- [x] Hash-chained audit log
- [x] IFC taint + emergency lockdown + output inspection
- [x] SQLite WAL persistence (audit, shards, tenants, keys)
- [x] Ed25519 signed GuardMesh gossip
- [x] API key scopes + `PALISAD_REQUIRE_AUTH`
- [x] Multi-tenant isolation
- [x] CI + red-team corpus + load test
- [x] Compiled policies (regex-at-load) + indexed shards + LRU verdict cache
- [x] Fail-closed Python SDK + Prometheus on the agent hot path

**Success criteria**: Block a malicious tool invocation end-to-end in < 50ms on native binaries.

---

## Phase 1: Alpha (Weeks 1-4)

**Goal**: Usable by early adopters with basic fleet management.

### Runtime
- [x] MCP connect allowlist + hash pin (`mcp.connect` in cascade)
- [x] HITL approval queue (create / list; decide UX still Alpha)
- [x] Response inspection (`/v1/inspect-result`)
- [ ] Memory/context poisoning detection (RAG content labeling)

### Control Plane
- [ ] Web dashboard (fleet overview, live events, policy editor)
- [x] Agent registration (`/v1/fleet/agents`) + fleet summary
- [ ] Policy versioning and rollback
- [ ] Webhook alerts (Slack, PagerDuty)

### GuardMesh
- [ ] Shard reputation scoring
- [ ] Peer discovery and health monitoring
- [ ] Shard deduplication and conflict resolution

### SDK
- [ ] TypeScript/JavaScript SDK
- [ ] LangChain integration (callback handler)
- [ ] OpenAI Agents SDK middleware

---

## Phase 2: Beta (Weeks 5-8)

**Goal**: Production-ready for security-conscious teams.

### Runtime
- [ ] libp2p P2P gossip (replace HTTP relay)
- [ ] Ed25519 shard signing and verification
- [ ] mTLS agent-to-control-plane
- [ ] OPA/Rego policy engine (alongside YAML)
- [ ] Information flow control (trusted/untrusted labels)

### Control Plane
- [ ] PostgreSQL backend
- [ ] Multi-tenant organization support
- [ ] RBAC for security team
- [ ] SIEM export (CEF, JSON streaming)
- [ ] Compliance reporting (SOC2 controls mapping)

### Integrations
- [ ] Kubernetes operator (sidecar injection)
- [ ] Docker Compose production template
- [ ] Terraform modules for AWS/GCP

### Benchmarking
- [ ] Agent Security Bench (ASB) evaluation
- [ ] InjecAgent benchmark suite
- [ ] Performance profiling (target: < 5ms p99)

---

## Phase 3: GA (Weeks 9-16)

**Goal**: Enterprise-grade AI agent runtime security platform.

### Enterprise
- [ ] SSO (SAML/OIDC)
- [ ] On-premise deployment package
- [ ] Air-gapped GuardMesh (internal gossip only)
- [ ] Custom shard feeds (ISAC integration)
- [ ] SLA monitoring and uptime guarantees

### Advanced Detection
- [ ] ML-based anomaly detection on agent trajectories
- [ ] Behavioral baselines per agent type
- [ ] Tool chain attack graph analysis
- [ ] MCP supply chain verification (server hash pinning)

### Ecosystem
- [ ] Palisad Guard certification program for agent frameworks
- [ ] Community shard sharing network
- [ ] Partner integrations (Wiz, CrowdStrike telemetry)
- [ ] Marketplace for policy packs

---

## Competitive Positioning Timeline

```
Now (MVP)     Alpha           Beta            GA
   │            │               │               │
   ▼            ▼               ▼               ▼
Dev teams    Startups        Mid-market      Enterprise
testing      piloting        deploying       standard
```

### Key differentiators maintained across all phases:

1. **Speed**: Decentralized shard gossip (seconds, not hours)
2. **Lightweight**: Sidecar model, not platform lock-in
3. **Agent-native**: Built for tool/MCP layer, not retrofitted
4. **Open core**: Policy format and shard spec published
