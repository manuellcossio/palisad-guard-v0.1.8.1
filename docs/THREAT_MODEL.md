# Threat Model — Palisad Guard

**Version: v0.2.0** (Rust data plane + signed GuardMesh).

## Scope

This threat model covers **AI agents with tool use**, including MCP-connected agents, operating under Palisad Guard mediation.

Assets:

- Secrets and credentials accessible to tools
- Customer / regulated data in DBs, files, RAG stores
- Integrity of production systems (shell, cloud APIs)
- Trustworthiness of the agent fleet and MCP supply chain
- Confidentiality of audit logs and threat shards

## Adversaries

| Adversary | Capability |
|-----------|------------|
| External attacker via prompt injection | Poison untrusted content the agent reads |
| Malicious / compromised MCP server | Tool poisoning, rug pulls, data theft |
| Insider with agent config access | Over-permission policies, disable Guard |
| Compromised peer on GuardMesh | Inject false shards / FP storms |
| Autonomous agent gone wrong | Goal hijack, runaway loops, accidental destruction |

## Attack surfaces (OWASP-aligned)

### Application layer
- Direct / indirect prompt injection
- Goal hijacking across multi-turn sessions
- Memory / context poisoning

### Tool & MCP layer (primary)
- Unauthorized tool invocation
- Privilege escalation via tool chaining
- MCP server spoofing / hash mismatch
- Destructive shell and credential access

### Data layer
- Exfiltration via `http.post`, email, paste sites
- RAG corpus poisoning influencing later actions

### Control plane
- Policy tampering
- API key theft
- Mesh poisoning

## Trust boundaries

```
[Untrusted content] ──► [Agent LLM] ──► [Palisad Runtime] ──► [Tools/MCP]
                              │                 │
                              │                 ├── Control Plane (authz)
                              │                 └── GuardMesh (signed intel)
                              ▼
                        [Human operator]
```

**Invariant:** The LLM never talks to privileged tools without crossing Palisad.

## Mitigations mapped

| Threat | Mitigation in Palisad |
|--------|----------------------|
| Destructive commands | Policy deny + adaptive shard |
| Prompt injection in args | Policy patterns + heuristics |
| Secret read → exfil | Behavior monitor tool-chains + session quarantine |
| MCP rug pull | Pinned hashes in McpGateway |
| Runaway agent loops | RateBudget |
| Mesh FP storm | CircuitBreaker on mesh match rate |
| Policy tampering | Ed25519 signed envelopes |
| High-risk ambiguous actions | ApprovalQueue (HITL) |
| Replay / duplicate eval cost | VerdictCache |
| Lack of attribution | AuditEvent trail with evidence + layers |

## Residual risks

1. Agent bypasses SDK and calls tools directly (deploy Guard as mandatory sidecar / network policy).
2. Novel semantic attacks with no pattern/chain footprint (future: ML trajectory models).
3. Compromised control plane admin key (mitigate with HSM, SSO, break-glass in GA).
4. Side-channel leakage in tool *results* (response inspection roadmap).

## Assumptions

- Runtime Agent is co-located or network-mandatory for tool egress.
- Policies are reviewed like firewall rules.
- Mesh peers in enterprise mode are authenticated (mTLS in Beta+).
