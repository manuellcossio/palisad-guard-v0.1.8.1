# Análisis de mercado y producto — Palisad Guard

## 1. El problema

Los agentes de IA no solo generan texto: invocan herramientas, conectan MCP, leen datos y ejecutan acciones a velocidad de máquina. El antivirus tradicional, el IAM estático y los filtros de prompt no cubren ese momento de ejecución.

Tres fallas estructurales del stack actual:

1. **Latencia de intel** — las firmas centralizadas llegan horas tarde; un agente ya actuó.
2. **Ataques multi-paso** — prompt injection → lectura de secretos → `http.post` no cabe en un filtro de un solo turno.
3. **Supply chain agentic** — MCP servers, plugins y RAG son superficie nueva, no “archivos maliciosos”.

## 2. Tesis de Palisad

Palisad Guard es el **control plane de runtime** para agentes: evalúa cada invocación de herramienta antes de ejecutarse, acumula riesgo sobre la trayectoria de sesión y comparte inteligencia adaptativa (threat shards) por **GuardMesh** en segundos.

```
Detección local → Threat Shard → GuardMesh gossip → Fleet armado
```

## 3. Superficie de ataque (OWASP Agentic AI)

```
┌─────────────────────────────────────────┐
│  Application Layer                       │
│  Prompt injection, goal hijacking,       │
│  memory poisoning, multi-turn attacks    │
├─────────────────────────────────────────┤
│  Model Layer                             │
│  Output manipulation, jailbreaks         │
├─────────────────────────────────────────┤
│  Tool & MCP Layer  ◄── PRIMARY FOCUS    │
│  Tool poisoning, MCP rug pulls,          │
│  privilege escalation via tool chaining  │
├─────────────────────────────────────────┤
│  Data Layer                              │
│  RAG poisoning, exfiltration,            │
│  knowledge base manipulation           │
└─────────────────────────────────────────┘
```

## 4. Ventana de mercado

| Competidor típico | Enfoque | Gap |
|-------------------|---------|-----|
| Plataformas de runtime AI enterprise | Observabilidad + políticas pesadas | Complejidad / precio |
| Vendor lock-in de red/cloud | MCP o gateway monolítico | No portable |
| Guardrails solo de texto | Input/output LLM | No enforcement de tools |
| **Palisad Guard** | **Gossip + enforcement en el momento de acción** | **Nicho agent-native** |

## 5. Posicionamiento

> **Palisad Guard** intercepta, evalúa y bloquea acciones de agentes autónomos en tiempo real, con políticas declarativas, evidencia auditable e inteligencia distribuida via GuardMesh.

### Pilares

1. **Runtime Enforcement** — nada privilegiado corre sin evaluación.
2. **GuardMesh** — shards de amenaza agentic en segundos.
3. **Stateful Risk** — scoring sobre la trayectoria completa de sesión.
4. **Zero-Trust Default** — default-deny con YAML.
5. **Audit Everything** — trail hash-encadenado de cada decisión.
6. **Native Rust** — `palisad-agent` / `palisad-api` / `palisad-mesh` compilados; SDK Python solo como cliente HTTP.

### Despliegue

```
Modo Sidecar:    palisad-agent junto al workload (localhost :9090)
Modo Gateway:    palisad-api + palisad-mesh central para la flota
Modo SDK:        Wrapper Python (HTTP) en el código del agente
Modo MCP Proxy:  Evaluación mcp.connect en el cascade
```

## 6. Fases

Ver [ROADMAP.md](ROADMAP.md).

| Fase | Entregable |
|------|-----------|
| **MVP (v0.2.0)** | Rust DetectionCascade + GuardMesh firmado + SQLite + SDK Python |
| **Alpha** | Dashboard, fleet UX, MCP nativo, HITL completo |
| **Beta** | Gossip P2P, Postgres, Rego |
| **GA** | SSO, SIEM, on-prem, multi-tenant a escala |

## 7. Métricas de éxito

- Latencia p99 < 10ms en path de cache/policy
- Propagación de shard < 30s en red de 100 nodos
- Catch rate de tool-chain crítico > 95% en suites internas
- 100% de invocaciones mediadas auditadas
