import express from "express";
import cors from "cors";
import { join } from "path";
import { v4 as uuidv4 } from "uuid";
import {
  DetectionCascade,
  loadPolicyFromFile,
  ToolInvocation,
  AuditEvent,
  PolicyPack,
  ThreatShard,
  AuditChain,
  inspectToolOutput,
  runSelfTest,
  LockdownMode,
} from "@palisad/core";

const PORT = parseInt(process.env.GUARD_AGENT_PORT ?? "9090", 10);
const API_URL = process.env.GUARD_API_URL ?? "http://localhost:8080";
const MESH_URL = process.env.GUARD_MESH_URL ?? "http://localhost:8081";
const POLICY_PATH =
  process.env.GUARD_POLICY_PATH ??
  join(__dirname, "../../../policies/default/agent-security.yaml");
const AGENT_ID = process.env.GUARD_AGENT_ID ?? `agent_${Date.now()}`;

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

let cascade: DetectionCascade;
const auditChain = new AuditChain();

function initCascade(): void {
  try {
    const policy = loadPolicyFromFile(POLICY_PATH);
    cascade = new DetectionCascade(policy);
    console.log(`Loaded ${policy.rules.length} policy rules (DetectionCascade)`);
  } catch (err) {
    console.error("Failed to load policy:", err);
    cascade = new DetectionCascade({
      version: "1",
      default_action: "deny",
      rules: [],
    });
  }
}

initCascade();

async function syncFromAPI(): Promise<void> {
  try {
    const [policyRes, shardsRes] = await Promise.all([
      fetch(`${API_URL}/api/v1/policies/active`),
      fetch(`${API_URL}/api/v1/shards`),
    ]);
    if (policyRes.ok) {
      cascade.setPolicy((await policyRes.json()) as PolicyPack);
    }
    if (shardsRes.ok) {
      cascade.addShards((await shardsRes.json()) as ThreatShard[]);
    }
  } catch {
    /* offline ok */
  }
}

async function publishShard(shard: unknown): Promise<void> {
  try {
    await fetch(`${MESH_URL}/mesh/v1/publish`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(shard),
    });
  } catch {
    /* offline ok */
  }
}

async function emitAudit(
  inv: ToolInvocation,
  result: ReturnType<DetectionCascade["evaluate"]>
): Promise<void> {
  const event: AuditEvent = {
    id: `evt_${uuidv4()}`,
    timestamp: new Date().toISOString(),
    session_id: inv.session_id,
    agent_id: AGENT_ID,
    tool: inv.tool,
    args: inv.args,
    action: result.action,
    allowed: result.allowed,
    reason: result.reason,
    risk_score: result.risk_score,
    matched_rules: result.matched_rules,
    matched_shards: result.matched_shards,
    severity: result.severity,
    disposition: result.disposition,
    evidence: result.evidence,
    layers_hit: result.layers_hit,
    from_cache: result.from_cache,
  };
  auditChain.append(event);
  try {
    await fetch(`${API_URL}/api/v1/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(event),
    });
  } catch {
    /* offline ok */
  }
}

setInterval(syncFromAPI, 30000);
syncFromAPI();
fetch(`${API_URL}/api/v1/agents/register`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ agent_id: AGENT_ID, version: "0.1.8.1" }),
}).catch(() => {});

app.get("/v1/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "palisad-guard-agent",
    engine: "DetectionCascade",
    version: "0.1.8.1",
    agent_id: AGENT_ID,
    shards: cascade.getShards().length,
    sessions: cascade.getRiskScorer().listSessions().length,
    cache: cascade.getCacheStats(),
    emergency: cascade.getEmergency().getMode(),
    audit_tip: auditChain.tip(),
    audit_records: auditChain.length(),
  });
});

app.get("/v1/ready", (_req, res) => {
  const result = runSelfTest({
    policyRules: cascade.getPolicyRuleCount(),
    evaluate: (inv) => cascade.evaluate(inv),
  });
  res.status(result.ready ? 200 : 503).json(result);
});

app.post("/v1/invoke", async (req, res) => {
  const inv = req.body as ToolInvocation;
  if (!inv.tool) {
    res.status(400).json({ error: "tool is required" });
    return;
  }
  inv.session_id = inv.session_id || "default";
  inv.agent_id = inv.agent_id || AGENT_ID;

  const result = cascade.evaluate(inv);
  if (result.new_shard) publishShard(result.new_shard);
  emitAudit(inv, result);

  if (!result.allowed) {
    res.status(403).json(result);
    return;
  }
  res.json(result);
});

/** Inspect tool OUTPUT before it re-enters the LLM context */
app.post("/v1/inspect-result", (req, res) => {
  const { output, session_id } = req.body ?? {};
  const inspection = inspectToolOutput(output, { redact: true });
  if (!inspection.allowed) {
    // Raise session risk when critical output found
    if (session_id) {
      cascade.getRiskScorer().updateSession(session_id, {
        tool: "output.inspect",
        action: "deny",
        severity: inspection.severity,
      });
    }
    res.status(403).json(inspection);
    return;
  }
  res.json(inspection);
});

app.post("/v1/lockdown", (req, res) => {
  const mode = (req.body?.mode ?? "lockdown") as LockdownMode;
  const reason = String(req.body?.reason ?? "operator triggered");
  if (!["normal", "elevated", "lockdown"].includes(mode)) {
    res.status(400).json({ error: "mode must be normal|elevated|lockdown" });
    return;
  }
  cascade.getEmergency().setMode(mode, reason);
  res.json(cascade.getEmergency().getMode());
});

app.get("/v1/audit/verify", (_req, res) => {
  res.json({ ...auditChain.verify(), tip: auditChain.tip(), length: auditChain.length() });
});

app.get("/v1/audit", (req, res) => {
  const limit = parseInt(String(req.query.limit ?? "50"), 10);
  res.json(auditChain.list(limit));
});

app.get("/v1/session/:id", (req, res) => {
  const session = cascade.getRiskScorer().getSession(req.params.id);
  if (!session) {
    res.status(404).json({ error: "Session not found" });
    return;
  }
  res.json(session);
});

app.get("/v1/shards", (_req, res) => {
  res.json(cascade.getShards());
});

app.listen(PORT, () => {
  console.log(`Palisad Guard Agent [${AGENT_ID}] listening on :${PORT}`);
  console.log(`  Engine: DetectionCascade v0.4 (IFC + output inspect + lockdown)`);
});
