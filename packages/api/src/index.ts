/**
 * Palisad Guard Control Plane — enterprise multi-tenant API.
 */

import express from "express";
import cors from "cors";
import { join } from "path";
import { createHash, randomBytes } from "crypto";
import { v4 as uuidv4 } from "uuid";
import {
  loadPolicyFromFile,
  ThreatShard,
  AuditEvent,
  PolicyPack,
  ApprovalQueue,
  McpGateway,
  globalMetrics,
  DEFAULT_TENANT_SETTINGS,
  Tenant,
  AgentRegistration,
  ApiKey,
  signPayload,
  verifyEnvelope,
  generateSigningKeyPair,
  SignedEnvelope,
} from "@palisad/core";

const PORT = parseInt(process.env.GUARD_API_PORT ?? "8080", 10);
const POLICY_PATH =
  process.env.GUARD_POLICY_PATH ??
  join(__dirname, "../../../policies/default/agent-security.yaml");
const REQUIRE_AUTH = process.env.GUARD_REQUIRE_AUTH === "1";

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

// --- In-memory enterprise stores (swap for Postgres in GA) ---
const tenants = new Map<string, Tenant>();
const agents = new Map<string, AgentRegistration>();
const apiKeys = new Map<string, ApiKey>();
const plaintextKeyIndex = new Map<string, string>(); // hash -> key id (dev only)
const shards = new Map<string, ThreatShard>();
const events: AuditEvent[] = [];
const policyVersions: Array<{ version: string; policy: PolicyPack; at: string }> = [];
const approvalQueue = new ApprovalQueue();
const mcpGateway = new McpGateway();
const signingKeys = generateSigningKeyPair();

let activePolicy: PolicyPack;

function bootstrap(): void {
  const defaultTenant: Tenant = {
    id: "tenant_default",
    name: "Palisad Default",
    created_at: new Date().toISOString(),
    plan: "enterprise",
    settings: { ...DEFAULT_TENANT_SETTINGS },
  };
  tenants.set(defaultTenant.id, defaultTenant);

  // Dev API key: pg_dev_<random>
  const secret = `pg_dev_${randomBytes(16).toString("hex")}`;
  const keyHash = createHash("sha256").update(secret).digest("hex");
  const apiKey: ApiKey = {
    id: "key_dev",
    tenant_id: defaultTenant.id,
    label: "bootstrap-dev",
    key_hash: keyHash,
    created_at: new Date().toISOString(),
    scopes: ["read", "write", "admin", "approve"],
  };
  apiKeys.set(apiKey.id, apiKey);
  plaintextKeyIndex.set(keyHash, apiKey.id);
  console.log(`[bootstrap] Dev API key (save once): ${secret}`);

  try {
    activePolicy = loadPolicyFromFile(POLICY_PATH);
  } catch {
    activePolicy = { version: "1", default_action: "deny", rules: [] };
  }
  policyVersions.push({
    version: activePolicy.version,
    policy: activePolicy,
    at: new Date().toISOString(),
  });

  mcpGateway.register({
    name: "filesystem",
    allowed_tools: ["read_file", "list_directory"],
    trust_level: "trusted",
    enabled: true,
  });
  mcpGateway.register({
    name: "github",
    allowed_tools: ["search_repos", "get_file"],
    trust_level: "community",
    enabled: true,
  });

  console.log(`Loaded policy v${activePolicy.version}: ${activePolicy.rules.length} rules`);
}

bootstrap();

interface AuthContext {
  tenant_id: string;
  key_id: string;
  scopes: ApiKey["scopes"];
}

function auth(req: express.Request): AuthContext | null {
  const header = req.header("authorization") ?? req.header("x-api-key");
  if (!header) {
    if (!REQUIRE_AUTH) {
      return {
        tenant_id: "tenant_default",
        key_id: "anonymous",
        scopes: ["read", "write", "admin", "approve"],
      };
    }
    return null;
  }
  const token = header.replace(/^Bearer\s+/i, "").trim();
  const hash = createHash("sha256").update(token).digest("hex");
  const keyId = plaintextKeyIndex.get(hash);
  if (!keyId) return null;
  const key = apiKeys.get(keyId);
  if (!key) return null;
  key.last_used_at = new Date().toISOString();
  return { tenant_id: key.tenant_id, key_id: key.id, scopes: key.scopes };
}

function requireAuth(
  req: express.Request,
  res: express.Response,
  scopes: ApiKey["scopes"][number][] = ["read"]
): AuthContext | null {
  const ctx = auth(req);
  if (!ctx) {
    res.status(401).json({ error: "unauthorized" });
    return null;
  }
  if (!scopes.some((s) => ctx.scopes.includes(s))) {
    res.status(403).json({ error: "forbidden — insufficient scope" });
    return null;
  }
  return ctx;
}

// ---------- Health / Meta ----------
app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "palisad-guard-api",
    version: "0.1.8.1",
    tenants: tenants.size,
    agents: agents.size,
    shards: shards.size,
  });
});

app.get("/metrics", (_req, res) => {
  res.type("text/plain").send(globalMetrics.toPrometheus());
});

app.get("/api/v1/openapi.json", (_req, res) => {
  res.json(OPENAPI);
});

// ---------- Tenancy ----------
app.get("/api/v1/tenants", (req, res) => {
  if (!requireAuth(req, res, ["admin"])) return;
  res.json(Array.from(tenants.values()));
});

app.post("/api/v1/tenants", (req, res) => {
  if (!requireAuth(req, res, ["admin"])) return;
  const { name, plan } = req.body ?? {};
  if (!name) {
    res.status(400).json({ error: "name required" });
    return;
  }
  const tenant: Tenant = {
    id: `tenant_${uuidv4().slice(0, 8)}`,
    name,
    created_at: new Date().toISOString(),
    plan: plan ?? "team",
    settings: { ...DEFAULT_TENANT_SETTINGS },
  };
  tenants.set(tenant.id, tenant);
  res.status(201).json(tenant);
});

// ---------- Policies ----------
app.get("/api/v1/policies/active", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  res.json(activePolicy);
});

app.get("/api/v1/policies/versions", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  res.json(
    policyVersions.map((v) => ({
      version: v.version,
      at: v.at,
      rules: v.policy.rules.length,
    }))
  );
});

app.post("/api/v1/policies", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const policy = req.body as PolicyPack;
  if (!policy.version || !policy.rules) {
    res.status(400).json({ error: "Invalid policy format" });
    return;
  }
  activePolicy = policy;
  policyVersions.push({
    version: policy.version,
    policy,
    at: new Date().toISOString(),
  });
  const envelope = signPayload(policy, signingKeys.privateKeyPem, "palisad-control-plane");
  res.json({ status: "updated", rules: policy.rules.length, signed: envelope });
});

app.post("/api/v1/policies/verify", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  const envelope = req.body as SignedEnvelope<PolicyPack>;
  res.json(verifyEnvelope(envelope, signingKeys.publicKeyPem));
});

// ---------- Shards ----------
app.get("/api/v1/shards", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  res.json(Array.from(shards.values()));
});

app.post("/api/v1/shards", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const shard = req.body as ThreatShard;
  if (!shard.id || !shard.signature) {
    res.status(400).json({ error: "Invalid shard format" });
    return;
  }
  shards.set(shard.id, shard);
  globalMetrics.incr("palisad_shards_ingested_total", {
    type: shard.type,
    source: shard.metadata?.source ?? "unknown",
  });
  res.status(201).json(shard);
});

app.post("/api/v1/shards/batch", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const incoming = req.body as ThreatShard[];
  let added = 0;
  for (const shard of incoming) {
    if (shard.id && shard.signature) {
      shards.set(shard.id, shard);
      added++;
    }
  }
  res.json({ added, total: shards.size });
});

app.post("/api/v1/shards/signed", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const envelope = req.body as SignedEnvelope<ThreatShard>;
  const check = verifyEnvelope(envelope, signingKeys.publicKeyPem);
  if (!check.ok) {
    // Also accept unsigned in MVP if verification fails against our key —
    // peers may use different keys; for now require valid structure
    res.status(400).json({ error: check.error ?? "signature invalid" });
    return;
  }
  shards.set(envelope.payload.id, envelope.payload);
  res.status(201).json(envelope.payload);
});

// ---------- Events / Audit ----------
app.post("/api/v1/events", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const event = req.body as AuditEvent;
  if (!event.session_id || !event.tool) {
    res.status(400).json({ error: "Invalid event format" });
    return;
  }
  events.push(event);
  if (events.length > 50_000) events.shift();
  globalMetrics.incr("palisad_audit_events_total", {
    action: event.action,
    severity: event.severity,
  });
  res.status(201).json({ id: event.id });
});

app.get("/api/v1/events", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  const limit = parseInt(String(req.query.limit ?? "100"), 10);
  const sessionId = req.query.session_id as string | undefined;
  let filtered = events;
  if (sessionId) filtered = events.filter((e) => e.session_id === sessionId);
  res.json(filtered.slice(-limit));
});

// ---------- Fleet ----------
app.post("/api/v1/agents/register", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const ctx = auth(req)!;
  const { agent_id, version, name, hostname, labels } = req.body ?? {};
  const id = agent_id ?? `agent_${uuidv4().slice(0, 8)}`;
  const reg: AgentRegistration = {
    id,
    tenant_id: ctx.tenant_id,
    name,
    version: version ?? "unknown",
    hostname,
    labels: labels ?? {},
    last_seen: new Date().toISOString(),
    status: "online",
    policy_version: activePolicy.version,
    shard_count: shards.size,
  };
  agents.set(id, reg);
  res.status(201).json({ agent_id: id, registered: true });
});

app.post("/api/v1/agents/:id/heartbeat", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const agent = agents.get(req.params.id);
  if (!agent) {
    res.status(404).json({ error: "Agent not found" });
    return;
  }
  agent.last_seen = new Date().toISOString();
  agent.status = "online";
  res.json({ status: "ok" });
});

app.get("/api/v1/agents", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  const now = Date.now();
  const list = Array.from(agents.values()).map((a) => {
    const age = now - Date.parse(a.last_seen);
    return {
      ...a,
      status: age < 60_000 ? "online" : age < 300_000 ? "stale" : "offline",
    };
  });
  res.json(list);
});

app.get("/api/v1/fleet/summary", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  const now = Date.now();
  let online = 0;
  let stale = 0;
  let offline = 0;
  for (const a of agents.values()) {
    const age = now - Date.parse(a.last_seen);
    if (age < 60_000) online++;
    else if (age < 300_000) stale++;
    else offline++;
  }
  res.json({
    agents: { online, stale, offline, total: agents.size },
    shards: shards.size,
    events_24h: events.length,
    policy_version: activePolicy.version,
    metrics: globalMetrics.snapshot(),
  });
});

// ---------- Approvals ----------
app.get("/api/v1/approvals", (req, res) => {
  const ctx = requireAuth(req, res, ["approve", "admin"]);
  if (!ctx) return;
  res.json(approvalQueue.listPending(ctx.tenant_id));
});

app.post("/api/v1/approvals", (req, res) => {
  if (!requireAuth(req, res, ["write"])) return;
  const ctx = auth(req)!;
  try {
    const created = approvalQueue.enqueue(
      {
        tool: req.body.tool,
        args: req.body.args ?? {},
        session_id: req.body.session_id ?? "unknown",
        agent_id: req.body.agent_id,
        tenant_id: ctx.tenant_id,
      },
      {
        tenant_id: ctx.tenant_id,
        severity: req.body.severity ?? "high",
        reason: req.body.reason ?? "High-risk action requires approval",
        risk_score: req.body.risk_score ?? 0.7,
      }
    );
    res.status(201).json(created);
  } catch (err) {
    res.status(503).json({ error: String(err) });
  }
});

app.post("/api/v1/approvals/:id/decide", (req, res) => {
  const ctx = requireAuth(req, res, ["approve", "admin"]);
  if (!ctx) return;
  const { decision, note } = req.body ?? {};
  if (decision !== "approved" && decision !== "denied") {
    res.status(400).json({ error: "decision must be approved|denied" });
    return;
  }
  const result = approvalQueue.decide(req.params.id, decision, ctx.key_id, note);
  if (!result) {
    res.status(404).json({ error: "approval not found or not pending" });
    return;
  }
  res.json(result);
});

// ---------- MCP registry ----------
app.get("/api/v1/mcp/servers", (req, res) => {
  if (!requireAuth(req, res, ["read"])) return;
  res.json(mcpGateway.list());
});

app.post("/api/v1/mcp/servers", (req, res) => {
  if (!requireAuth(req, res, ["admin"])) return;
  mcpGateway.register(req.body);
  res.status(201).json(req.body);
});

app.listen(PORT, () => {
  console.log(`Palisad Guard Control Plane v0.1.8.1 on :${PORT}`);
});

const OPENAPI = {
  openapi: "3.0.3",
  info: {
    title: "Palisad Guard Control Plane",
    version: "0.1.8.1",
    description:
      "Enterprise runtime security control plane for AI agents — policies, shards, fleet, approvals, MCP registry.",
  },
  servers: [{ url: "http://localhost:8080" }],
  paths: {
    "/health": { get: { summary: "Health check", responses: { "200": { description: "OK" } } } },
    "/metrics": {
      get: { summary: "Prometheus metrics", responses: { "200": { description: "text/plain" } } },
    },
    "/api/v1/policies/active": {
      get: { summary: "Active policy pack", responses: { "200": { description: "PolicyPack" } } },
    },
    "/api/v1/shards": {
      get: { summary: "List threat shards" },
      post: { summary: "Ingest threat shard" },
    },
    "/api/v1/agents": { get: { summary: "Fleet agents" } },
    "/api/v1/fleet/summary": { get: { summary: "Fleet overview + metrics" } },
    "/api/v1/approvals": {
      get: { summary: "Pending human approvals" },
      post: { summary: "Enqueue approval" },
    },
    "/api/v1/mcp/servers": { get: { summary: "MCP allowlist registry" } },
  },
};
