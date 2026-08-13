import {
  generateSigningKeyPair,
  signPayload,
  verifyEnvelope,
  ApprovalQueue,
  McpGateway,
  RateBudget,
  MetricsRegistry,
  DetectionCascade,
  loadPolicyFromString,
} from "..";

const POLICY = `
version: "1"
default_action: deny
rules:
  - id: allow_read
    match:
      tool: file.read
    action: allow
    severity: low
`;

describe("Enterprise modules", () => {
  test("signs and verifies policy envelopes", () => {
    const keys = generateSigningKeyPair();
    const policy = loadPolicyFromString(POLICY);
    const envelope = signPayload(policy, keys.privateKeyPem, "test-key");
    expect(verifyEnvelope(envelope, keys.publicKeyPem).ok).toBe(true);

    const tampered = {
      ...envelope,
      payload: { ...policy, version: "hacked" },
    };
    expect(verifyEnvelope(tampered, keys.publicKeyPem).ok).toBe(false);
  });

  test("approval queue lifecycle", () => {
    const q = new ApprovalQueue({ ttlMs: 60_000 });
    const req = q.enqueue(
      { tool: "shell.execute", args: { command: "sudo ls" }, session_id: "s1" },
      { tenant_id: "t1", severity: "high", reason: "sudo", risk_score: 0.8 }
    );
    expect(req.status).toBe("pending");
    const decided = q.decide(req.id, "denied", "officer-1", "too risky");
    expect(decided?.status).toBe("denied");
    expect(q.listPending("t1")).toHaveLength(0);
  });

  test("MCP gateway blocks unknown and hash-mismatched servers", () => {
    const gw = new McpGateway();
    gw.register({
      name: "filesystem",
      pinned_hash: "abc123",
      allowed_tools: ["read_file"],
      trust_level: "trusted",
      enabled: true,
    });
    expect(gw.evaluateConnect({ server: "evil" }).allowed).toBe(false);
    expect(
      gw.evaluateConnect({ server: "filesystem", hash: "wrong" }).allowed
    ).toBe(false);
    expect(
      gw.evaluateConnect({ server: "filesystem", hash: "abc123" }).allowed
    ).toBe(true);
    expect(gw.evaluateToolCall("filesystem", "delete_all").allowed).toBe(false);
  });

  test("rate budget blocks runaway agents", () => {
    const budget = new RateBudget({ maxInvocations: 5, windowMs: 60_000 });
    for (let i = 0; i < 5; i++) {
      expect(budget.check("a1")).toBeNull();
      budget.record("a1", false);
    }
    expect(budget.check("a1")).toMatch(/budget exceeded/i);
  });

  test("metrics registry records evaluate path", () => {
    const metrics = new MetricsRegistry();
    const cascade = new DetectionCascade(loadPolicyFromString(POLICY), {
      metrics,
      tenantId: "t-metrics",
    });
    cascade.evaluate({
      tool: "file.read",
      args: { path: "/tmp/x" },
      session_id: "m1",
      tenant_id: "t-metrics",
    });
    const snap = metrics.snapshot();
    expect(
      Object.keys(snap.counters).some((k) => k.startsWith("palisad_invocations_total"))
    ).toBe(true);
    expect(metrics.toPrometheus()).toContain("palisad_");
  });

  test("cascade blocks unregistered MCP connect", () => {
    const cascade = new DetectionCascade(loadPolicyFromString(POLICY));
    const result = cascade.evaluate({
      tool: "mcp.connect",
      args: { server: "shadow-mcp" },
      session_id: "mcp1",
    });
    expect(result.allowed).toBe(false);
    expect(result.reason).toMatch(/Unknown MCP/i);
  });
});
