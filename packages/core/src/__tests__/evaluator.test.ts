import { PolicyEvaluator, loadPolicyFromString } from "..";

const POLICY = `
version: "1"
default_action: deny
rules:
  - id: allow_read
    match:
      tool: file.read
    action: allow
    severity: low
  - id: block_rm
    match:
      tool: shell.execute
      args:
        command:
          pattern: "rm\\\\s+-rf"
    action: deny
    severity: critical
    shard_on_match: true
`;

describe("PolicyEvaluator", () => {
  const policy = loadPolicyFromString(POLICY);
  const evaluator = new PolicyEvaluator(policy);

  test("allows safe file read", () => {
    const result = evaluator.evaluate({
      tool: "file.read",
      args: { path: "/tmp/test.txt" },
      session_id: "test-1",
    });
    expect(result.allowed).toBe(true);
    expect(result.matched_rules).toContain("allow_read");
  });

  test("blocks destructive shell command", () => {
    const result = evaluator.evaluate({
      tool: "shell.execute",
      args: { command: "rm -rf /" },
      session_id: "test-2",
    });
    expect(result.allowed).toBe(false);
    expect(result.matched_rules).toContain("block_rm");
    expect(result.severity).toBe("critical");
    expect(result.new_shard).toBeDefined();
  });

  test("denies unknown tools by default", () => {
    const result = evaluator.evaluate({
      tool: "unknown.tool",
      args: {},
      session_id: "test-3",
    });
    expect(result.allowed).toBe(false);
  });

  test("accumulates session risk score", () => {
    const sessionId = "test-risk";
    evaluator.evaluate({
      tool: "shell.execute",
      args: { command: "rm -rf /" },
      session_id: sessionId,
    });
    const session = evaluator.getRiskScorer().getSession(sessionId);
    expect(session?.risk_score).toBeGreaterThan(0);
    expect(session?.blocked_count).toBe(1);
  });
});
