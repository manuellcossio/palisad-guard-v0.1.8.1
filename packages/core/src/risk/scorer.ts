import {
  SessionState,
  TrajectoryEvent,
  Severity,
  Action,
  SEVERITY_MULTIPLIER,
  RISK_THRESHOLDS,
} from "../types";

const DECAY_LAMBDA = 0.1;
const MAX_TRAJECTORY = 50;

const EVENT_WEIGHTS: Record<string, number> = {
  policy_match: 0.3,
  shard_match: 0.5,
  anomaly: 0.2,
};

export class RiskScorer {
  private sessions: Map<string, SessionState> = new Map();

  getOrCreateSession(sessionId: string, agentId = "default"): SessionState {
    let session = this.sessions.get(sessionId);
    if (!session) {
      session = {
        id: sessionId,
        agent_id: agentId,
        started_at: new Date().toISOString(),
        risk_score: 0,
        invocation_count: 0,
        blocked_count: 0,
        shard_matches: [],
        trajectory: [],
      };
      this.sessions.set(sessionId, session);
    }
    return session;
  }

  updateSession(
    sessionId: string,
    event: {
      tool: string;
      action: Action;
      severity: Severity;
      rule_id?: string;
      shard_id?: string;
      event_type?: string;
    },
    agentId?: string
  ): SessionState {
    const session = this.getOrCreateSession(sessionId, agentId);
    session.invocation_count++;

    if (event.action === "deny") {
      session.blocked_count++;
    }

    const trajectoryEvent: TrajectoryEvent = {
      tool: event.tool,
      action: event.action,
      severity: event.severity,
      timestamp: new Date().toISOString(),
      rule_id: event.rule_id,
      shard_id: event.shard_id,
    };

    session.trajectory.push(trajectoryEvent);
    if (session.trajectory.length > MAX_TRAJECTORY) {
      session.trajectory.shift();
    }

    if (event.shard_id && !session.shard_matches.includes(event.shard_id)) {
      session.shard_matches.push(event.shard_id);
    }

    session.risk_score = this.calculateRiskScore(session);
    return session;
  }

  calculateRiskScore(session: SessionState): number {
    let score = 0;
    const now = Date.now();

    for (const event of session.trajectory) {
      const eventTime = new Date(event.timestamp).getTime();
      const minutesElapsed = (now - eventTime) / 60000;
      const decay = Math.exp(-DECAY_LAMBDA * minutesElapsed);

      const eventType = event.shard_id ? "shard_match" : "policy_match";
      const weight = EVENT_WEIGHTS[eventType] ?? EVENT_WEIGHTS.policy_match;
      const multiplier = SEVERITY_MULTIPLIER[event.severity];

      score += weight * multiplier * decay * 0.1;
    }

    return Math.min(1.0, score);
  }

  shouldBlockSession(session: SessionState): boolean {
    return session.risk_score >= RISK_THRESHOLDS.BLOCK_ALL;
  }

  getSession(sessionId: string): SessionState | undefined {
    return this.sessions.get(sessionId);
  }

  listSessions(): SessionState[] {
    return Array.from(this.sessions.values());
  }
}
