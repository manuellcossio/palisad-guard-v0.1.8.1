use crate::audit::AuditChain;
use crate::behavior::BehaviorMonitor;
use crate::budget::RateBudget;
use crate::emergency::{EmergencyControl, LockdownMode};
use crate::heuristic::evaluate_heuristics;
use crate::ifc::InformationFlowMonitor;
use crate::mcp::{McpDecision, McpGateway, McpServerRecord};
use crate::output::{inspect_tool_output, OutputInspection};
use crate::policy::{match_policy, PolicyMatch};
use crate::shard::{classify_shard_type, compute_sketch, create_shard, match_shard};
use crate::types::{
    Action, AuditEvent, DetectionLayer, Disposition, EvaluationResult, Evidence, PolicyPack,
    SessionState, Severity, ShardSource, ShardType, ThreatShard, ToolInvocation, RISK_BLOCK_ALL,
};
use chrono::Utc;
use std::collections::HashMap;
use std::time::Instant;
use uuid::Uuid;

const SESSION_RISK_QUARANTINE: f64 = 0.65;
const HEURISTIC_BLOCK: u32 = 60;

pub struct DetectionCascade {
    policy: PolicyPack,
    shards: Vec<ThreatShard>,
    sessions: HashMap<String, SessionState>,
    behavior: BehaviorMonitor,
    ifc: InformationFlowMonitor,
    emergency: EmergencyControl,
    mcp: McpGateway,
    budget: RateBudget,
    audit: AuditChain,
    verdict_cache: HashMap<String, (Action, String, Severity)>,
}

impl DetectionCascade {
    pub fn new(policy: PolicyPack) -> Self {
        Self {
            policy,
            shards: Vec::new(),
            sessions: HashMap::new(),
            behavior: BehaviorMonitor::default(),
            ifc: InformationFlowMonitor::default(),
            emergency: EmergencyControl::default(),
            mcp: McpGateway::default(),
            budget: RateBudget::default(),
            audit: AuditChain::new(),
            verdict_cache: HashMap::new(),
        }
    }

    pub fn ingest_shard(&mut self, shard: ThreatShard) {
        if self.shards.iter().any(|s| s.id == shard.id) {
            return;
        }
        self.shards.push(shard);
        if self.shards.len() > 50_000 {
            self.shards.remove(0);
        }
    }

    pub fn load_shards(&mut self, shards: Vec<ThreatShard>) {
        self.shards = shards;
    }

    pub fn restore_audit(&mut self, chain: crate::audit::AuditChain) {
        self.audit = chain;
    }

    pub fn last_audit_record(&self) -> Option<crate::audit::ChainedAuditRecord> {
        self.audit.last().cloned()
    }

    pub fn shards(&self) -> &[ThreatShard] {
        &self.shards
    }

    pub fn register_mcp(&mut self, server: McpServerRecord) {
        self.mcp.register(server);
    }

    pub fn mcp_servers(&self) -> Vec<McpServerRecord> {
        self.mcp.list()
    }

    pub fn set_lockdown(&mut self, mode: LockdownMode, reason: impl Into<String>) {
        self.emergency.set_mode(mode, reason);
    }

    pub fn lockdown_state(&self) -> crate::emergency::EmergencyState {
        self.emergency.state()
    }

    pub fn inspect_output(&self, output: &str) -> OutputInspection {
        inspect_tool_output(output)
    }

    pub fn audit_records(&self, limit: usize) -> Vec<crate::audit::ChainedAuditRecord> {
        self.audit.list(limit)
    }

    pub fn audit_tip(&self) -> &str {
        self.audit.tip()
    }

    pub fn audit_verify(&self) -> bool {
        self.audit.verify()
    }

    pub fn evaluate_mcp_connect(&self, server: &str, hash: Option<&str>) -> McpDecision {
        self.mcp.evaluate_connect(server, hash)
    }

    pub fn evaluate(&mut self, inv: ToolInvocation) -> EvaluationResult {
        let start = Instant::now();
        let session = self.ensure_session(&inv);
        let mut evidence: Vec<Evidence> = Vec::new();
        let mut layers_hit: Vec<DetectionLayer> = Vec::new();
        let mut matched_shards: Vec<String> = Vec::new();
        let mut risk_points: u32 = 0;
        let mut severity = Severity::Low;
        let mut new_shard: Option<ThreatShard> = None;

        let budget_key = inv
            .tenant_id
            .clone()
            .unwrap_or_else(|| inv.session_id.clone());
        if let Some(reason) = self.budget.check(&budget_key) {
            return self.finish(
                inv,
                Action::Deny,
                false,
                Disposition::Error,
                reason,
                vec![],
                vec![],
                1.0,
                Severity::High,
                95,
                vec![],
                vec![],
                false,
                None,
                start,
            );
        }
        self.budget.record(&budget_key);

        if session.quarantined || session.risk_score >= SESSION_RISK_QUARANTINE {
            hit(&mut layers_hit, DetectionLayer::SessionRisk);
            evidence.push(Evidence {
                code: "session.quarantined".into(),
                layer: DetectionLayer::SessionRisk,
                severity: Severity::High,
                risk_points: 70,
                description: format!(
                    "Session {} is quarantined (risk {:.2})",
                    inv.session_id, session.risk_score
                ),
            });
            return self.finish(
                inv,
                Action::Deny,
                false,
                Disposition::Malicious,
                "Session quarantined due to accumulated risk".into(),
                vec![],
                vec![],
                1.0,
                Severity::High,
                90,
                evidence,
                layers_hit,
                false,
                None,
                start,
            );
        }

        self.ifc.observe(&inv);
        let behavior_alerts = self.behavior.observe(&inv);

        if !self.emergency.allows(&inv.tool) {
            let reason = format!(
                "Emergency lockdown ({:?}) blocks {}",
                self.emergency.state().mode,
                inv.tool
            );
            return self.finish(
                inv,
                Action::Deny,
                false,
                Disposition::Malicious,
                reason,
                vec![],
                vec![],
                1.0,
                Severity::Critical,
                99,
                vec![],
                vec![],
                false,
                None,
                start,
            );
        }

        for alert in &behavior_alerts {
            hit(&mut layers_hit, DetectionLayer::Behavior);
            evidence.push(Evidence {
                code: alert.code.into(),
                layer: DetectionLayer::Behavior,
                severity: alert.severity,
                risk_points: alert.risk_points,
                description: alert.description.clone(),
            });
            risk_points = risk_points.saturating_add(alert.risk_points);
            severity = severity.max(alert.severity);
            if alert.block {
                let mut shard = create_shard(
                    &inv,
                    ShardType::Behavioral,
                    alert.severity,
                    ShardSource::LocalDetection,
                );
                shard.signature.tool_chain = alert.tool_chain.clone();
                matched_shards.push(shard.id.clone());
                self.ingest_shard(shard.clone());
                new_shard = Some(shard);
                if alert.quarantine_session {
                    if let Some(s) = self.sessions.get_mut(&inv.session_id) {
                        s.quarantined = true;
                    }
                }
                return self.finish(
                    inv,
                    Action::Deny,
                    false,
                    Disposition::Malicious,
                    alert.description.clone(),
                    vec![],
                    matched_shards,
                    (risk_points as f64 / 100.0).min(1.0),
                    severity,
                    92,
                    evidence,
                    layers_hit,
                    false,
                    new_shard,
                    start,
                );
            }
        }

        if inv.tool == "http.post" {
            if let Some(violation) = self.ifc.check_sink(&inv.session_id, &inv.tool) {
                hit(&mut layers_hit, DetectionLayer::Behavior);
                evidence.push(Evidence {
                    code: violation.code.into(),
                    layer: DetectionLayer::Behavior,
                    severity: Severity::Critical,
                    risk_points: 85,
                    description: violation.description.clone(),
                });
                return self.finish(
                    inv,
                    Action::Deny,
                    false,
                    Disposition::Malicious,
                    violation.description,
                    vec![],
                    vec![],
                    0.92,
                    Severity::Critical,
                    94,
                    evidence,
                    layers_hit,
                    false,
                    None,
                    start,
                );
            }
        }

        if inv.tool == "mcp.connect" {
            let server = inv
                .args
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let hash = inv.args.get("hash").and_then(|v| v.as_str());
            let decision = self.mcp.evaluate_connect(server, hash);
            if !decision.allowed {
                evidence.extend(decision.evidence);
                return self.finish(
                    inv,
                    Action::Deny,
                    false,
                    Disposition::Malicious,
                    decision.reason,
                    vec![],
                    vec![],
                    0.9,
                    decision.severity,
                    95,
                    evidence,
                    layers_hit,
                    false,
                    None,
                    start,
                );
            }
        }

        let sketch_key = format!(
            "{:x}",
            compute_sketch(&inv)
                .iter()
                .fold(0u64, |acc, x| acc.wrapping_mul(31).wrapping_add(*x as u64))
        );
        if let Some((action, reason, sev)) = self.verdict_cache.get(&sketch_key).cloned() {
            hit(&mut layers_hit, DetectionLayer::VerdictCache);
            return self.finish(
                inv,
                action,
                matches!(action, Action::Allow),
                if matches!(action, Action::Allow) {
                    Disposition::Clean
                } else {
                    Disposition::Malicious
                },
                reason,
                vec![],
                vec![],
                if matches!(action, Action::Allow) {
                    0.0
                } else {
                    0.9
                },
                sev,
                88,
                vec![],
                layers_hit,
                true,
                None,
                start,
            );
        }

        for shard in &self.shards.clone() {
            if match_shard(shard, &inv) {
                hit(&mut layers_hit, DetectionLayer::ExactHash);
                matched_shards.push(shard.id.clone());
                evidence.push(Evidence {
                    code: "shard.exact_hash".into(),
                    layer: DetectionLayer::ExactHash,
                    severity: shard.severity,
                    risk_points: shard.severity.points(),
                    description: format!("Exact threat shard match: {}", shard.id),
                });
                severity = severity.max(shard.severity);
                return self.finish(
                    inv,
                    Action::Deny,
                    false,
                    Disposition::Malicious,
                    format!("Blocked by known threat shard: {}", shard.id),
                    vec![],
                    matched_shards,
                    1.0,
                    severity,
                    99,
                    evidence,
                    layers_hit,
                    false,
                    None,
                    start,
                );
            }
        }

        let policy: PolicyMatch = match_policy(&self.policy, &inv);
        if !policy.matched_rules.is_empty() {
            hit(&mut layers_hit, DetectionLayer::Policy);
        }
        if !policy.allowed {
            evidence.push(Evidence {
                code: "policy.deny".into(),
                layer: DetectionLayer::Policy,
                severity: policy.severity,
                risk_points: policy.severity.points(),
                description: policy.reason.clone(),
            });
            risk_points = risk_points.saturating_add(policy.severity.points());
            severity = severity.max(policy.severity);
            if policy.shard_on_match {
                let shard = create_shard(
                    &inv,
                    classify_shard_type(&inv.tool, &inv.args),
                    policy.severity,
                    ShardSource::LocalDetection,
                );
                matched_shards.push(shard.id.clone());
                self.ingest_shard(shard.clone());
                new_shard = Some(shard);
            }
            self.verdict_cache
                .insert(sketch_key, (Action::Deny, policy.reason.clone(), severity));
            return self.finish(
                inv,
                Action::Deny,
                false,
                Disposition::Malicious,
                policy.reason,
                policy.matched_rules,
                matched_shards,
                (risk_points as f64 / 100.0).min(1.0),
                severity,
                90,
                evidence,
                layers_hit,
                false,
                new_shard,
                start,
            );
        }

        let inv_sketch = compute_sketch(&inv);
        for shard in &self.shards {
            if similarity(&inv_sketch, &shard.signature.sketch) >= 0.72 {
                hit(&mut layers_hit, DetectionLayer::Similarity);
                matched_shards.push(shard.id.clone());
                evidence.push(Evidence {
                    code: "shard.similarity".into(),
                    layer: DetectionLayer::Similarity,
                    severity: shard.severity,
                    risk_points: (shard.severity.points() as f64 * 0.8) as u32,
                    description: format!("Similar to known threat shard {}", shard.id),
                });
                risk_points = risk_points.saturating_add((shard.severity.points() as f64 * 0.8) as u32);
                severity = severity.max(shard.severity);
                return self.finish(
                    inv,
                    Action::Deny,
                    false,
                    Disposition::Suspicious,
                    format!("Blocked by similar threat shard: {}", shard.id),
                    policy.matched_rules,
                    matched_shards,
                    (risk_points as f64 / 100.0).min(1.0),
                    severity,
                    80,
                    evidence,
                    layers_hit,
                    false,
                    None,
                    start,
                );
            }
        }

        let heuristics = evaluate_heuristics(&inv);
        if !heuristics.is_empty() {
            hit(&mut layers_hit, DetectionLayer::Heuristic);
        }
        for e in heuristics {
            risk_points = risk_points.saturating_add(e.risk_points);
            severity = severity.max(e.severity);
            evidence.push(e);
        }
        if risk_points >= HEURISTIC_BLOCK {
            self.verdict_cache.insert(
                sketch_key,
                (Action::Deny, "Blocked by heuristic risk".into(), severity),
            );
            return self.finish(
                inv,
                Action::Deny,
                false,
                Disposition::Suspicious,
                "Blocked by heuristic risk score".into(),
                policy.matched_rules,
                matched_shards,
                (risk_points as f64 / 100.0).min(1.0),
                severity,
                70,
                evidence,
                layers_hit,
                false,
                None,
                start,
            );
        }

        self.verdict_cache.insert(
            sketch_key,
            (Action::Allow, policy.reason.clone(), Severity::Low),
        );
        self.finish(
            inv,
            Action::Allow,
            true,
            Disposition::Clean,
            policy.reason,
            policy.matched_rules,
            matched_shards,
            (risk_points as f64 / 100.0).min(1.0),
            severity,
            if evidence.is_empty() { 40 } else { 55 },
            evidence,
            layers_hit,
            false,
            None,
            start,
        )
    }

    fn ensure_session(&mut self, inv: &ToolInvocation) -> SessionState {
        self.sessions
            .entry(inv.session_id.clone())
            .or_insert_with(|| SessionState {
                id: inv.session_id.clone(),
                agent_id: inv.agent_id.clone().unwrap_or_else(|| "unknown".into()),
                started_at: Utc::now(),
                risk_score: 0.0,
                invocation_count: 0,
                blocked_count: 0,
                shard_matches: vec![],
                quarantined: false,
            })
            .clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &mut self,
        inv: ToolInvocation,
        action: Action,
        allowed: bool,
        disposition: Disposition,
        reason: String,
        matched_rules: Vec<String>,
        matched_shards: Vec<String>,
        risk_score: f64,
        severity: Severity,
        confidence: u8,
        evidence: Vec<Evidence>,
        layers_hit: Vec<DetectionLayer>,
        from_cache: bool,
        new_shard: Option<ThreatShard>,
        start: Instant,
    ) -> EvaluationResult {
        if let Some(s) = self.sessions.get_mut(&inv.session_id) {
            s.invocation_count += 1;
            if !allowed {
                s.blocked_count += 1;
                s.risk_score = (s.risk_score + risk_score * 0.4).min(1.0);
                if s.risk_score >= RISK_BLOCK_ALL {
                    s.quarantined = true;
                }
            }
            for id in &matched_shards {
                if !s.shard_matches.contains(id) {
                    s.shard_matches.push(id.clone());
                }
            }
        }

        let event = AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            session_id: inv.session_id.clone(),
            agent_id: inv.agent_id.clone().unwrap_or_default(),
            tool: inv.tool.clone(),
            args: inv.args.clone(),
            action,
            allowed,
            reason: reason.clone(),
            risk_score,
            matched_rules: matched_rules.clone(),
            matched_shards: matched_shards.clone(),
            severity,
            disposition: Some(disposition),
            evidence: evidence.clone(),
            layers_hit: layers_hit.clone(),
            from_cache,
        };
        self.audit.append(event);

        EvaluationResult {
            action,
            allowed,
            disposition,
            reason,
            matched_rules,
            matched_shards,
            risk_score,
            severity,
            confidence,
            evidence,
            layers_hit,
            from_cache,
            new_shard,
            elapsed_ms: start.elapsed().as_millis(),
        }
    }
}

fn hit(layers: &mut Vec<DetectionLayer>, layer: DetectionLayer) {
    if !layers.contains(&layer) {
        layers.push(layer);
    }
}

fn similarity(a: &[u32], b: &[u32]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let set_a: std::collections::HashSet<_> = a.iter().copied().collect();
    let set_b: std::collections::HashSet<_> = b.iter().copied().collect();
    let inter = set_a.intersection(&set_b).count() as f64;
    let union = set_a.union(&set_b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}
