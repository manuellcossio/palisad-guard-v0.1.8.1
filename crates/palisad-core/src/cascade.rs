use crate::audit::AuditChain;
use crate::behavior::BehaviorMonitor;
use crate::budget::RateBudget;
use crate::cache::{CachedVerdict, VerdictCache};
use crate::emergency::{EmergencyControl, LockdownMode};
use crate::heuristic::evaluate_heuristics;
use crate::ifc::InformationFlowMonitor;
use crate::mcp::{McpDecision, McpGateway, McpServerRecord};
use crate::output::{inspect_tool_output, OutputInspection};
use crate::policy::{compile_policy, match_policy, CompiledPolicy, PolicyError, PolicyMatch};
use crate::shard::{
    classify_shard_type, compute_sketch, create_shard, invocation_hash, ShardIndex,
};
use crate::types::{
    Action, AuditEvent, DetectionLayer, Disposition, EvaluationResult, Evidence, PolicyPack,
    SessionState, Severity, ShardSource, ShardType, ThreatShard, ToolInvocation, RISK_BLOCK_ALL,
};
use chrono::Utc;
use serde::Serialize;
use std::collections::HashMap;
use std::time::Instant;
use uuid::Uuid;

const SESSION_RISK_QUARANTINE: f64 = 0.65;
const HEURISTIC_BLOCK: u32 = 60;
const MAX_SESSIONS: usize = 8_192;

#[derive(Default, Clone, Debug, Serialize)]
pub struct CascadeStats {
    pub evaluations: u64,
    pub allows: u64,
    pub denies: u64,
    pub cache_hits: u64,
    pub shard_blocks: u64,
    pub evaluate_us_sum: u64,
    pub evaluate_us_max: u64,
}

pub struct DetectionCascade {
    policy: CompiledPolicy,
    shards: ShardIndex,
    shard_gen: u64,
    sessions: HashMap<String, SessionState>,
    behavior: BehaviorMonitor,
    ifc: InformationFlowMonitor,
    emergency: EmergencyControl,
    mcp: McpGateway,
    budget: RateBudget,
    audit: AuditChain,
    verdict_cache: VerdictCache,
    stats: CascadeStats,
}

struct Pending {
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
}

impl DetectionCascade {
    pub fn new(policy: PolicyPack) -> Self {
        Self::try_new(policy).expect("policy regexes must compile")
    }

    pub fn try_new(policy: PolicyPack) -> Result<Self, PolicyError> {
        Ok(Self {
            policy: compile_policy(policy)?,
            shards: ShardIndex::default(),
            shard_gen: 0,
            sessions: HashMap::new(),
            behavior: BehaviorMonitor::default(),
            ifc: InformationFlowMonitor::default(),
            emergency: EmergencyControl::default(),
            mcp: McpGateway::default(),
            budget: RateBudget::default(),
            audit: AuditChain::new(),
            verdict_cache: VerdictCache::default(),
            stats: CascadeStats::default(),
        })
    }

    pub fn ingest_shard(&mut self, shard: ThreatShard) {
        if self.shards.insert(shard) {
            self.shard_gen = self.shard_gen.wrapping_add(1);
        }
    }

    pub fn load_shards(&mut self, shards: Vec<ThreatShard>) {
        self.shards.load(shards);
        self.shard_gen = self.shard_gen.wrapping_add(1);
    }

    pub fn restore_audit(&mut self, chain: crate::audit::AuditChain) {
        self.audit = chain;
    }

    pub fn last_audit_record(&self) -> Option<crate::audit::ChainedAuditRecord> {
        self.audit.last().cloned()
    }

    pub fn shards(&self) -> Vec<ThreatShard> {
        self.shards.all()
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn stats(&self) -> &CascadeStats {
        &self.stats
    }

    pub fn prometheus(&self) -> String {
        format!(
            "# HELP palisad_invocations_total Tool invocations evaluated\n\
             # TYPE palisad_invocations_total counter\n\
             palisad_invocations_total {}\n\
             # TYPE palisad_decisions_total counter\n\
             palisad_decisions_total{{action=\"allow\"}} {}\n\
             palisad_decisions_total{{action=\"deny\"}} {}\n\
             # TYPE palisad_cache_hits_total counter\n\
             palisad_cache_hits_total {}\n\
             # TYPE palisad_shard_blocks_total counter\n\
             palisad_shard_blocks_total {}\n\
             # TYPE palisad_evaluate_us_sum counter\n\
             palisad_evaluate_us_sum {}\n\
             # TYPE palisad_evaluate_us_max gauge\n\
             palisad_evaluate_us_max {}\n\
             # TYPE palisad_shards gauge\n\
             palisad_shards {}\n\
             # TYPE palisad_sessions gauge\n\
             palisad_sessions {}\n\
             # TYPE palisad_verdict_cache gauge\n\
             palisad_verdict_cache {}\n",
            self.stats.evaluations,
            self.stats.allows,
            self.stats.denies,
            self.stats.cache_hits,
            self.stats.shard_blocks,
            self.stats.evaluate_us_sum,
            self.stats.evaluate_us_max,
            self.shards.len(),
            self.sessions.len(),
            self.verdict_cache.len(),
        )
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
        self.ensure_session(&inv);

        let budget_key = inv
            .tenant_id
            .clone()
            .unwrap_or_else(|| inv.session_id.clone());
        if let Some(reason) = self.budget.check(&budget_key) {
            return self.finish(
                inv,
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Error,
                    reason,
                    matched_rules: vec![],
                    matched_shards: vec![],
                    risk_score: 1.0,
                    severity: Severity::High,
                    confidence: 95,
                    evidence: vec![],
                    layers_hit: vec![],
                    from_cache: false,
                    new_shard: None,
                },
                start,
            );
        }
        self.budget.record(&budget_key);

        let (quarantined, session_risk) = self
            .sessions
            .get(&inv.session_id)
            .map(|s| {
                (
                    s.quarantined || s.risk_score >= SESSION_RISK_QUARANTINE,
                    s.risk_score,
                )
            })
            .unwrap_or((false, 0.0));
        if quarantined {
            let session_id = inv.session_id.clone();
            return self.finish(
                inv,
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Malicious,
                    reason: "Session quarantined due to accumulated risk".into(),
                    matched_rules: vec![],
                    matched_shards: vec![],
                    risk_score: 1.0,
                    severity: Severity::High,
                    confidence: 90,
                    evidence: vec![Evidence {
                        code: "session.quarantined".into(),
                        layer: DetectionLayer::SessionRisk,
                        severity: Severity::High,
                        risk_points: 70,
                        description: format!(
                            "Session {} is quarantined (risk {:.2})",
                            session_id, session_risk
                        ),
                    }],
                    layers_hit: vec![DetectionLayer::SessionRisk],
                    from_cache: false,
                    new_shard: None,
                },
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
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Malicious,
                    reason,
                    matched_rules: vec![],
                    matched_shards: vec![],
                    risk_score: 1.0,
                    severity: Severity::Critical,
                    confidence: 99,
                    evidence: vec![],
                    layers_hit: vec![],
                    from_cache: false,
                    new_shard: None,
                },
                start,
            );
        }

        let mut evidence: Vec<Evidence> = Vec::new();
        let mut layers_hit: Vec<DetectionLayer> = Vec::new();
        let mut matched_shards: Vec<String> = Vec::new();
        let mut risk_points: u32 = 0;
        let mut severity = Severity::Low;
        let mut new_shard: Option<ThreatShard> = None;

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
                    Pending {
                        action: Action::Deny,
                        allowed: false,
                        disposition: Disposition::Malicious,
                        reason: alert.description.clone(),
                        matched_rules: vec![],
                        matched_shards,
                        risk_score: (risk_points as f64 / 100.0).min(1.0),
                        severity,
                        confidence: 92,
                        evidence,
                        layers_hit,
                        from_cache: false,
                        new_shard,
                    },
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
                    Pending {
                        action: Action::Deny,
                        allowed: false,
                        disposition: Disposition::Malicious,
                        reason: violation.description,
                        matched_rules: vec![],
                        matched_shards: vec![],
                        risk_score: 0.92,
                        severity: Severity::Critical,
                        confidence: 94,
                        evidence,
                        layers_hit,
                        from_cache: false,
                        new_shard: None,
                    },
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
                    Pending {
                        action: Action::Deny,
                        allowed: false,
                        disposition: Disposition::Malicious,
                        reason: decision.reason,
                        matched_rules: vec![],
                        matched_shards: vec![],
                        risk_score: 0.9,
                        severity: decision.severity,
                        confidence: 95,
                        evidence,
                        layers_hit,
                        from_cache: false,
                        new_shard: None,
                    },
                    start,
                );
            }
        }

        let cache_key = invocation_hash(&inv);
        if let Some(hit_v) = self.verdict_cache.get(&cache_key, self.shard_gen) {
            hit(&mut layers_hit, DetectionLayer::VerdictCache);
            return self.finish(
                inv,
                Pending {
                    action: hit_v.action,
                    allowed: matches!(hit_v.action, Action::Allow),
                    disposition: if matches!(hit_v.action, Action::Allow) {
                        Disposition::Clean
                    } else {
                        Disposition::Malicious
                    },
                    reason: hit_v.reason,
                    matched_rules: vec![],
                    matched_shards: vec![],
                    risk_score: if matches!(hit_v.action, Action::Allow) {
                        0.0
                    } else {
                        0.9
                    },
                    severity: hit_v.severity,
                    confidence: 88,
                    evidence: vec![],
                    layers_hit,
                    from_cache: true,
                    new_shard: None,
                },
                start,
            );
        }

        if let Some(shard) = self.shards.exact(&inv).cloned() {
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
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Malicious,
                    reason: format!("Blocked by known threat shard: {}", shard.id),
                    matched_rules: vec![],
                    matched_shards,
                    risk_score: 1.0,
                    severity,
                    confidence: 99,
                    evidence,
                    layers_hit,
                    from_cache: false,
                    new_shard: None,
                },
                start,
            );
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
            self.cache_verdict(cache_key, Action::Deny, policy.reason.clone(), severity);
            return self.finish(
                inv,
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Malicious,
                    reason: policy.reason,
                    matched_rules: policy.matched_rules,
                    matched_shards,
                    risk_score: (risk_points as f64 / 100.0).min(1.0),
                    severity,
                    confidence: 90,
                    evidence,
                    layers_hit,
                    from_cache: false,
                    new_shard,
                },
                start,
            );
        }

        let inv_sketch = compute_sketch(&inv);
        if let Some(shard) = self.shards.similar(&inv, &inv_sketch).cloned() {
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
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Suspicious,
                    reason: format!("Blocked by similar threat shard: {}", shard.id),
                    matched_rules: policy.matched_rules,
                    matched_shards,
                    risk_score: (risk_points as f64 / 100.0).min(1.0),
                    severity,
                    confidence: 80,
                    evidence,
                    layers_hit,
                    from_cache: false,
                    new_shard: None,
                },
                start,
            );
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
            self.cache_verdict(
                cache_key,
                Action::Deny,
                "Blocked by heuristic risk".into(),
                severity,
            );
            return self.finish(
                inv,
                Pending {
                    action: Action::Deny,
                    allowed: false,
                    disposition: Disposition::Suspicious,
                    reason: "Blocked by heuristic risk score".into(),
                    matched_rules: policy.matched_rules,
                    matched_shards,
                    risk_score: (risk_points as f64 / 100.0).min(1.0),
                    severity,
                    confidence: 70,
                    evidence,
                    layers_hit,
                    from_cache: false,
                    new_shard: None,
                },
                start,
            );
        }

        self.cache_verdict(
            cache_key,
            Action::Allow,
            policy.reason.clone(),
            Severity::Low,
        );
        self.finish(
            inv,
            Pending {
                action: Action::Allow,
                allowed: true,
                disposition: Disposition::Clean,
                reason: policy.reason,
                matched_rules: policy.matched_rules,
                matched_shards,
                risk_score: (risk_points as f64 / 100.0).min(1.0),
                severity,
                confidence: if evidence.is_empty() { 40 } else { 55 },
                evidence,
                layers_hit,
                from_cache: false,
                new_shard: None,
            },
            start,
        )
    }

    fn cache_verdict(&mut self, key: String, action: Action, reason: String, severity: Severity) {
        self.verdict_cache.insert(
            key,
            CachedVerdict {
                action,
                reason,
                severity,
                shard_gen: self.shard_gen,
            },
        );
    }

    fn ensure_session(&mut self, inv: &ToolInvocation) {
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
            });
        if self.sessions.len() > MAX_SESSIONS {
            let extra = self.sessions.len() - MAX_SESSIONS;
            let drop_keys: Vec<String> = self
                .sessions
                .iter()
                .filter(|(_, s)| !s.quarantined)
                .take(extra)
                .map(|(k, _)| k.clone())
                .collect();
            for k in drop_keys {
                self.sessions.remove(&k);
            }
        }
    }

    fn finish(
        &mut self,
        inv: ToolInvocation,
        pending: Pending,
        start: Instant,
    ) -> EvaluationResult {
        if let Some(s) = self.sessions.get_mut(&inv.session_id) {
            s.invocation_count += 1;
            if !pending.allowed {
                s.blocked_count += 1;
                s.risk_score = (s.risk_score + pending.risk_score * 0.4).min(1.0);
                if s.risk_score >= RISK_BLOCK_ALL {
                    s.quarantined = true;
                }
            }
            for id in &pending.matched_shards {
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
            action: pending.action,
            allowed: pending.allowed,
            reason: pending.reason.clone(),
            risk_score: pending.risk_score,
            matched_rules: pending.matched_rules.clone(),
            matched_shards: pending.matched_shards.clone(),
            severity: pending.severity,
            disposition: Some(pending.disposition),
            evidence: pending.evidence.clone(),
            layers_hit: pending.layers_hit.clone(),
            from_cache: pending.from_cache,
        };
        self.audit.append(event);

        let us = start.elapsed().as_micros() as u64;
        self.stats.evaluations += 1;
        if pending.allowed {
            self.stats.allows += 1;
        } else {
            self.stats.denies += 1;
        }
        if pending.from_cache {
            self.stats.cache_hits += 1;
        }
        if pending.layers_hit.contains(&DetectionLayer::ExactHash)
            || pending.layers_hit.contains(&DetectionLayer::Similarity)
        {
            self.stats.shard_blocks += 1;
        }
        self.stats.evaluate_us_sum = self.stats.evaluate_us_sum.saturating_add(us);
        if us > self.stats.evaluate_us_max {
            self.stats.evaluate_us_max = us;
        }

        EvaluationResult {
            action: pending.action,
            allowed: pending.allowed,
            disposition: pending.disposition,
            reason: pending.reason,
            matched_rules: pending.matched_rules,
            matched_shards: pending.matched_shards,
            risk_score: pending.risk_score,
            severity: pending.severity,
            confidence: pending.confidence,
            evidence: pending.evidence,
            layers_hit: pending.layers_hit,
            from_cache: pending.from_cache,
            new_shard: pending.new_shard,
            elapsed_ms: start.elapsed().as_millis(),
        }
    }
}

fn hit(layers: &mut Vec<DetectionLayer>, layer: DetectionLayer) {
    if !layers.contains(&layer) {
        layers.push(layer);
    }
}
