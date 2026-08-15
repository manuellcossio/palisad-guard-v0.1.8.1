use crate::types::{
    Severity, ShardMetadata, ShardSignature, ShardSource, ShardType, ThreatShard, ToolInvocation,
};
use chrono::Utc;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

const MAX_SHARDS: usize = 50_000;
const SKETCH_LEN: usize = 32;
pub const SIMILARITY_THRESHOLD: f64 = 0.72;

pub fn create_shard(
    inv: &ToolInvocation,
    kind: ShardType,
    severity: Severity,
    source: ShardSource,
) -> ThreatShard {
    let hash = invocation_hash(inv);
    ThreatShard {
        id: format!("shard_{}", &hash[..16]),
        version: 1,
        kind,
        signature: ShardSignature {
            pattern: Some(extract_pattern(inv)),
            hash: Some(hash),
            sketch: compute_sketch(inv),
            indicators: extract_indicators(inv),
            tool: Some(inv.tool.clone()),
            tool_chain: vec![],
        },
        severity,
        confidence: 0.85,
        metadata: ShardMetadata {
            source,
            source_id: None,
            created_at: Utc::now(),
            ttl_seconds: 86_400,
            reputation: if matches!(source, ShardSource::LocalDetection) {
                Some(0.5)
            } else {
                None
            },
        },
    }
}

pub fn classify_shard_type(tool: &str, args: &serde_json::Value) -> ShardType {
    let blob = args.to_string().to_lowercase();
    if blob.contains("ignore previous")
        || blob.contains("jailbreak")
        || blob.contains("system prompt")
    {
        return ShardType::PromptInjection;
    }
    if blob.contains("pastebin") || blob.contains("webhook") || blob.contains("curl") {
        return ShardType::DataExfiltration;
    }
    if blob.contains("sudo") || blob.contains("shadow") || blob.contains("passwd") {
        return ShardType::PrivilegeEscalation;
    }
    if tool.starts_with("mcp.") {
        return ShardType::McpPoisoning;
    }
    ShardType::ToolAbuse
}

/// Canonical SHA-256 of `{tool, args}`. JSON object keys are sorted by serde_json.
pub fn invocation_hash(inv: &ToolInvocation) -> String {
    let content = json!({ "tool": inv.tool, "args": inv.args }).to_string();
    hex::encode(Sha256::digest(content.as_bytes()))
}

pub fn match_shard(shard: &ThreatShard, inv: &ToolInvocation) -> bool {
    if shard_expired(shard) {
        return false;
    }
    if let Some(tool) = &shard.signature.tool {
        if tool != &inv.tool {
            return false;
        }
    }
    if let Some(hash) = &shard.signature.hash {
        return invocation_hash(inv) == *hash;
    }
    false
}

pub fn shard_expired(shard: &ThreatShard) -> bool {
    let expires =
        shard.metadata.created_at + chrono::Duration::seconds(shard.metadata.ttl_seconds as i64);
    Utc::now() > expires
}

fn extract_pattern(inv: &ToolInvocation) -> String {
    let mut parts = vec![inv.tool.clone()];
    if let Some(map) = inv.args.as_object() {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                parts.push(format!("{k}:{}", &s[..s.len().min(100)]));
            }
        }
    }
    parts.join("|")
}

fn extract_indicators(inv: &ToolInvocation) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(map) = inv.args.as_object() {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                if !s.is_empty() {
                    out.push(format!("{k}={}", &s[..s.len().min(50)]));
                }
            }
        }
    }
    out
}

pub fn compute_sketch(inv: &ToolInvocation) -> Vec<u32> {
    let mut tokens = vec![format!("tool:{}", inv.tool)];
    if let Some(map) = inv.args.as_object() {
        for (k, v) in map {
            tokens.push(format!("arg:{k}"));
            let normalized = v
                .to_string()
                .to_lowercase()
                .chars()
                .take(80)
                .collect::<String>();
            for word in normalized
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '/')
            {
                if !word.is_empty() {
                    tokens.push(format!("val:{word}"));
                }
            }
        }
    }
    let mut hashes: Vec<u32> = tokens.iter().map(|t| fnv1a(t)).collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes.truncate(SKETCH_LEN);
    hashes
}

fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16_777_619);
    }
    h
}

/// Jaccard similarity of two sorted unique sketches. Ignores `u32::MAX` padding
/// from shards written by earlier versions.
pub fn sketch_similarity(a: &[u32], b: &[u32]) -> f64 {
    let a = trimmed(a);
    let b = trimmed(b);
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut i = 0;
    let mut j = 0;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn trimmed(s: &[u32]) -> &[u32] {
    let end = s.iter().position(|&x| x == u32::MAX).unwrap_or(s.len());
    &s[..end]
}

/// O(1) exact-hash lookup, tool-partitioned similarity, FIFO eviction.
pub struct ShardIndex {
    by_id: HashMap<String, ThreatShard>,
    by_hash: HashMap<String, String>,
    by_tool: HashMap<String, Vec<String>>,
    unscoped: Vec<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl Default for ShardIndex {
    fn default() -> Self {
        Self::with_capacity(MAX_SHARDS)
    }
}

impl ShardIndex {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            by_id: HashMap::new(),
            by_hash: HashMap::new(),
            by_tool: HashMap::new(),
            unscoped: Vec::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&ThreatShard> {
        self.by_id.get(id)
    }

    pub fn all(&self) -> Vec<ThreatShard> {
        self.by_id.values().cloned().collect()
    }

    pub fn load(&mut self, shards: Vec<ThreatShard>) {
        *self = Self::with_capacity(self.cap);
        for shard in shards {
            self.insert(shard);
        }
    }

    /// Returns true if inserted (false if duplicate id).
    pub fn insert(&mut self, shard: ThreatShard) -> bool {
        if self.by_id.contains_key(&shard.id) {
            return false;
        }
        while self.by_id.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.remove(&old);
            } else {
                break;
            }
        }
        if let Some(hash) = &shard.signature.hash {
            self.by_hash.insert(hash.clone(), shard.id.clone());
        }
        match &shard.signature.tool {
            Some(tool) => self
                .by_tool
                .entry(tool.clone())
                .or_default()
                .push(shard.id.clone()),
            None => self.unscoped.push(shard.id.clone()),
        }
        self.order.push_back(shard.id.clone());
        self.by_id.insert(shard.id.clone(), shard);
        true
    }

    pub fn remove(&mut self, id: &str) -> Option<ThreatShard> {
        let shard = self.by_id.remove(id)?;
        if let Some(hash) = &shard.signature.hash {
            if self.by_hash.get(hash).map(|v| v == id).unwrap_or(false) {
                self.by_hash.remove(hash);
            }
        }
        if let Some(tool) = &shard.signature.tool {
            if let Some(list) = self.by_tool.get_mut(tool) {
                list.retain(|x| x != id);
            }
        } else {
            self.unscoped.retain(|x| x != id);
        }
        self.order.retain(|x| x != id);
        Some(shard)
    }

    pub fn exact(&self, inv: &ToolInvocation) -> Option<&ThreatShard> {
        let hash = invocation_hash(inv);
        let id = self.by_hash.get(&hash)?;
        let shard = self.by_id.get(id)?;
        if shard_expired(shard) {
            return None;
        }
        if let Some(tool) = &shard.signature.tool {
            if tool != &inv.tool {
                return None;
            }
        }
        Some(shard)
    }

    pub fn similar(&self, inv: &ToolInvocation, sketch: &[u32]) -> Option<&ThreatShard> {
        let mut best: Option<(&ThreatShard, f64)> = None;
        let candidates = self
            .by_tool
            .get(&inv.tool)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for id in candidates.iter().chain(self.unscoped.iter()) {
            let Some(shard) = self.by_id.get(id) else {
                continue;
            };
            if shard_expired(shard) {
                continue;
            }
            let score = sketch_similarity(sketch, &shard.signature.sketch);
            if score >= SIMILARITY_THRESHOLD && best.map(|(_, s)| score > s).unwrap_or(true) {
                best = Some((shard, score));
            }
        }
        best.map(|(s, _)| s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn inv(tool: &str, args: serde_json::Value) -> ToolInvocation {
        ToolInvocation {
            tool: tool.into(),
            args,
            session_id: "s".into(),
            agent_id: None,
            tenant_id: None,
            timestamp: None,
        }
    }

    #[test]
    fn sketch_similarity_ignores_legacy_padding() {
        let a = compute_sketch(&inv("file.read", json!({"path": "/tmp/a.txt"})));
        let b = compute_sketch(&inv("http.get", json!({"url": "https://example.com"})));
        assert!(
            sketch_similarity(&a, &b) < 0.5,
            "unrelated tools must not look similar: {}",
            sketch_similarity(&a, &b)
        );
        let mut padded_a = a.clone();
        padded_a.resize(32, u32::MAX);
        let mut padded_b = b.clone();
        padded_b.resize(32, u32::MAX);
        assert_eq!(
            sketch_similarity(&a, &b),
            sketch_similarity(&padded_a, &padded_b)
        );
    }

    #[test]
    fn exact_hash_is_indexed() {
        let mut idx = ShardIndex::default();
        let i = inv("shell.execute", json!({"command": "rm -rf /"}));
        idx.insert(create_shard(
            &i,
            ShardType::ToolAbuse,
            Severity::Critical,
            ShardSource::LocalDetection,
        ));
        assert!(idx.exact(&i).is_some());
        assert!(idx
            .exact(&inv("shell.execute", json!({"command": "ls"})))
            .is_none());
    }
}
