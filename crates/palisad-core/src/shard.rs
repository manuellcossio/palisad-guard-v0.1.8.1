use crate::types::{
    ShardMetadata, ShardSource, ShardType, Severity, ShardSignature, ThreatShard, ToolInvocation,
};
use chrono::Utc;
use serde_json::json;
use sha2::{Digest, Sha256};

pub fn create_shard(
    inv: &ToolInvocation,
    kind: ShardType,
    severity: Severity,
    source: ShardSource,
) -> ThreatShard {
    let signature_content = json!({ "tool": inv.tool, "args": inv.args }).to_string();
    let hash = hex::encode(Sha256::digest(signature_content.as_bytes()));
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
    if blob.contains("ignore previous") || blob.contains("jailbreak") || blob.contains("system prompt")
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
        let content = json!({ "tool": inv.tool, "args": inv.args }).to_string();
        let inv_hash = hex::encode(Sha256::digest(content.as_bytes()));
        if inv_hash == *hash {
            return true;
        }
    }
    false
}

fn shard_expired(shard: &ThreatShard) -> bool {
    let expires = shard.metadata.created_at
        + chrono::Duration::seconds(shard.metadata.ttl_seconds as i64);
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
            for word in normalized.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '/')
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
    hashes.truncate(32);
    while hashes.len() < 32 {
        hashes.push(u32::MAX);
    }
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
