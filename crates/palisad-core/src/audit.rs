use crate::types::AuditEvent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainedAuditRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub hash: String,
    pub event: AuditEvent,
}

#[derive(Default)]
pub struct AuditChain {
    records: Vec<ChainedAuditRecord>,
    last_hash: String,
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            last_hash: "GENESIS".into(),
        }
    }

    pub fn append(&mut self, event: AuditEvent) -> ChainedAuditRecord {
        let seq = self.records.len() as u64;
        let payload = format!("{}:{}:{}", seq, self.last_hash, event.id);
        let hash = hex::encode(Sha256::digest(payload.as_bytes()));
        let rec = ChainedAuditRecord {
            seq,
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
            event,
        };
        self.last_hash = hash;
        self.records.push(rec.clone());
        rec
    }

    pub fn from_records(records: Vec<ChainedAuditRecord>) -> Result<Self, String> {
        let mut chain = Self {
            records,
            last_hash: "GENESIS".into(),
        };
        if let Some(last) = chain.records.last() {
            chain.last_hash = last.hash.clone();
        }
        if !chain.verify() {
            return Err("audit chain integrity failure".into());
        }
        Ok(chain)
    }

    pub fn last(&self) -> Option<&ChainedAuditRecord> {
        self.records.last()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn verify(&self) -> bool {
        let mut prev = "GENESIS".to_string();
        for rec in &self.records {
            if rec.prev_hash != prev {
                return false;
            }
            let payload = format!("{}:{}:{}", rec.seq, prev, rec.event.id);
            let hash = hex::encode(Sha256::digest(payload.as_bytes()));
            if hash != rec.hash {
                return false;
            }
            prev = rec.hash.clone();
        }
        true
    }

    pub fn tip(&self) -> &str {
        &self.last_hash
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn list(&self, limit: usize) -> Vec<ChainedAuditRecord> {
        let n = self.records.len();
        self.records[n.saturating_sub(limit)..].to_vec()
    }
}
