use crate::types::AuditEvent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

const MAX_IN_MEMORY: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainedAuditRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub hash: String,
    pub event: AuditEvent,
}

pub struct AuditChain {
    records: VecDeque<ChainedAuditRecord>,
    last_hash: String,
    next_seq: u64,
    max_records: usize,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            records: VecDeque::new(),
            last_hash: "GENESIS".into(),
            next_seq: 0,
            max_records: MAX_IN_MEMORY,
        }
    }

    pub fn append(&mut self, event: AuditEvent) -> ChainedAuditRecord {
        let seq = self.next_seq;
        self.next_seq += 1;
        let payload = format!("{}:{}:{}", seq, self.last_hash, event.id);
        let hash = hex::encode(Sha256::digest(payload.as_bytes()));
        let rec = ChainedAuditRecord {
            seq,
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
            event,
        };
        self.last_hash = hash;
        self.records.push_back(rec.clone());
        while self.records.len() > self.max_records {
            self.records.pop_front();
        }
        rec
    }

    pub fn from_records(records: Vec<ChainedAuditRecord>) -> Result<Self, String> {
        let mut chain = Self {
            records: records.into(),
            last_hash: "GENESIS".into(),
            next_seq: 0,
            max_records: MAX_IN_MEMORY,
        };
        if !chain.verify() {
            return Err("audit chain integrity failure".into());
        }
        if let Some(last) = chain.records.back() {
            chain.last_hash = last.hash.clone();
            chain.next_seq = last.seq.saturating_add(1);
        }
        while chain.records.len() > chain.max_records {
            chain.records.pop_front();
        }
        Ok(chain)
    }

    pub fn last(&self) -> Option<&ChainedAuditRecord> {
        self.records.back()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Verifies the in-memory window. After eviction the first record may not
    /// start at GENESIS; we verify contiguous hash links from that prefix.
    pub fn verify(&self) -> bool {
        let Some(first) = self.records.front() else {
            return true;
        };
        let mut prev = first.prev_hash.clone();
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
        self.records
            .iter()
            .skip(n.saturating_sub(limit))
            .cloned()
            .collect()
    }
}
