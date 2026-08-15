use std::collections::{HashMap, VecDeque};

const CACHE_CAP: usize = 8_192;

#[derive(Clone)]
pub struct CachedVerdict {
    pub action: crate::types::Action,
    pub reason: String,
    pub severity: crate::types::Severity,
    pub shard_gen: u64,
}

/// Insertion-order LRU with generation stamps so shard ingest invalidates cheaply.
pub struct VerdictCache {
    map: HashMap<String, CachedVerdict>,
    order: VecDeque<String>,
    cap: usize,
}

impl Default for VerdictCache {
    fn default() -> Self {
        Self {
            map: HashMap::with_capacity(1024),
            order: VecDeque::with_capacity(1024),
            cap: CACHE_CAP,
        }
    }
}

impl VerdictCache {
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn get(&mut self, key: &str, shard_gen: u64) -> Option<CachedVerdict> {
        let entry = self.map.get(key)?;
        if entry.shard_gen != shard_gen {
            self.map.remove(key);
            return None;
        }
        Some(entry.clone())
    }

    pub fn insert(&mut self, key: String, value: CachedVerdict) {
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.map.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }
}
