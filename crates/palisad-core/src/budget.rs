use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WINDOWS: usize = 16_384;

pub struct RateBudget {
    max_invocations: u32,
    window_ms: u128,
    windows: HashMap<String, (u128, u32)>,
}

impl Default for RateBudget {
    fn default() -> Self {
        Self {
            max_invocations: 500,
            window_ms: 60_000,
            windows: HashMap::new(),
        }
    }
}

impl RateBudget {
    pub fn check(&mut self, key: &str) -> Option<String> {
        let now = now_ms();
        self.prune(now);
        let entry = self.windows.entry(key.to_string()).or_insert((now, 0));
        if now.saturating_sub(entry.0) > self.window_ms {
            *entry = (now, 0);
        }
        if entry.1 >= self.max_invocations {
            return Some(format!(
                "Invocation budget exceeded ({}/{}ms)",
                self.max_invocations, self.window_ms
            ));
        }
        None
    }

    pub fn record(&mut self, key: &str) {
        let now = now_ms();
        let entry = self.windows.entry(key.to_string()).or_insert((now, 0));
        if now.saturating_sub(entry.0) > self.window_ms {
            *entry = (now, 0);
        }
        entry.1 += 1;
    }

    fn prune(&mut self, now: u128) {
        if self.windows.len() <= MAX_WINDOWS {
            return;
        }
        self.windows
            .retain(|_, (start, _)| now.saturating_sub(*start) <= self.window_ms);
        if self.windows.len() <= MAX_WINDOWS {
            return;
        }
        let extra = self.windows.len() - MAX_WINDOWS;
        let keys: Vec<String> = self.windows.keys().take(extra).cloned().collect();
        for k in keys {
            self.windows.remove(&k);
        }
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
