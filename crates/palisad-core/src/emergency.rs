#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownMode {
    Normal,
    Elevated,
    Lockdown,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EmergencyState {
    pub mode: LockdownMode,
    pub reason: String,
    pub since: String,
}

pub struct EmergencyControl {
    mode: LockdownMode,
    reason: String,
    since: String,
}

impl Default for EmergencyControl {
    fn default() -> Self {
        Self {
            mode: LockdownMode::Normal,
            reason: String::new(),
            since: String::new(),
        }
    }
}

impl EmergencyControl {
    pub fn state(&self) -> EmergencyState {
        EmergencyState {
            mode: self.mode,
            reason: self.reason.clone(),
            since: self.since.clone(),
        }
    }

    pub fn set_mode(&mut self, mode: LockdownMode, reason: impl Into<String>) {
        self.mode = mode;
        self.reason = reason.into();
        self.since = chrono::Utc::now().to_rfc3339();
    }

    pub fn allows(&self, tool: &str) -> bool {
        match self.mode {
            LockdownMode::Normal => true,
            LockdownMode::Elevated => {
                !matches!(
                    tool,
                    "shell.execute" | "http.post" | "mcp.connect" | "file.write"
                )
            }
            LockdownMode::Lockdown => matches!(tool, "file.read" | "http.get"),
        }
    }
}
