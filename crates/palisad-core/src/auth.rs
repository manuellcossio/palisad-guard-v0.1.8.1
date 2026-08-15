use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Read,
    Write,
    Admin,
    Approve,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Write => "write",
            Scope::Admin => "admin",
            Scope::Approve => "approve",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Scope::Read),
            "write" => Some(Scope::Write),
            "admin" => Some(Scope::Admin),
            "approve" => Some(Scope::Approve),
            _ => None,
        }
    }

    pub fn parse_list(raw: &[String]) -> Vec<Scope> {
        raw.iter().filter_map(|s| Self::parse(s)).collect()
    }

    /// Admin implies everything. Write/Approve imply Read.
    pub fn implies(self, needed: Scope) -> bool {
        if self == Scope::Admin {
            return true;
        }
        if self == needed {
            return true;
        }
        matches!((self, needed), (Scope::Write | Scope::Approve, Scope::Read))
    }
}

pub fn any_implies(scopes: &[Scope], needed: Scope) -> bool {
    scopes.iter().any(|s| s.implies(needed))
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub key_id: String,
    pub tenant_id: String,
    pub scopes: Vec<Scope>,
}

impl Identity {
    pub fn allow(&self, needed: Scope) -> bool {
        any_implies(&self.scopes, needed)
    }

    pub fn is_admin(&self) -> bool {
        self.scopes.contains(&Scope::Admin)
    }

    /// Tenant filter: admin sees all (`None`), others only their tenant.
    pub fn tenant_scope(&self) -> Option<&str> {
        if self.is_admin() {
            None
        } else {
            Some(self.tenant_id.as_str())
        }
    }
}

pub fn require_auth_enabled() -> bool {
    matches!(
        std::env::var("PALISAD_REQUIRE_AUTH")
            .or_else(|_| std::env::var("GUARD_REQUIRE_AUTH"))
            .unwrap_or_default()
            .as_str(),
        "1" | "true" | "TRUE" | "yes" | "YES"
    )
}

pub fn extract_bearer(header: Option<&str>, x_api_key: Option<&str>) -> Option<String> {
    if let Some(h) = header {
        let h = h.trim();
        if let Some(rest) = h
            .strip_prefix("Bearer ")
            .or_else(|| h.strip_prefix("bearer "))
        {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    let key = x_api_key.map(str::trim).filter(|s| !s.is_empty())?;
    Some(key.to_string())
}
