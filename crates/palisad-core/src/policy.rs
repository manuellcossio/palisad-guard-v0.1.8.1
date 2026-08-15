use crate::types::{
    Action, ArgMatcher, PolicyPack, PolicyRule, Severity, ToolInvocation, ToolMatch,
};
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("yaml: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid regex in rule {rule_id} ({field}): {error}")]
    InvalidRegex {
        rule_id: String,
        field: String,
        error: String,
    },
    #[error("io: {0}")]
    Io(String),
}

#[derive(Debug, Clone)]
pub struct PolicyMatch {
    pub action: Action,
    pub allowed: bool,
    pub reason: String,
    pub matched_rules: Vec<String>,
    pub severity: Severity,
    pub shard_on_match: bool,
}

struct CompiledArg {
    key: String,
    one_of: Option<Vec<String>>,
    regex: Option<Regex>,
}

struct CompiledRule {
    id: String,
    description: Option<String>,
    action: Action,
    severity: Severity,
    shard_on_match: bool,
    args: Vec<CompiledArg>,
}

/// Policy pack with regexes compiled once at load — never on the evaluate path.
pub struct CompiledPolicy {
    pack: PolicyPack,
    rules: Vec<CompiledRule>,
    /// Rule indices keyed by tool name (exact).
    by_tool: HashMap<String, Vec<usize>>,
    /// Rules with no tool constraint (e.g. `_any` prompt-injection).
    any_tool: Vec<usize>,
}

impl CompiledPolicy {
    pub fn version(&self) -> &str {
        &self.pack.version
    }

    pub fn pack(&self) -> &PolicyPack {
        &self.pack
    }

    pub fn default_action(&self) -> Action {
        self.pack.default_action
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

pub fn load_policy_from_str(yaml: &str) -> Result<PolicyPack, serde_yaml::Error> {
    serde_yaml::from_str(yaml)
}

pub fn load_policy_from_file(path: &str) -> Result<PolicyPack, PolicyError> {
    let raw = std::fs::read_to_string(path).map_err(|e| PolicyError::Io(format!("{path}: {e}")))?;
    Ok(load_policy_from_str(&raw)?)
}

pub fn compile_policy(pack: PolicyPack) -> Result<CompiledPolicy, PolicyError> {
    let mut rules = Vec::with_capacity(pack.rules.len());
    let mut by_tool: HashMap<String, Vec<usize>> = HashMap::new();
    let mut any_tool = Vec::new();

    for (idx, rule) in pack.rules.iter().enumerate() {
        let compiled = compile_rule(rule)?;
        match &rule.match_spec.tool {
            None => any_tool.push(idx),
            Some(ToolMatch::One(name)) => {
                by_tool.entry(name.clone()).or_default().push(idx);
            }
            Some(ToolMatch::Many { one_of }) => {
                for name in one_of {
                    by_tool.entry(name.clone()).or_default().push(idx);
                }
            }
        }
        rules.push(compiled);
    }

    Ok(CompiledPolicy {
        pack,
        rules,
        by_tool,
        any_tool,
    })
}

pub fn compile_from_str(yaml: &str) -> Result<CompiledPolicy, PolicyError> {
    compile_policy(load_policy_from_str(yaml)?)
}

pub fn compile_from_file(path: &str) -> Result<CompiledPolicy, PolicyError> {
    compile_policy(load_policy_from_file(path)?)
}

fn compile_rule(rule: &PolicyRule) -> Result<CompiledRule, PolicyError> {
    let mut args = Vec::new();
    if let Some(map) = &rule.match_spec.args {
        for (key, matcher) in map {
            args.push(compile_arg(&rule.id, key, matcher)?);
        }
    }
    Ok(CompiledRule {
        id: rule.id.clone(),
        description: rule.description.clone(),
        action: rule.action,
        severity: rule.severity,
        shard_on_match: rule.shard_on_match,
        args,
    })
}

fn compile_arg(rule_id: &str, key: &str, matcher: &ArgMatcher) -> Result<CompiledArg, PolicyError> {
    let regex = match &matcher.pattern {
        Some(pat) => Some(compile_regex(rule_id, key, pat)?),
        None => None,
    };
    Ok(CompiledArg {
        key: key.to_string(),
        one_of: matcher.one_of.clone(),
        regex,
    })
}

fn compile_regex(rule_id: &str, field: &str, pattern: &str) -> Result<Regex, PolicyError> {
    Regex::new(&format!("(?i){pattern}")).map_err(|e| PolicyError::InvalidRegex {
        rule_id: rule_id.to_string(),
        field: field.to_string(),
        error: e.to_string(),
    })
}

pub fn match_policy(policy: &CompiledPolicy, inv: &ToolInvocation) -> PolicyMatch {
    let mut matched_rules = Vec::new();
    let mut deny_rule: Option<&CompiledRule> = None;
    let mut allow_rule: Option<&CompiledRule> = None;

    let candidates = policy
        .by_tool
        .get(&inv.tool)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for idx in policy.any_tool.iter().chain(candidates) {
        let rule = &policy.rules[*idx];
        if matches_rule(rule, inv) {
            matched_rules.push(rule.id.clone());
            match rule.action {
                Action::Deny => deny_rule = Some(rule),
                Action::Allow => allow_rule = Some(rule),
                Action::Warn => {}
            }
        }
    }

    let (action, severity, shard_on_match, deny_desc) = if let Some(rule) = deny_rule {
        (
            Action::Deny,
            rule.severity,
            rule.shard_on_match,
            Some((rule.id.clone(), rule.description.clone())),
        )
    } else if let Some(rule) = allow_rule {
        (Action::Allow, rule.severity, false, None)
    } else {
        (policy.default_action(), Severity::Low, false, None)
    };

    let allowed = matches!(action, Action::Allow);
    let reason = if allowed {
        if matched_rules.is_empty() {
            "Allowed by default policy".to_string()
        } else {
            format!("Allowed by rule: {}", matched_rules.join(", "))
        }
    } else if let Some((id, desc)) = deny_desc {
        format!("Blocked by rule: {id} — {}", desc.unwrap_or_default())
    } else {
        format!("Blocked by default policy ({:?})", policy.default_action())
    };

    PolicyMatch {
        action,
        allowed,
        reason: reason.trim().to_string(),
        matched_rules,
        severity,
        shard_on_match,
    }
}

fn matches_rule(rule: &CompiledRule, inv: &ToolInvocation) -> bool {
    // Tool membership is already filtered by the index; only args remain.
    if rule.args.is_empty() {
        return true;
    }
    let arg_map = inv.args.as_object();
    for matcher in &rule.args {
        if matcher.key == "_any" {
            let blob = inv.args.to_string();
            if let Some(re) = &matcher.regex {
                if !re.is_match(&blob) {
                    return false;
                }
            }
            continue;
        }
        let Some(map) = arg_map else {
            return false;
        };
        let Some(value) = map.get(&matcher.key) else {
            return false;
        };
        if !match_value(matcher, value) {
            return false;
        }
    }
    true
}

fn match_value(matcher: &CompiledArg, value: &Value) -> bool {
    let owned: String;
    let text = match value {
        Value::String(s) => s.as_str(),
        other => {
            owned = other.to_string();
            owned.as_str()
        }
    };
    if let Some(one_of) = &matcher.one_of {
        return one_of.iter().any(|v| v == text);
    }
    if let Some(re) = &matcher.regex {
        return re.is_match(text);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn inv(tool: &str, args: Value) -> ToolInvocation {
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
    fn compiles_and_indexes_by_tool() {
        let p = compile_from_str(
            r#"
version: "1"
default_action: deny
rules:
  - id: allow-ls
    match:
      tool: shell.execute
      args:
        command:
          pattern: "^ls\\b"
    action: allow
    severity: low
  - id: inject
    match:
      args:
        _any:
          pattern: "jailbreak"
    action: deny
    severity: high
"#,
        )
        .unwrap();
        assert_eq!(p.rule_count(), 2);
        let allow = match_policy(&p, &inv("shell.execute", json!({"command": "ls"})));
        assert!(allow.allowed);
        let deny = match_policy(&p, &inv("db.query", json!({"q": "jailbreak now"})));
        assert!(!deny.allowed);
        assert!(deny.matched_rules.contains(&"inject".into()));
    }

    #[test]
    fn rejects_invalid_regex_at_load() {
        let err = match compile_from_str(
            r#"
version: "1"
default_action: deny
rules:
  - id: bad
    match:
      tool: shell.execute
      args:
        command:
          pattern: "(unclosed"
    action: deny
    severity: low
"#,
        ) {
            Ok(_) => panic!("expected compile error"),
            Err(e) => e,
        };
        match err {
            PolicyError::InvalidRegex { rule_id, .. } => assert_eq!(rule_id, "bad"),
            other => panic!("unexpected {other}"),
        }
    }
}
