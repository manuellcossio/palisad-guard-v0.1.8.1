use crate::types::{
    Action, ArgMatcher, MatchCriteria, PolicyPack, PolicyRule, Severity, ToolInvocation, ToolMatch,
};
use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct PolicyMatch {
    pub action: Action,
    pub allowed: bool,
    pub reason: String,
    pub matched_rules: Vec<String>,
    pub severity: Severity,
    pub shard_on_match: bool,
}

pub fn load_policy_from_str(yaml: &str) -> Result<PolicyPack, serde_yaml::Error> {
    serde_yaml::from_str(yaml)
}

pub fn load_policy_from_file(path: &str) -> Result<PolicyPack, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    Ok(load_policy_from_str(&raw)?)
}

pub fn match_policy(policy: &PolicyPack, inv: &ToolInvocation) -> PolicyMatch {
    let mut matched_rules = Vec::new();
    let mut deny_rule: Option<&PolicyRule> = None;
    let mut allow_rule: Option<&PolicyRule> = None;

    for rule in &policy.rules {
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
        (policy.default_action, Severity::Low, false, None)
    };

    let allowed = matches!(action, Action::Allow);
    let reason = if allowed {
        if matched_rules.is_empty() {
            "Allowed by default policy".to_string()
        } else {
            format!("Allowed by rule: {}", matched_rules.join(", "))
        }
    } else if let Some((id, desc)) = deny_desc {
        format!(
            "Blocked by rule: {id} — {}",
            desc.unwrap_or_default()
        )
    } else {
        format!("Blocked by default policy ({:?})", policy.default_action)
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

fn matches_rule(rule: &PolicyRule, inv: &ToolInvocation) -> bool {
    if let Some(tool) = &rule.match_spec.tool {
        if !match_tool(tool, &inv.tool) {
            return false;
        }
    }
    if let Some(args) = &rule.match_spec.args {
        if !match_args(args, inv) {
            return false;
        }
    }
    true
}

fn match_tool(criteria: &ToolMatch, tool: &str) -> bool {
    match criteria {
        ToolMatch::One(name) => name == tool,
        ToolMatch::Many { one_of } => one_of.iter().any(|t| t == tool),
    }
}

fn match_args(criteria: &std::collections::HashMap<String, ArgMatcher>, inv: &ToolInvocation) -> bool {
    let arg_map = inv.args.as_object();
    for (key, matcher) in criteria {
        if key == "_any" {
            let blob = inv.args.to_string();
            if let Some(pat) = &matcher.pattern {
                if !regex_is_match(pat, &blob) {
                    return false;
                }
            }
            continue;
        }
        let Some(map) = arg_map else {
            return false;
        };
        let Some(value) = map.get(key) else {
            return false;
        };
        if !match_value(matcher, value) {
            return false;
        }
    }
    true
}

fn match_value(matcher: &ArgMatcher, value: &Value) -> bool {
    let text = match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if let Some(one_of) = &matcher.one_of {
        return one_of.iter().any(|v| v == &text);
    }
    if let Some(pat) = &matcher.pattern {
        return regex_is_match(pat, &text);
    }
    true
}

fn regex_is_match(pattern: &str, text: &str) -> bool {
    Regex::new(&format!("(?i){pattern}"))
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}

impl MatchCriteria {}
