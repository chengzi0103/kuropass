use serde_json::Value;
use veyl_store::{BodyConstraint, PolicyAction, PolicyRule};

#[derive(Debug, Clone)]
pub struct ActiveGrant {
    pub grant_id: String,
    pub item_id: String,
    pub allowed_methods: Vec<String>,
    pub path_prefix: String,
    pub max_uses: Option<u64>,
    pub used_count: u64,
    pub expires_at: i64,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    ExfiltrationHostMismatch,
    BodyConstraintViolated,
    RuleDenied,
    NoMatchingRule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    AllowByGrant { grant_id: String },
    RequireApproval { max_ttl_sec: u64 },
    Deny { reason: DenyReason, detail: String },
}

pub struct PolicyEngine;

impl PolicyEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_request(
        item_id: &str,
        allowed_hosts: &[String],
        rules: &[PolicyRule],
        method: &str,
        target_host: &str,
        path: &str,
        body_json: Option<&Value>,
        active_grants: &[ActiveGrant],
        now_ts: i64,
    ) -> PolicyDecision {
        // 1. Strict exact host allowlist check (Anti-Exfiltration Invariant)
        let host_norm = strip_port(target_host);
        let host_allowed = allowed_hosts
            .iter()
            .any(|h| strip_port(h).eq_ignore_ascii_case(host_norm));
        if !host_allowed {
            return PolicyDecision::Deny {
                reason: DenyReason::ExfiltrationHostMismatch,
                detail: format!("host `{host_norm}` is not in item allowed_hosts"),
            };
        }

        let method_upper = method.trim().to_ascii_uppercase();

        // 2. Match rules top-to-bottom for method + path_prefix and enforce body_constraints
        for rule in rules {
            let method_matches = rule
                .methods
                .iter()
                .any(|m| m == "*" || m.eq_ignore_ascii_case(&method_upper));
            if !method_matches || !path.starts_with(&rule.path_prefix) {
                continue;
            }

            if !rule.body_constraints.is_empty() {
                if let Err(msg) = check_body_constraints(&rule.body_constraints, body_json) {
                    return PolicyDecision::Deny {
                        reason: DenyReason::BodyConstraintViolated,
                        detail: msg,
                    };
                }
            }

            match rule.action {
                PolicyAction::Allow => return PolicyDecision::Allow,
                PolicyAction::Deny => {
                    return PolicyDecision::Deny {
                        reason: DenyReason::RuleDenied,
                        detail: format!("denied by rule {} {}", method_upper, rule.path_prefix),
                    };
                }
                PolicyAction::RequireApproval => {
                    // Check if a valid task-scoped grant already covers this request
                    if let Some(grant) = active_grants.iter().find(|g| {
                        g.item_id == item_id
                            && !g.revoked
                            && g.expires_at > now_ts
                            && g.max_uses.map(|m| g.used_count < m).unwrap_or(true)
                            && g.allowed_methods
                                .iter()
                                .any(|m| m == "*" || m.eq_ignore_ascii_case(&method_upper))
                            && path.starts_with(&g.path_prefix)
                    }) {
                        return PolicyDecision::AllowByGrant {
                            grant_id: grant.grant_id.clone(),
                        };
                    }
                    return PolicyDecision::RequireApproval {
                        max_ttl_sec: rule.max_ttl_sec,
                    };
                }
            }
        }

        PolicyDecision::Deny {
            reason: DenyReason::NoMatchingRule,
            detail: format!("no rule matched {method_upper} {path}"),
        }
    }
}

fn strip_port(host: &str) -> &str {
    let trimmed = host.trim();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
    }
    authority.split(':').next().unwrap_or(authority).trim()
}

fn check_body_constraints(
    constraints: &[BodyConstraint],
    body_json: Option<&Value>,
) -> Result<(), String> {
    let body = body_json.ok_or_else(|| "request body required by policy constraint".to_string())?;
    for c in constraints {
        let val = resolve_json_path(body, &c.json_path)
            .ok_or_else(|| format!("missing required constrained field `{}`", c.json_path))?;

        if let Some(max_n) = c.max_number {
            let n = val
                .as_f64()
                .ok_or_else(|| format!("field `{}` must be a number", c.json_path))?;
            if n > max_n {
                return Err(format!(
                    "field `{}` value {n} exceeds max_number {max_n}",
                    c.json_path
                ));
            }
        }
        if let Some(min_n) = c.min_number {
            let n = val
                .as_f64()
                .ok_or_else(|| format!("field `{}` must be a number", c.json_path))?;
            if n < min_n {
                return Err(format!(
                    "field `{}` value {n} below min_number {min_n}",
                    c.json_path
                ));
            }
        }
        if let Some(ref allowed) = c.allow_values {
            if !allowed.contains(val) {
                return Err(format!(
                    "field `{}` value {val} not in allow_values",
                    c.json_path
                ));
            }
        }
        if let Some(ref denied) = c.deny_values {
            if denied.contains(val) {
                return Err(format!(
                    "field `{}` value {val} matches deny_values",
                    c.json_path
                ));
            }
        }
    }
    Ok(())
}

fn resolve_json_path<'a>(root: &'a Value, json_path: &str) -> Option<&'a Value> {
    let trimmed = json_path
        .trim()
        .strip_prefix("$.")
        .or_else(|| json_path.trim().strip_prefix('$'))
        .unwrap_or(json_path.trim());
    if trimmed.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for part in trimmed.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sec07_policy_host_exfil_and_body_constraints() {
        let allowed_hosts = vec!["api.stripe.com".to_string()];
        let rules = vec![
            PolicyRule {
                methods: vec!["GET".into()],
                path_prefix: "/v1/".into(),
                action: PolicyAction::Allow,
                max_ttl_sec: 3600,
                body_constraints: vec![],
            },
            PolicyRule {
                methods: vec!["POST".into()],
                path_prefix: "/v1/refunds".into(),
                action: PolicyAction::RequireApproval,
                max_ttl_sec: 300,
                body_constraints: vec![
                    BodyConstraint {
                        json_path: "$.amount".into(),
                        max_number: Some(50_000.0),
                        min_number: Some(1.0),
                        allow_values: None,
                        deny_values: None,
                    },
                    BodyConstraint {
                        json_path: "$.currency".into(),
                        max_number: None,
                        min_number: None,
                        allow_values: Some(vec![json!("usd"), json!("eur")]),
                        deny_values: None,
                    },
                ],
            },
        ];

        // Lookalike attacker domain blocked immediately
        assert!(matches!(
            PolicyEngine::evaluate_request(
                "item-1",
                &allowed_hosts,
                &rules,
                "POST",
                "api.stripe.com.attacker.com",
                "/v1/charges",
                None,
                &[],
                1000
            ),
            PolicyDecision::Deny {
                reason: DenyReason::ExfiltrationHostMismatch,
                ..
            }
        ));

        // Excessive amount blocked by body_constraints even on legitimate host
        let over_limit = json!({ "amount": 999_999, "currency": "usd" });
        assert!(matches!(
            PolicyEngine::evaluate_request(
                "item-1",
                &allowed_hosts,
                &rules,
                "POST",
                "api.stripe.com",
                "/v1/refunds",
                Some(&over_limit),
                &[],
                1000
            ),
            PolicyDecision::Deny {
                reason: DenyReason::BodyConstraintViolated,
                ..
            }
        ));

        // Valid body triggers approval (or grant if active)
        let ok_body = json!({ "amount": 4200, "currency": "usd" });
        assert_eq!(
            PolicyEngine::evaluate_request(
                "item-1",
                &allowed_hosts,
                &rules,
                "POST",
                "api.stripe.com",
                "/v1/refunds",
                Some(&ok_body),
                &[],
                1000
            ),
            PolicyDecision::RequireApproval { max_ttl_sec: 300 }
        );

        let grant = ActiveGrant {
            grant_id: "g-1".into(),
            item_id: "item-1".into(),
            allowed_methods: vec!["POST".into()],
            path_prefix: "/v1/refunds".into(),
            max_uses: Some(3),
            used_count: 0,
            expires_at: 1300,
            revoked: false,
        };
        assert_eq!(
            PolicyEngine::evaluate_request(
                "item-1",
                &allowed_hosts,
                &rules,
                "POST",
                "api.stripe.com",
                "/v1/refunds",
                Some(&ok_body),
                &[grant],
                1000
            ),
            PolicyDecision::AllowByGrant {
                grant_id: "g-1".into()
            }
        );

        // Read-only GET auto-allows
        assert_eq!(
            PolicyEngine::evaluate_request(
                "item-1",
                &allowed_hosts,
                &rules,
                "GET",
                "api.stripe.com",
                "/v1/charges",
                None,
                &[],
                1000
            ),
            PolicyDecision::Allow
        );
    }
}
