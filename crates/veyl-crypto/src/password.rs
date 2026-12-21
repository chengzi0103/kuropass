use email_address::EmailAddress;
use serde::{Deserialize, Serialize};

use crate::CryptoError;

pub const MIN_MASTER_PASSWORD_CHARS: usize = 8;
pub const MIN_MASTER_PASSWORD_SCORE: u8 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PasswordStrengthReport {
    pub score: u8,
    pub label: String,
    pub guesses_log10: f64,
    pub crack_time_display: String,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    pub char_count: usize,
    pub meets_master_policy: bool,
}

/// Validates and normalizes an account email address (trimmed + ASCII lowercase).
pub fn validate_email(raw: &str) -> Result<String, CryptoError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 254 || !EmailAddress::is_valid(&norm) {
        return Err(CryptoError::InvalidEmail);
    }
    let Some((local, domain)) = norm.split_once('@') else {
        return Err(CryptoError::InvalidEmail);
    };
    if local.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(CryptoError::InvalidEmail);
    }
    Ok(norm)
}

/// Evaluates password entropy & crack time using `zxcvbn` against user-specific context.
pub fn evaluate_password_strength(password: &str, user_inputs: &[&str]) -> PasswordStrengthReport {
    let char_count = password.chars().count();
    let est = zxcvbn::zxcvbn(password, user_inputs);
    let score = u8::from(est.score());
    let raw_log10 = est.guesses_log10();
    // Guard against -inf on empty input so JSON serialization never emits null.
    let guesses_log10 = if raw_log10.is_finite() { raw_log10 } else { 0.0 };
    let crack_time_display = if char_count == 0 {
        "less than a second".to_string()
    } else {
        est.crack_times()
            .offline_slow_hashing_1e4_per_second()
            .to_string()
    };
    let label = match score {
        0 => "极弱",
        1 => "较弱",
        2 => "一般",
        3 => "强",
        _ => "极强",
    }
    .to_string();

    let warning = est
        .feedback()
        .and_then(|fb| fb.warning())
        .map(|w| w.to_string());
    let suggestions = est
        .feedback()
        .map(|fb| fb.suggestions().iter().map(|s| s.to_string()).collect())
        .unwrap_or_default();

    let meets_master_policy =
        char_count >= MIN_MASTER_PASSWORD_CHARS && score >= MIN_MASTER_PASSWORD_SCORE;

    PasswordStrengthReport {
        score,
        label,
        guesses_log10,
        crack_time_display,
        warning,
        suggestions,
        char_count,
        meets_master_policy,
    }
}

/// Validates a master password against minimum length and `zxcvbn` strength requirements.
pub fn validate_master_password(
    password: &str,
    email: Option<&str>,
) -> Result<PasswordStrengthReport, CryptoError> {
    let email_lower = email.map(|e| e.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut inputs: Vec<&str> = vec!["kuropass", "veyl"];
    if !email_lower.is_empty() {
        inputs.push(&email_lower);
        if let Some((local, domain)) = email_lower.split_once('@') {
            if !local.is_empty() {
                inputs.push(local);
            }
            if !domain.is_empty() {
                inputs.push(domain);
            }
        }
    }

    let report = evaluate_password_strength(password, &inputs);
    if report.char_count < MIN_MASTER_PASSWORD_CHARS {
        return Err(CryptoError::WeakPassword("主密码至少需要 8 位字符".into()));
    }
    if report.score < MIN_MASTER_PASSWORD_SCORE {
        return Err(CryptoError::WeakPassword(
            "主密码强度不足，请混合大小写字母、数字或随机词组".into(),
        ));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation_normalizes_and_rejects_invalid() {
        assert_eq!(
            validate_email("  Alice@KuroPass.COM ").unwrap(),
            "alice@kuropass.com"
        );
        assert!(matches!(validate_email(""), Err(CryptoError::InvalidEmail)));
        assert!(matches!(validate_email("alice"), Err(CryptoError::InvalidEmail)));
        assert!(matches!(
            validate_email("alice@localhost"),
            Err(CryptoError::InvalidEmail)
        ));
        assert!(matches!(
            validate_email("alice@.bad.com"),
            Err(CryptoError::InvalidEmail)
        ));
    }

    #[test]
    fn password_strength_and_master_policy() {
        let empty = evaluate_password_strength("", &[]);
        assert_eq!(empty.score, 0);
        assert!(empty.guesses_log10.is_finite());
        assert!(!empty.meets_master_policy);
        let serialized = serde_json::to_string(&empty).unwrap();
        assert!(!serialized.contains("null") || !serialized.contains("\"guesses_log10\":null"));

        assert!(matches!(
            validate_master_password("short7!", None),
            Err(CryptoError::WeakPassword(_))
        ));
        assert!(matches!(
            validate_master_password("password123", None),
            Err(CryptoError::WeakPassword(_))
        ));
        assert!(matches!(
            validate_master_password("alice@kuropass.com", Some("alice@kuropass.com")),
            Err(CryptoError::WeakPassword(_))
        ));

        let ok = validate_master_password("Correct-Horse#2026!", Some("alice@kuropass.com")).unwrap();
        assert!(ok.score >= 3);
        assert!(ok.meets_master_policy);
    }
}
