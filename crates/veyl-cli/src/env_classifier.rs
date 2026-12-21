#[allow(unused_imports)]
pub use veyl_store::{parse_and_classify_dotenv, ClassifiedEnv};

#[cfg(test)]
mod tests {
    use super::*;
    use veyl_store::RiskTier;

    #[test]
    fn classifies_known_prefixes_and_bundles_rest() {
        let dotenv = r#"
# Comment
export ANTHROPIC_API_KEY="sk-ant-api03-secret"
STRIPE_API_KEY='sk_live_51N123456'
OPENAI_API_KEY=sk-proj-abc123
GITHUB_TOKEN=ghp_1234567890
DATABASE_URL=postgres://localhost:5432/app
PORT=3000
"#;
        let out = parse_and_classify_dotenv(dotenv, "dev", Some("github.com/chenzi/demo"));
        assert_eq!(out.api_secrets.len(), 4);
        assert_eq!(out.bundle_entries.len(), 2);

        let stripe = out
            .api_secrets
            .iter()
            .find(|s| s.env_var == "STRIPE_API_KEY")
            .unwrap();
        assert_eq!(stripe.allowed_hosts, vec!["api.stripe.com"]);
        assert_eq!(stripe.risk_tier, RiskTier::High);
        assert_eq!(stripe.git_repos[0].repo_id, "github.com/chenzi/demo");

        let db = out
            .bundle_entries
            .iter()
            .find(|e| e.key == "DATABASE_URL")
            .unwrap();
        assert!(db.secret);
        let port = out.bundle_entries.iter().find(|e| e.key == "PORT").unwrap();
        assert!(!port.secret);
    }
}
