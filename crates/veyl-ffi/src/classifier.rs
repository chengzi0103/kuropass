#[allow(unused_imports)]
pub use veyl_store::ClassifiedEnv;

#[allow(dead_code)]
pub fn classify_dotenv(content: &str, env_name: &str, repo_id: Option<&str>) -> ClassifiedEnv {
    veyl_store::parse_and_classify_dotenv(content, env_name, repo_id)
}
