pub mod bitwarden;
pub mod db;
pub mod dotenv;
pub mod git_detect;
pub mod manifest;
pub mod models;
pub mod ssh_import;
pub mod totp;

pub use db::{
    account_pubkey_proof_message, direct_share_aad, direct_share_sig_message, infer_mime_type,
    verify_account_pubkey_bundle, AcceptShareResult, ConflictResolutionResult, VaultStore,
};
pub use dotenv::{
    import_dotenv_for_project, import_dotenv_into_vault, parse_and_classify_dotenv,
    parse_and_classify_dotenv_with_project, ClassifiedEnv, ImportDotenvResult,
    ImportedSecretSummary,
};
pub use git_detect::{canonicalize_git_url, detect_git_workspace, DetectedGitRepo};
pub use manifest::{
    discover_project_manifest, parse_project_manifest, render_project_manifest, ProjectManifest,
    WorkspaceEnvResolution, MANIFEST_FILE_NAME,
};
pub use models::*;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] veyl_crypto::CryptoError),
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("vault is locked")]
    Locked,
    #[error("account already initialized")]
    AlreadyInitialized,
    #[error("account not found")]
    AccountNotFound,
    #[error("item or vault not found: {0}")]
    NotFound(String),
    #[error("untrusted workspace directory: {0} (run `veyl trust` first)")]
    UntrustedWorkspace(String),
    #[error("audit chain integrity violation at seq {0}")]
    AuditTampered(i64),
    #[error("invalid share bundle: {0}")]
    InvalidShare(String),
    #[error("{0}")]
    InvalidInput(String),
}
