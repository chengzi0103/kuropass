pub mod approval;
pub mod evaluator;
pub mod redactor;

pub use approval::{
    sign_approval_decision, ApprovalChallenge, ApprovalDecision, ApprovalDecisionPayload,
    ApprovalVerifier, SignedApprovalResponse,
};
pub use evaluator::{ActiveGrant, DenyReason, PolicyDecision, PolicyEngine};
pub use redactor::StreamingRedactor;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("crypto error: {0}")]
    Crypto(#[from] veyl_crypto::CryptoError),
    #[error("approval challenge expired")]
    ApprovalExpired,
    #[error("approval nonce replayed")]
    ApprovalReplayed,
    #[error("approval challenge_id or nonce mismatch")]
    ApprovalMismatch,
    #[error("untrusted or invalid approval signature")]
    InvalidApprovalSignature,
    #[error("approval rejected by user")]
    ApprovalDeniedByUser,
}
