pub mod aead;
pub mod asymmetric;
pub mod kdf;
pub mod password;
pub mod recovery;
pub mod share;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use aead::{blob_aad, decrypt_aead, encrypt_aead, item_aad, keyset_aad, recovery_keyset_aad, EncryptedEnvelope};
pub use asymmetric::{
    compute_lan_account_tag, compute_remote_unlock_code, ed25519_public_from_seed, mask_email_hint,
    open_from_sender, open_remote_unlock_bundle, open_share_drop, remote_unlock_aad,
    seal_for_recipient, seal_remote_unlock_bundle, seal_share_drop, sign_device_cert, sign_ed25519,
    unwrap_keyset, verify_device_cert, verify_ed25519, wrap_keyset, x25519_public_from_secret,
    AccountKeyset, DeviceCert,
};
pub use kdf::{
    derive_account_keys, hash_server_auth_key, hkdf_sha256_32, verify_server_auth_key,
    DerivedAccountKeys, KdfParams, KDF_ALG_PASSWORD_ONLY_V1, KDF_ALG_V1, MIN_ARGON2_ITERATIONS,
    MIN_ARGON2_MEM_KIB, MIN_ARGON2_PARALLELISM,
};
pub use password::{
    evaluate_password_strength, validate_email, validate_master_password, PasswordStrengthReport,
    MIN_MASTER_PASSWORD_CHARS, MIN_MASTER_PASSWORD_SCORE,
};
pub use recovery::{
    derive_recovery_keys, unwrap_keyset_from_recovery, wrap_keyset_for_recovery, RecoveryCode,
    RecoveryDerivedKeys,
};
pub use share::{
    derive_share_pass_hash, generate_share_key, inspect_share_drop_version, normalize_share_key,
    open_passcode_layer, open_share_drop_with_key, seal_passcode_layer, seal_share_drop_with_key,
    ProtectedShareDropEnvelope, ShareKdfParams, SHARE_KDF_ITERATIONS, SHARE_KDF_MEM_KIB,
    SHARE_KDF_PARALLELISM, SHARE_KEY_ALPHABET,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid recovery code format or checksum")]
    InvalidRecoveryCode,
    #[error("KDF parameters rejected (downgrade or below security floor)")]
    KdfDowngradeRejected,
    #[error("KDF derivation failed: {0}")]
    KdfFailed(String),
    #[error("AEAD encryption failed")]
    EncryptionFailed,
    #[error("AEAD authentication failed (tampered ciphertext or AAD mismatch)")]
    AuthenticationFailed,
    #[error("invalid digital signature")]
    InvalidSignature,
    #[error("invalid key material length or encoding")]
    InvalidKeyMaterial,
    #[error("serialization failed")]
    SerializationFailed,
    #[error("invalid email address")]
    InvalidEmail,
    #[error("weak password: {0}")]
    WeakPassword(String),
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SecretBytes32(pub [u8; 32]);

impl std::fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes32([REDACTED])")
    }
}

impl SecretBytes32 {
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 32] = slice
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial)?;
        Ok(Self(arr))
    }
}
