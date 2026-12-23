use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, KdfParams, SecretBytes32};

pub const CURRENT_CRYPTO_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub crypto_version: u16,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

pub fn encrypt_aead(
    key: &SecretBytes32,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedEnvelope {
        crypto_version: CURRENT_CRYPTO_VERSION,
        nonce,
        ciphertext,
    })
}

pub fn decrypt_aead(
    key: &SecretBytes32,
    envelope: &EncryptedEnvelope,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if envelope.crypto_version != CURRENT_CRYPTO_VERSION {
        return Err(CryptoError::AuthenticationFailed);
    }
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Length-prefixed AAD binding every item ciphertext to its vault, ID, revision, and version.
pub fn item_aad(vault_id: &str, item_id: &str, revision: u64, crypto_version: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + vault_id.len() + item_id.len());
    out.extend_from_slice(b"veyl:v1:item");
    push_lp(&mut out, vault_id.as_bytes());
    push_lp(&mut out, item_id.as_bytes());
    out.extend_from_slice(&revision.to_be_bytes());
    out.extend_from_slice(&crypto_version.to_be_bytes());
    out
}

/// Length-prefixed AAD binding every detached encrypted file blob to its vault, blob ID, and crypto version.
pub fn blob_aad(vault_id: &str, blob_id: &str, crypto_version: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + vault_id.len() + blob_id.len());
    out.extend_from_slice(b"veyl:v1:blob");
    push_lp(&mut out, vault_id.as_bytes());
    push_lp(&mut out, blob_id.as_bytes());
    out.extend_from_slice(&crypto_version.to_be_bytes());
    out
}

/// Length-prefixed AAD binding the encrypted AccountKeyset to account ID, keyset version, KDF params, and email.
pub fn keyset_aad(
    account_id: &str,
    keyset_version: u32,
    kdf_params: &KdfParams,
    email_norm: &str,
) -> Vec<u8> {
    let kdf_bytes = kdf_params.canonical_bytes();
    let email_lower = email_norm.trim().to_ascii_lowercase();
    let mut out = Vec::with_capacity(32 + account_id.len() + kdf_bytes.len() + email_lower.len());
    out.extend_from_slice(b"veyl:v1:keyset");
    push_lp(&mut out, account_id.as_bytes());
    out.extend_from_slice(&keyset_version.to_be_bytes());
    push_lp(&mut out, &kdf_bytes);
    push_lp(&mut out, email_lower.as_bytes());
    out
}

/// Length-prefixed AAD binding the recovery-wrapped AccountKeyset to account ID, recovery version, and email.
pub fn recovery_keyset_aad(account_id: &str, recovery_version: u32, email_norm: &str) -> Vec<u8> {
    let email_lower = email_norm.trim().to_ascii_lowercase();
    let mut out = Vec::with_capacity(32 + account_id.len() + email_lower.len());
    out.extend_from_slice(b"veyl:v1:recovery-keyset");
    push_lp(&mut out, account_id.as_bytes());
    out.extend_from_slice(&recovery_version.to_be_bytes());
    push_lp(&mut out, email_lower.as_bytes());
    out
}

fn push_lp(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}
