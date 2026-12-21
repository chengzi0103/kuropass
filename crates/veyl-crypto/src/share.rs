use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    decrypt_aead, encrypt_aead, hkdf_sha256_32, CryptoError, EncryptedEnvelope, SecretBytes32,
};

pub const SHARE_KEY_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const SHARE_KDF_MEM_KIB: u32 = 65_536;
pub const SHARE_KDF_ITERATIONS: u32 = 3;
pub const SHARE_KDF_PARALLELISM: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareKdfParams {
    pub alg: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for ShareKdfParams {
    fn default() -> Self {
        Self {
            alg: "argon2id-v19".to_string(),
            mem_kib: SHARE_KDF_MEM_KIB,
            iterations: SHARE_KDF_ITERATIONS,
            parallelism: SHARE_KDF_PARALLELISM,
        }
    }
}

impl ShareKdfParams {
    pub fn validate_floor(&self) -> Result<(), CryptoError> {
        if self.alg != "argon2id-v19"
            || !(SHARE_KDF_MEM_KIB..=262_144).contains(&self.mem_kib)
            || !(SHARE_KDF_ITERATIONS..=10).contains(&self.iterations)
            || !(SHARE_KDF_PARALLELISM..=8).contains(&self.parallelism)
        {
            return Err(CryptoError::KdfDowngradeRejected);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedShareDropEnvelope {
    pub crypto_version: u16,
    pub kdf: ShareKdfParams,
    pub kdf_salt: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Generates an easy-to-read share extraction key (`KP-XXXX-XXXX`).
pub fn generate_share_key() -> String {
    let mut rng = rand::rngs::OsRng;
    let mut out = String::with_capacity(12);
    out.push_str("KP-");
    for i in 0..8 {
        if i == 4 {
            out.push('-');
        }
        let idx = rng.gen_range(0..SHARE_KEY_ALPHABET.len());
        out.push(SHARE_KEY_ALPHABET[idx] as char);
    }
    out
}

/// Validates and normalizes a share extraction key:
/// - Trims surrounding whitespace and requires at least 4 Unicode scalar values.
/// - Uppercases standard `KP-XXXX-XXXX` keys case-insensitively while preserving case for custom passphrases.
pub fn normalize_share_key(raw: &str) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() < 4 {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    let b = trimmed.as_bytes();
    let is_standard_kp = b.len() == 12
        && b[0].eq_ignore_ascii_case(&b'k')
        && b[1].eq_ignore_ascii_case(&b'p')
        && b[2] == b'-'
        && b[7] == b'-'
        && b[3..7].iter().all(|c| c.is_ascii_alphanumeric())
        && b[8..12].iter().all(|c| c.is_ascii_alphanumeric());
    if is_standard_kp {
        Ok(Zeroizing::new(trimmed.to_ascii_uppercase()))
    } else {
        Ok(Zeroizing::new(trimmed.to_string()))
    }
}

pub fn derive_share_pass_hash(
    share_key: &str,
    kdf_salt: &[u8; 32],
    kdf: &ShareKdfParams,
) -> Result<SecretBytes32, CryptoError> {
    kdf.validate_floor()?;
    let norm = normalize_share_key(share_key)?;
    let params = Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(norm.as_bytes(), kdf_salt, &mut out)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(SecretBytes32(out))
}

fn share_drop_v2_aad(aad_v2_prefix: &[u8], kdf_salt: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(aad_v2_prefix.len() + 1 + 32);
    aad.extend_from_slice(aad_v2_prefix);
    aad.push(b'|');
    aad.extend_from_slice(kdf_salt);
    aad
}

/// Encrypts a share drop payload using both a random 256-bit `#fragment` key AND a user-facing `share_key`.
pub fn seal_share_drop_with_key(
    plaintext: &[u8],
    share_key: &str,
    aad_v2_prefix: &[u8],
) -> Result<(Vec<u8>, String), CryptoError> {
    let drop_key = SecretBytes32::random();
    let kdf_salt = SecretBytes32::random().0;
    let kdf = ShareKdfParams::default();
    let pass_hash = derive_share_pass_hash(share_key, &kdf_salt, &kdf)?;

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(&drop_key.0);
    ikm[32..].copy_from_slice(&pass_hash.0);
    let aead_key = hkdf_sha256_32(&*ikm, &kdf_salt, b"veyl:v2:share-drop")?;

    let aad = share_drop_v2_aad(aad_v2_prefix, &kdf_salt);
    let enc = encrypt_aead(&aead_key, plaintext, &aad)?;
    let env = ProtectedShareDropEnvelope {
        crypto_version: 2,
        kdf,
        kdf_salt,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
    };
    let encoded = serde_json::to_vec(&env).map_err(|_| CryptoError::SerializationFailed)?;
    let fragment = URL_SAFE_NO_PAD.encode(drop_key.0);
    Ok((encoded, fragment))
}

/// Reads `crypto_version` (`1` or `2`) from a serialized share drop envelope without decrypting.
pub fn inspect_share_drop_version(sealed_json: &[u8]) -> Result<u16, CryptoError> {
    let val: serde_json::Value =
        serde_json::from_slice(sealed_json).map_err(|_| CryptoError::SerializationFailed)?;
    match val.get("crypto_version").and_then(|v| v.as_u64()) {
        Some(1) => Ok(1),
        Some(2) => Ok(2),
        _ => Err(CryptoError::InvalidKeyMaterial),
    }
}

/// Decrypts either a v1 (`open_share_drop`) or v2 (`ProtectedShareDropEnvelope` + `share_key`) share drop.
pub fn open_share_drop_with_key(
    sealed_json: &[u8],
    fragment_key_b64u: &str,
    share_key: Option<&str>,
    aad_v1: &[u8],
    aad_v2_prefix: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let ver = inspect_share_drop_version(sealed_json)?;
    if ver == 1 {
        return crate::open_share_drop(sealed_json, fragment_key_b64u, aad_v1);
    }

    let key_str = share_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(CryptoError::InvalidKeyMaterial)?;
    let env: ProtectedShareDropEnvelope =
        serde_json::from_slice(sealed_json).map_err(|_| CryptoError::SerializationFailed)?;
    if env.crypto_version != 2 {
        return Err(CryptoError::AuthenticationFailed);
    }
    env.kdf.validate_floor()?;

    let raw_key = URL_SAFE_NO_PAD
        .decode(fragment_key_b64u.trim())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let drop_key = SecretBytes32::from_slice(&raw_key)?;

    let pass_hash = derive_share_pass_hash(key_str, &env.kdf_salt, &env.kdf)?;
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(&drop_key.0);
    ikm[32..].copy_from_slice(&pass_hash.0);
    let aead_key = hkdf_sha256_32(&*ikm, &env.kdf_salt, b"veyl:v2:share-drop")?;

    let aad = share_drop_v2_aad(aad_v2_prefix, &env.kdf_salt);
    decrypt_aead(
        &aead_key,
        &EncryptedEnvelope {
            crypto_version: 1,
            nonce: env.nonce,
            ciphertext: env.ciphertext.clone(),
        },
        &aad,
    )
}

fn direct_inner_aad(aad_context: &[u8], kdf_salt: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + aad_context.len() + 1 + 32);
    aad.extend_from_slice(b"veyl:v2:direct-inner|");
    aad.extend_from_slice(aad_context);
    aad.push(b'|');
    aad.extend_from_slice(kdf_salt);
    aad
}

/// Encrypts an inner share payload with `share_key` for direct E2EE sharing.
pub fn seal_passcode_layer(
    plaintext: &[u8],
    share_key: &str,
    aad_context: &[u8],
) -> Result<ProtectedShareDropEnvelope, CryptoError> {
    let kdf = ShareKdfParams::default();
    let kdf_salt = SecretBytes32::random().0;
    let pass_hash = derive_share_pass_hash(share_key, &kdf_salt, &kdf)?;
    let aead_key = hkdf_sha256_32(&pass_hash.0, &kdf_salt, b"veyl:v2:direct-share-passkey")?;
    let aad = direct_inner_aad(aad_context, &kdf_salt);
    let enc = encrypt_aead(&aead_key, plaintext, &aad)?;
    Ok(ProtectedShareDropEnvelope {
        crypto_version: 2,
        kdf,
        kdf_salt,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
    })
}

/// Decrypts an inner direct-share payload protected with `share_key`.
pub fn open_passcode_layer(
    env: &ProtectedShareDropEnvelope,
    share_key: &str,
    aad_context: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if env.crypto_version != 2 {
        return Err(CryptoError::AuthenticationFailed);
    }
    env.kdf.validate_floor()?;
    let pass_hash = derive_share_pass_hash(share_key, &env.kdf_salt, &env.kdf)?;
    let aead_key = hkdf_sha256_32(&pass_hash.0, &env.kdf_salt, b"veyl:v2:direct-share-passkey")?;
    let aad = direct_inner_aad(aad_context, &env.kdf_salt);
    decrypt_aead(
        &aead_key,
        &EncryptedEnvelope {
            crypto_version: 1,
            nonce: env.nonce,
            ciphertext: env.ciphertext.clone(),
        },
        &aad,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal_share_drop;

    #[test]
    fn share_key_generation_and_normalization_rules() {
        let k = generate_share_key();
        assert_eq!(k.len(), 12);
        assert!(k.starts_with("KP-"));
        assert_eq!(k.as_bytes()[7], b'-');
        for ch in k[3..7].bytes().chain(k[8..12].bytes()) {
            assert!(SHARE_KEY_ALPHABET.contains(&ch));
        }

        // Standard KP-XXXX-XXXX uppercases case-insensitively and trims
        assert_eq!(&*normalize_share_key("  kp-ab34-cd56  ").unwrap(), "KP-AB34-CD56");
        // Custom passphrases preserve exact case
        assert_eq!(&*normalize_share_key(" MyCustomKey ").unwrap(), "MyCustomKey");
        // Under 4 chars rejected
        assert_eq!(normalize_share_key("  abc "), Err(CryptoError::InvalidKeyMaterial));
        assert_eq!(normalize_share_key("四字口令").unwrap().as_str(), "四字口令");
        assert_eq!(normalize_share_key("三字口"), Err(CryptoError::InvalidKeyMaterial));
    }

    #[test]
    fn share_drop_v2_roundtrip_tamper_kdf_downgrade_and_v1_compat() {
        let key = generate_share_key();
        let (sealed, frag) =
            seal_share_drop_with_key(b"{\"secret\":\"sk_test_123\"}", &key, b"veyl:v2:veylshare")
                .unwrap();
        assert_eq!(inspect_share_drop_version(&sealed).unwrap(), 2);

        // Exact key & lowercase standard key both open
        let pt = open_share_drop_with_key(
            &sealed,
            &frag,
            Some(&key.to_ascii_lowercase()),
            b"veyl:v1:veylshare",
            b"veyl:v2:veylshare",
        )
        .unwrap();
        assert_eq!(&*pt, b"{\"secret\":\"sk_test_123\"}");

        // Missing or wrong share key fails
        assert_eq!(
            open_share_drop_with_key(
                &sealed,
                &frag,
                None,
                b"veyl:v1:veylshare",
                b"veyl:v2:veylshare",
            ),
            Err(CryptoError::InvalidKeyMaterial)
        );
        assert_eq!(
            open_share_drop_with_key(
                &sealed,
                &frag,
                Some("KP-9999-ZZZZ"),
                b"veyl:v1:veylshare",
                b"veyl:v2:veylshare",
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong fragment key fails
        let bad_frag = URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert_eq!(
            open_share_drop_with_key(
                &sealed,
                &bad_frag,
                Some(&key),
                b"veyl:v1:veylshare",
                b"veyl:v2:veylshare",
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // Tampered kdf_salt rejected
        let mut tampered: ProtectedShareDropEnvelope = serde_json::from_slice(&sealed).unwrap();
        tampered.kdf_salt[0] ^= 0xFF;
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert_eq!(
            open_share_drop_with_key(
                &tampered_bytes,
                &frag,
                Some(&key),
                b"veyl:v1:veylshare",
                b"veyl:v2:veylshare",
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // KDF downgrade & DoS bounds rejected
        let mut downgraded: ProtectedShareDropEnvelope = serde_json::from_slice(&sealed).unwrap();
        downgraded.kdf.mem_kib = 1024;
        assert_eq!(
            open_share_drop_with_key(
                &serde_json::to_vec(&downgraded).unwrap(),
                &frag,
                Some(&key),
                b"veyl:v1:veylshare",
                b"veyl:v2:veylshare",
            ),
            Err(CryptoError::KdfDowngradeRejected)
        );

        let mut dos_kdf: ProtectedShareDropEnvelope = serde_json::from_slice(&sealed).unwrap();
        dos_kdf.kdf.iterations = 99;
        assert_eq!(
            open_share_drop_with_key(
                &serde_json::to_vec(&dos_kdf).unwrap(),
                &frag,
                Some(&key),
                b"veyl:v1:veylshare",
                b"veyl:v2:veylshare",
            ),
            Err(CryptoError::KdfDowngradeRejected)
        );

        // v1 envelope remains compatible without share_key
        let (v1_sealed, v1_frag) =
            seal_share_drop(b"{\"legacy\":true}", b"veyl:v1:veylshare").unwrap();
        assert_eq!(inspect_share_drop_version(&v1_sealed).unwrap(), 1);
        let v1_pt = open_share_drop_with_key(
            &v1_sealed,
            &v1_frag,
            None,
            b"veyl:v1:veylshare",
            b"veyl:v2:veylshare",
        )
        .unwrap();
        assert_eq!(&*v1_pt, b"{\"legacy\":true}");
    }

    #[test]
    fn passcode_layer_roundtrip_and_context_binding() {
        let env = seal_passcode_layer(b"direct-secret-payload", "CustomPass!2026", b"aad-ctx-1")
            .unwrap();
        let pt = open_passcode_layer(&env, "CustomPass!2026", b"aad-ctx-1").unwrap();
        assert_eq!(&*pt, b"direct-secret-payload");

        // Custom key is case-sensitive
        assert_eq!(
            open_passcode_layer(&env, "custompass!2026", b"aad-ctx-1"),
            Err(CryptoError::AuthenticationFailed)
        );
        // Context mismatch fails
        assert_eq!(
            open_passcode_layer(&env, "CustomPass!2026", b"aad-ctx-2"),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
