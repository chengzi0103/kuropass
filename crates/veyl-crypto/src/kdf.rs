use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, SecretBytes32};

pub const MIN_ARGON2_MEM_KIB: u32 = 65_536;
pub const MIN_ARGON2_ITERATIONS: u32 = 3;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const KDF_ALG_V1: &str = "argon2id-v19";
pub const KDF_ALG_PASSWORD_ONLY_V1: &str = "argon2id-v19-pw";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub alg: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            alg: KDF_ALG_V1.to_string(),
            mem_kib: MIN_ARGON2_MEM_KIB,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: 4,
        }
    }
}

impl KdfParams {
    pub fn validate_floor(&self, pinned: Option<&KdfParams>) -> Result<(), CryptoError> {
        let valid_alg = self.alg == KDF_ALG_V1 || self.alg == KDF_ALG_PASSWORD_ONLY_V1;
        if !valid_alg
            || self.mem_kib < MIN_ARGON2_MEM_KIB
            || self.iterations < MIN_ARGON2_ITERATIONS
            || self.parallelism < MIN_ARGON2_PARALLELISM
        {
            return Err(CryptoError::KdfDowngradeRejected);
        }
        if let Some(pin) = pinned {
            if self.mem_kib < pin.mem_kib
                || self.iterations < pin.iterations
                || self.parallelism < pin.parallelism
            {
                return Err(CryptoError::KdfDowngradeRejected);
            }
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        if self.alg == KDF_ALG_PASSWORD_ONLY_V1 {
            format!(
                "{}|{}|{}|{}",
                self.alg, self.mem_kib, self.iterations, self.parallelism
            )
            .into_bytes()
        } else {
            format!(
                "{}|{}|{}|{}|mp",
                self.alg, self.mem_kib, self.iterations, self.parallelism
            )
            .into_bytes()
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedAccountKeys {
    pub auk: SecretBytes32,
    pub server_auth_key: SecretBytes32,
}

impl std::fmt::Debug for DerivedAccountKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedAccountKeys([REDACTED])")
    }
}

pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretBytes32, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::KdfFailed("hkdf expand failed".into()))?;
    Ok(SecretBytes32(okm))
}

/// Derives `AUK` and `ServerAuthKey` from the master password and normalized email.
pub fn derive_account_keys(
    master_password: &str,
    email_norm: &str,
    account_salt: &[u8; 32],
    params: &KdfParams,
    pinned: Option<&KdfParams>,
) -> Result<DerivedAccountKeys, CryptoError> {
    params.validate_floor(pinned)?;

    let normalized_email = email_norm.trim().to_ascii_lowercase();
    let mp_salt = hkdf_sha256_32(account_salt, normalized_email.as_bytes(), b"veyl:v1:mp-salt")?;

    let argon_params = Params::new(
        params.mem_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut mp_stretched = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(master_password.as_bytes(), &mp_salt.0, &mut *mp_stretched)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let (auk_info, auth_info): (&[u8], &[u8]) = if params.alg == KDF_ALG_PASSWORD_ONLY_V1 {
        (b"veyl:v2-pw:auk", b"veyl:v2-pw:server-auth")
    } else {
        (b"veyl:v1:auk-mp", b"veyl:v1:server-auth-mp")
    };
    let auk = hkdf_sha256_32(&*mp_stretched, account_salt, auk_info)?;
    let server_auth_key = hkdf_sha256_32(&*mp_stretched, account_salt, auth_info)?;

    Ok(DerivedAccountKeys {
        auk,
        server_auth_key,
    })
}

/// Hashes `ServerAuthKey` for relay verification (never stores plaintext `ServerAuthKey`).
pub fn hash_server_auth_key(server_auth_key: &SecretBytes32) -> Result<String, CryptoError> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let params = Params::new(MIN_ARGON2_MEM_KIB, 2, 1, Some(32))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2
        .hash_password(&server_auth_key.0, &salt)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(hash.to_string())
}

pub fn verify_server_auth_key(
    server_auth_key: &SecretBytes32,
    phc_hash: &str,
) -> Result<bool, CryptoError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(&server_auth_key.0, &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{unwrap_keyset, wrap_keyset, AccountKeyset};

    #[test]
    fn legacy_password_only_kdf_json_deserializes_and_preserves_canonical_aad() {
        let legacy_json = r#"{"alg":"argon2id-v19","mem_kib":65536,"iterations":3,"parallelism":4,"require_secret_key":false}"#;
        let parsed: KdfParams = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed, KdfParams::default());
        assert_eq!(parsed.canonical_bytes(), b"argon2id-v19|65536|3|4|mp");
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(!reserialized.contains("require_secret_key"));
    }

    #[test]
    fn password_only_kdf_derives_isolated_keys_and_binds_aad() {
        let salt = [0x33u8; 32];
        let mp_params = KdfParams::default();

        assert_eq!(mp_params.canonical_bytes(), b"argon2id-v19|65536|3|4|mp");

        let keys_a = derive_account_keys("MyStrong#Pass2026", "Chenzi@Test.dev", &salt, &mp_params, None)
            .expect("password-only derivation works");
        let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            to_hex(&keys_a.auk.0),
            "ce95a0bd1b255160d99d4f89a9cea4c4505e92b0d70c4510808f242ca018d94e"
        );
        assert_eq!(
            to_hex(&keys_a.server_auth_key.0),
            "1ed9a616a325747a1f4a30fddf0ee447c07ee96fc5bba2dc0576c8a46ed955a2"
        );
        let keys_b = derive_account_keys("MyStrong#Pass2026", "chenzi@test.dev ", &salt, &mp_params, None)
            .unwrap();
        assert_eq!(keys_a.auk.0, keys_b.auk.0);
        assert_eq!(keys_a.server_auth_key.0, keys_b.server_auth_key.0);
        assert_ne!(keys_a.auk.0, keys_a.server_auth_key.0);

        let keys_other_pw =
            derive_account_keys("Other#Pass2026", "chenzi@test.dev", &salt, &mp_params, None).unwrap();
        assert_ne!(keys_a.auk.0, keys_other_pw.auk.0);
        assert_ne!(keys_a.server_auth_key.0, keys_other_pw.server_auth_key.0);

        let ks = AccountKeyset::generate();
        let env = wrap_keyset(&keys_a.auk, &ks, "acct-mp", &mp_params, "chenzi@test.dev").unwrap();
        let mut altered = mp_params.clone();
        altered.iterations = 4;
        assert!(unwrap_keyset(&keys_a.auk, &env, "acct-mp", 1, &altered, "chenzi@test.dev").is_err());
        let unwrapped = unwrap_keyset(&keys_a.auk, &env, "acct-mp", 1, &mp_params, "chenzi@test.dev").unwrap();
        assert_eq!(unwrapped.master_vault_key.0, ks.master_vault_key.0);
    }

    #[test]
    fn legacy_v19_pw_kdf_derives_isolated_keys_and_binds_aad() {
        let salt = [0x33u8; 32];
        let legacy_json =
            r#"{"alg":"argon2id-v19-pw","mem_kib":65536,"iterations":3,"parallelism":4}"#;
        let legacy_params: KdfParams = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy_params.validate_floor(None).is_ok());
        assert_eq!(
            legacy_params.canonical_bytes(),
            b"argon2id-v19-pw|65536|3|4"
        );

        let keys_legacy = derive_account_keys(
            "MyStrong#Pass2026",
            "Chenzi@Test.dev",
            &salt,
            &legacy_params,
            None,
        )
        .expect("legacy password-only derivation works");
        let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            to_hex(&keys_legacy.auk.0),
            "accd984a14f2a672f881949a37e31e48adb982cba54e4dd0421709a5a79ba54d"
        );
        assert_eq!(
            to_hex(&keys_legacy.server_auth_key.0),
            "e6e53ab777929c566a20a4fb57a5b65f72061ea31659509955e7a7859cd89276"
        );
        let keys_legacy_norm = derive_account_keys(
            "MyStrong#Pass2026",
            "chenzi@test.dev ",
            &salt,
            &legacy_params,
            None,
        )
        .unwrap();
        assert_eq!(keys_legacy.auk.0, keys_legacy_norm.auk.0);
        assert_eq!(
            keys_legacy.server_auth_key.0,
            keys_legacy_norm.server_auth_key.0
        );
        assert_ne!(keys_legacy.auk.0, keys_legacy.server_auth_key.0);

        let keys_v1 = derive_account_keys(
            "MyStrong#Pass2026",
            "chenzi@test.dev",
            &salt,
            &KdfParams::default(),
            None,
        )
        .unwrap();
        assert_ne!(keys_legacy.auk.0, keys_v1.auk.0);
        assert_ne!(keys_legacy.server_auth_key.0, keys_v1.server_auth_key.0);

        let ks = AccountKeyset::generate();
        let env = wrap_keyset(
            &keys_legacy.auk,
            &ks,
            "acct-legacy-pw",
            &legacy_params,
            "chenzi@test.dev",
        )
        .unwrap();
        let mut altered = legacy_params.clone();
        altered.iterations = 4;
        assert!(unwrap_keyset(
            &keys_legacy.auk,
            &env,
            "acct-legacy-pw",
            1,
            &altered,
            "chenzi@test.dev"
        )
        .is_err());
        let unwrapped = unwrap_keyset(
            &keys_legacy.auk,
            &env,
            "acct-legacy-pw",
            1,
            &legacy_params,
            "chenzi@test.dev",
        )
        .unwrap();
        assert_eq!(unwrapped.master_vault_key.0, ks.master_vault_key.0);
    }

    #[test]
    fn kdf_validate_floor_rejects_unknown_alg_and_downgrades() {
        for bad_alg in ["argon2id-v18", "pbkdf2", "argon2id-v19-unknown", ""] {
            let p = KdfParams {
                alg: bad_alg.to_string(),
                mem_kib: MIN_ARGON2_MEM_KIB,
                iterations: MIN_ARGON2_ITERATIONS,
                parallelism: 4,
            };
            assert_eq!(
                p.validate_floor(None),
                Err(CryptoError::KdfDowngradeRejected)
            );
        }
        let low_mem = KdfParams {
            alg: KDF_ALG_PASSWORD_ONLY_V1.to_string(),
            mem_kib: MIN_ARGON2_MEM_KIB - 1,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: 4,
        };
        assert_eq!(
            low_mem.validate_floor(None),
            Err(CryptoError::KdfDowngradeRejected)
        );
        let low_iter = KdfParams {
            alg: KDF_ALG_PASSWORD_ONLY_V1.to_string(),
            mem_kib: MIN_ARGON2_MEM_KIB,
            iterations: MIN_ARGON2_ITERATIONS - 1,
            parallelism: 4,
        };
        assert_eq!(
            low_iter.validate_floor(None),
            Err(CryptoError::KdfDowngradeRejected)
        );
        let low_par = KdfParams {
            alg: KDF_ALG_PASSWORD_ONLY_V1.to_string(),
            mem_kib: MIN_ARGON2_MEM_KIB,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: 0,
        };
        assert_eq!(
            low_par.validate_floor(None),
            Err(CryptoError::KdfDowngradeRejected)
        );
        let pinned = KdfParams {
            alg: KDF_ALG_PASSWORD_ONLY_V1.to_string(),
            mem_kib: MIN_ARGON2_MEM_KIB,
            iterations: MIN_ARGON2_ITERATIONS + 1,
            parallelism: 4,
        };
        let downgraded = KdfParams {
            alg: KDF_ALG_PASSWORD_ONLY_V1.to_string(),
            mem_kib: MIN_ARGON2_MEM_KIB,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: 4,
        };
        assert_eq!(
            downgraded.validate_floor(Some(&pinned)),
            Err(CryptoError::KdfDowngradeRejected)
        );
    }
}
