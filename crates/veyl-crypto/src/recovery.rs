use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    decrypt_aead, encrypt_aead, hkdf_sha256_32, recovery_keyset_aad, AccountKeyset, CryptoError,
    EncryptedEnvelope, SecretBytes32,
};

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct RecoveryCode([u8; 16]);

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode([REDACTED])")
    }
}

impl RecoveryCode {
    /// Generates a fresh 128-bit offline recovery code using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Formats as `KPR1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX` (Crockford Base32 with 7-bit CRC).
    pub fn to_formatted_string(&self) -> String {
        let checksum = crc7(&self.0);
        let mut chars = Vec::with_capacity(27);

        let mut acc: u16 = 0;
        let mut bits: u8 = 0;

        for &byte in &self.0 {
            acc = (acc << 8) | u16::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = ((acc >> bits) & 0x1F) as usize;
                chars.push(CROCKFORD[idx] as char);
            }
        }
        acc = (acc << 7) | u16::from(checksum);
        bits += 7;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1F) as usize;
            chars.push(CROCKFORD[idx] as char);
        }

        let raw: String = chars.into_iter().collect();
        format!(
            "KPR1-{}-{}-{}-{}-{}",
            &raw[0..6],
            &raw[6..12],
            &raw[12..17],
            &raw[17..22],
            &raw[22..27]
        )
    }

    /// Parses and checksum-verifies `KPR1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`.
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let trimmed = input.trim();
        let rest = if let Some(s) = trimmed.strip_prefix("KPR1-") {
            s
        } else if let Some(s) = trimmed.strip_prefix("kpr1-") {
            s
        } else {
            return Err(CryptoError::InvalidRecoveryCode);
        };

        let mut vals = Vec::with_capacity(27);
        for ch in rest.chars() {
            if ch == '-' || ch == ' ' {
                continue;
            }
            let val = decode_crockford_char(ch)?;
            vals.push(val);
        }
        if vals.len() != 27 {
            return Err(CryptoError::InvalidRecoveryCode);
        }

        let mut bytes = [0u8; 16];
        let mut byte_idx = 0usize;
        let mut acc: u16 = 0;
        let mut bits: u8 = 0;

        for val in vals {
            acc = (acc << 5) | u16::from(val);
            bits += 5;
            if bits >= 8 && byte_idx < 16 {
                bits -= 8;
                bytes[byte_idx] = ((acc >> bits) & 0xFF) as u8;
                acc &= (1 << bits) - 1;
                byte_idx += 1;
            }
        }

        if byte_idx != 16 || bits != 7 {
            return Err(CryptoError::InvalidRecoveryCode);
        }
        let expected_crc = (acc & 0x7F) as u8;
        if crc7(&bytes) != expected_crc {
            return Err(CryptoError::InvalidRecoveryCode);
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryDerivedKeys {
    pub wrap_key: SecretBytes32,
    pub auth_key: SecretBytes32,
}

impl std::fmt::Debug for RecoveryDerivedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryDerivedKeys([REDACTED])")
    }
}

pub fn derive_recovery_keys(
    code: &RecoveryCode,
    recovery_salt: &[u8; 32],
) -> Result<RecoveryDerivedKeys, CryptoError> {
    let wrap_key = hkdf_sha256_32(code.as_bytes(), recovery_salt, b"veyl:v1:recovery-wrap")?;
    let auth_key = hkdf_sha256_32(code.as_bytes(), recovery_salt, b"veyl:v1:recovery-auth")?;
    Ok(RecoveryDerivedKeys { wrap_key, auth_key })
}

pub fn wrap_keyset_for_recovery(
    wrap_key: &SecretBytes32,
    keyset: &AccountKeyset,
    account_id: &str,
    recovery_version: u32,
    email_norm: &str,
) -> Result<EncryptedEnvelope, CryptoError> {
    let pt = zeroize::Zeroizing::new(
        serde_json::to_vec(keyset).map_err(|_| CryptoError::SerializationFailed)?,
    );
    let aad = recovery_keyset_aad(account_id, recovery_version, email_norm);
    encrypt_aead(wrap_key, &pt, &aad)
}

pub fn unwrap_keyset_from_recovery(
    wrap_key: &SecretBytes32,
    envelope: &EncryptedEnvelope,
    account_id: &str,
    recovery_version: u32,
    email_norm: &str,
) -> Result<AccountKeyset, CryptoError> {
    let aad = recovery_keyset_aad(account_id, recovery_version, email_norm);
    let pt = decrypt_aead(wrap_key, envelope, &aad)?;
    serde_json::from_slice(&pt).map_err(|_| CryptoError::SerializationFailed)
}

fn decode_crockford_char(ch: char) -> Result<u8, CryptoError> {
    let normalized = match ch.to_ascii_uppercase() {
        'I' | 'L' => '1',
        'O' => '0',
        c => c,
    };
    CROCKFORD
        .iter()
        .position(|&b| b as char == normalized)
        .map(|pos| pos as u8)
        .ok_or(CryptoError::InvalidRecoveryCode)
}

fn crc7(bytes: &[u8; 16]) -> u8 {
    let mut crc: u8 = 0x5A;
    for &b in b"KPR1".iter().chain(bytes.iter()) {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc & 0x7F
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_code_roundtrip_checksum_and_domain_separation() {
        let rc = RecoveryCode::generate();
        let formatted = rc.to_formatted_string();
        assert!(formatted.starts_with("KPR1-"));
        assert_eq!(formatted.len(), 4 + 1 + 27 + 4);

        assert_eq!(RecoveryCode::parse(&formatted).unwrap(), rc);
        assert_eq!(RecoveryCode::parse(&formatted.to_ascii_lowercase()).unwrap(), rc);

        // Crockford O -> 0 and I/L -> 1 tolerance (on payload after prefix)
        let swapped = format!(
            "KPR1-{}",
            formatted[5..].replace('0', "O").replace('1', "i")
        );
        assert_eq!(RecoveryCode::parse(&swapped).unwrap(), rc);

        // 1-char tamper fails CRC
        let mut chars: Vec<char> = formatted.chars().collect();
        let idx = chars.len() - 1;
        chars[idx] = if chars[idx] == '0' { '1' } else { '0' };
        let corrupted: String = chars.into_iter().collect();
        assert_eq!(
            RecoveryCode::parse(&corrupted),
            Err(CryptoError::InvalidRecoveryCode)
        );

        // Non-KPR1 strings are rejected
        assert_eq!(
            RecoveryCode::parse("VL1-000000-000000-00000-00000-00000"),
            Err(CryptoError::InvalidRecoveryCode)
        );
    }

    #[test]
    fn recovery_key_derivation_and_keyset_wrap_unwrap() {
        let rc = RecoveryCode::generate();
        let salt = [0x42u8; 32];
        let keys = derive_recovery_keys(&rc, &salt).unwrap();
        assert_ne!(keys.wrap_key.0, keys.auth_key.0);

        let ks = AccountKeyset::generate();
        let env =
            wrap_keyset_for_recovery(&keys.wrap_key, &ks, "acct-1", 1, "chenzi@test.dev").unwrap();

        let unwrapped = unwrap_keyset_from_recovery(
            &keys.wrap_key,
            &env,
            "acct-1",
            1,
            "CHENZI@Test.dev",
        )
        .unwrap();
        assert_eq!(unwrapped.master_vault_key.0, ks.master_vault_key.0);

        // Wrong version / email / recovery code must fail AAD/AEAD
        assert_eq!(
            unwrap_keyset_from_recovery(&keys.wrap_key, &env, "acct-1", 2, "chenzi@test.dev")
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        assert_eq!(
            unwrap_keyset_from_recovery(&keys.wrap_key, &env, "acct-1", 1, "other@test.dev")
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        let wrong_keys = derive_recovery_keys(&RecoveryCode::generate(), &salt).unwrap();
        assert_eq!(
            unwrap_keyset_from_recovery(&wrong_keys.wrap_key, &env, "acct-1", 1, "chenzi@test.dev")
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
}
