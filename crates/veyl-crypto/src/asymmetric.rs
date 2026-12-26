use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    decrypt_aead, encrypt_aead, hkdf_sha256_32, keyset_aad, CryptoError, EncryptedEnvelope,
    KdfParams, SecretBytes32,
};

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AccountKeyset {
    pub keyset_version: u32,
    pub master_vault_key: SecretBytes32,
    pub account_sign_sk: SecretBytes32,
    pub account_enc_sk: SecretBytes32,
}

impl std::fmt::Debug for AccountKeyset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountKeyset")
            .field("keyset_version", &self.keyset_version)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl AccountKeyset {
    pub fn generate() -> Self {
        Self {
            keyset_version: 1,
            master_vault_key: SecretBytes32::random(),
            account_sign_sk: SecretBytes32::random(),
            account_enc_sk: SecretBytes32::random(),
        }
    }

    pub fn account_sign_pk(&self) -> [u8; 32] {
        ed25519_public_from_seed(&self.account_sign_sk)
    }

    pub fn account_enc_pk(&self) -> [u8; 32] {
        x25519_public_from_secret(&self.account_enc_sk)
    }
}

pub fn ed25519_public_from_seed(seed: &SecretBytes32) -> [u8; 32] {
    SigningKey::from_bytes(&seed.0).verifying_key().to_bytes()
}

pub fn x25519_public_from_secret(sk: &SecretBytes32) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(sk.0)).to_bytes()
}

pub fn sign_ed25519(seed: &SecretBytes32, message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(&seed.0).sign(message).to_bytes()
}

pub fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let sig_arr: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn wrap_keyset(
    auk: &SecretBytes32,
    keyset: &AccountKeyset,
    account_id: &str,
    kdf_params: &KdfParams,
    email_norm: &str,
) -> Result<EncryptedEnvelope, CryptoError> {
    let pt = Zeroizing::new(
        serde_json::to_vec(keyset).map_err(|_| CryptoError::SerializationFailed)?,
    );
    let aad = keyset_aad(account_id, keyset.keyset_version, kdf_params, email_norm);
    encrypt_aead(auk, &pt, &aad)
}

pub fn unwrap_keyset(
    auk: &SecretBytes32,
    envelope: &EncryptedEnvelope,
    account_id: &str,
    keyset_version: u32,
    kdf_params: &KdfParams,
    email_norm: &str,
) -> Result<AccountKeyset, CryptoError> {
    let aad = keyset_aad(account_id, keyset_version, kdf_params, email_norm);
    let pt = decrypt_aead(auk, envelope, &aad)?;
    serde_json::from_slice(&pt).map_err(|_| CryptoError::SerializationFailed)
}

/// Sealed ephemeral X25519 box: `eph_pk (32B) || nonce (24B) || ciphertext`.
pub fn seal_for_recipient(
    recipient_enc_pk: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let eph = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let eph_pk = PublicKey::from(&eph).to_bytes();
    let recipient_pk = PublicKey::from(*recipient_enc_pk);
    let shared = eph.diffie_hellman(&recipient_pk);

    let box_key = hkdf_sha256_32(shared.as_bytes(), &eph_pk, b"veyl:v1:box")?;
    let env = encrypt_aead(&box_key, plaintext, aad)?;

    let mut out = Vec::with_capacity(32 + 24 + env.ciphertext.len());
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(&env.nonce);
    out.extend_from_slice(&env.ciphertext);
    Ok(out)
}

pub fn open_from_sender(
    recipient_enc_sk: &SecretBytes32,
    sealed: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() < 32 + 24 + 16 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let eph_pk_bytes: [u8; 32] = sealed[..32]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let nonce: [u8; 24] = sealed[32..56]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let ciphertext = sealed[56..].to_vec();

    let static_sk = StaticSecret::from(recipient_enc_sk.0);
    let shared = static_sk.diffie_hellman(&PublicKey::from(eph_pk_bytes));
    let box_key = hkdf_sha256_32(shared.as_bytes(), &eph_pk_bytes, b"veyl:v1:box")?;

    let env = EncryptedEnvelope {
        crypto_version: 1,
        nonce,
        ciphertext,
    };
    decrypt_aead(&box_key, &env, aad)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCert {
    pub device_id: String,
    pub sign_public_key: [u8; 32],
    pub enc_public_key: [u8; 32],
    pub created_at: i64,
    pub account_signature: Vec<u8>,
}

fn device_cert_payload(
    device_id: &str,
    sign_pk: &[u8; 32],
    enc_pk: &[u8; 32],
    created_at: i64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(16 + device_id.len() + 64 + 8);
    msg.extend_from_slice(b"veyl:v1:device");
    msg.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(sign_pk);
    msg.extend_from_slice(enc_pk);
    msg.extend_from_slice(&created_at.to_be_bytes());
    msg
}

pub fn sign_device_cert(
    account_sign_sk: &SecretBytes32,
    device_id: &str,
    sign_pk: &[u8; 32],
    enc_pk: &[u8; 32],
    created_at: i64,
) -> DeviceCert {
    let payload = device_cert_payload(device_id, sign_pk, enc_pk, created_at);
    let sig = sign_ed25519(account_sign_sk, &payload);
    DeviceCert {
        device_id: device_id.to_string(),
        sign_public_key: *sign_pk,
        enc_public_key: *enc_pk,
        created_at,
        account_signature: sig.to_vec(),
    }
}

pub fn verify_device_cert(account_sign_pk: &[u8; 32], cert: &DeviceCert) -> Result<(), CryptoError> {
    let payload = device_cert_payload(
        &cert.device_id,
        &cert.sign_public_key,
        &cert.enc_public_key,
        cert.created_at,
    );
    verify_ed25519(account_sign_pk, &payload, &cert.account_signature)
}

/// Encrypts a share drop payload using a fresh 256-bit key returned as base64url `#fragment`.
pub fn seal_share_drop(plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, String), CryptoError> {
    let drop_key = SecretBytes32::random();
    let env = encrypt_aead(&drop_key, plaintext, aad)?;
    let encoded_env = serde_json::to_vec(&env).map_err(|_| CryptoError::SerializationFailed)?;
    let fragment = URL_SAFE_NO_PAD.encode(drop_key.0);
    Ok((encoded_env, fragment))
}

pub fn open_share_drop(
    sealed_json: &[u8],
    fragment_key_b64u: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let raw_key = URL_SAFE_NO_PAD
        .decode(fragment_key_b64u.trim())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let drop_key = SecretBytes32::from_slice(&raw_key)?;
    let env: EncryptedEnvelope =
        serde_json::from_slice(sealed_json).map_err(|_| CryptoError::SerializationFailed)?;
    decrypt_aead(&drop_key, &env, aad)
}

/// Derives a deterministic 6-digit anti-MITM verification code (`XXX-XXX`) bound to
/// `(challenge_id, ephemeral_pk)` so desktop and phone independently verify the same ephemeral key.
pub fn compute_remote_unlock_code(challenge_id: &str, ephemeral_pk: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"veyl:v1:remote-unlock-code:");
    h.update(challenge_id.as_bytes());
    h.update(b":");
    h.update(ephemeral_pk);
    let digest = h.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

/// Derives a privacy-preserving 16-hex-char one-way account fingerprint for LAN discovery
/// so devices on the same Wi-Fi can recognize same-account peers without broadcasting raw emails.
pub fn compute_lan_account_tag(account_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"veyl:v1:lan-acct:");
    h.update(account_id.trim().as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Masks an email address for human-readable multi-account disambiguation on LAN (e.g. `ch***@gmail.com`).
pub fn mask_email_hint(email: &str) -> String {
    let clean = email.trim();
    let Some((local, domain)) = clean.split_once('@') else {
        return "***".to_string();
    };
    let chars: Vec<char> = local.chars().collect();
    let prefix: String = match chars.len() {
        0 => String::new(),
        1 => chars[0].to_string(),
        _ => chars[..2].iter().collect(),
    };
    format!("{prefix}***@{domain}")
}

/// Canonical AAD for LAN remote unlock E2EE envelopes.
pub fn remote_unlock_aad(
    challenge_id: &str,
    account_id: &str,
    keyset_version: u32,
    verification_code: &str,
) -> Vec<u8> {
    format!(
        "veyl:v1:remote-unlock:{challenge_id}:{account_id}:{keyset_version}:{verification_code}"
    )
    .into_bytes()
}

/// Encrypts a biometric unlock bundle (`auk_b64`, `server_auth_key_b64`, `keyset_version`, `challenge_id`)
/// to the desktop's one-time X25519 public key. Returns `(sealed_b64, verification_code)`.
pub fn seal_remote_unlock_bundle(
    challenge_id: &str,
    account_id: &str,
    keyset_version: u32,
    ephemeral_pk_b64: &str,
    auk_b64: &str,
    server_auth_key_b64: &str,
) -> Result<(String, String), CryptoError> {
    let pk_vec = STANDARD
        .decode(ephemeral_pk_b64.trim())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let pk: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let code = compute_remote_unlock_code(challenge_id, &pk);
    let aad = remote_unlock_aad(challenge_id, account_id, keyset_version, &code);
    let payload = serde_json::json!({
        "auk_b64": auk_b64,
        "server_auth_key_b64": server_auth_key_b64,
        "keyset_version": keyset_version,
        "challenge_id": challenge_id,
    });
    let pt = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|_| CryptoError::SerializationFailed)?,
    );
    let sealed = seal_for_recipient(&pk, &pt, &aad)?;
    Ok((STANDARD.encode(sealed), code))
}

/// Decrypts a LAN remote unlock approval envelope using the desktop's one-time X25519 private key.
pub fn open_remote_unlock_bundle(
    ephemeral_sk: &SecretBytes32,
    challenge_id: &str,
    account_id: &str,
    keyset_version: u32,
    verification_code: &str,
    sealed_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let sealed = STANDARD
        .decode(sealed_b64.trim())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let aad = remote_unlock_aad(challenge_id, account_id, keyset_version, verification_code);
    open_from_sender(ephemeral_sk, &sealed, &aad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{derive_account_keys, item_aad};

    #[test]
    fn sec01_kdf_kat_and_auk_server_auth_isolation() {
        let salt = [0x11u8; 32];
        let params = KdfParams::default();

        let keys_a = derive_account_keys("CorrectHorse!", "Chenzi@Veyl.sh", &salt, &params, None)
            .expect("KDF derivation succeeds");
        let keys_b = derive_account_keys("CorrectHorse!", "chenzi@veyl.sh ", &salt, &params, None)
            .expect("email normalization deterministic");

        assert_eq!(keys_a.auk.0, keys_b.auk.0);
        assert_eq!(keys_a.server_auth_key.0, keys_b.server_auth_key.0);
        assert_ne!(
            keys_a.auk.0, keys_a.server_auth_key.0,
            "AUK and ServerAuthKey must be domain-separated"
        );

        let keys_c =
            derive_account_keys("WrongHorse!", "chenzi@veyl.sh", &salt, &params, None)
                .unwrap();
        assert_ne!(keys_a.auk.0, keys_c.auk.0);
    }

    #[test]
    fn sec01_aad_item_swap_and_rollback_rejected() {
        let vk = SecretBytes32::random();
        let aad_a5 = item_aad("vault-1", "item-A", 5, 1);
        let env = encrypt_aead(&vk, b"{\"secret\":\"sk_live_abc\"}", &aad_a5).unwrap();

        // Item swap (item-B) fails
        let aad_b5 = item_aad("vault-1", "item-B", 5, 1);
        assert_eq!(
            decrypt_aead(&vk, &env, &aad_b5),
            Err(CryptoError::AuthenticationFailed)
        );

        // Rollback replay (revision 4) fails
        let aad_a4 = item_aad("vault-1", "item-A", 4, 1);
        assert_eq!(
            decrypt_aead(&vk, &env, &aad_a4),
            Err(CryptoError::AuthenticationFailed)
        );

        // Valid AAD decrypts
        let pt = decrypt_aead(&vk, &env, &aad_a5).unwrap();
        assert_eq!(&*pt, b"{\"secret\":\"sk_live_abc\"}");
    }

    #[test]
    fn sec06_kdf_downgrade_and_ghost_device_rejected() {
        let salt = [0x99u8; 32];

        // Weak KDF parameters rejected against floor
        let weak_params = KdfParams {
            alg: "argon2id-v19".into(),
            mem_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        assert_eq!(
            derive_account_keys("pw", "a@b.c", &salt, &weak_params, None).unwrap_err(),
            CryptoError::KdfDowngradeRejected
        );

        // Downgrade below pinned parameters rejected
        let pinned = KdfParams {
            alg: "argon2id-v19".into(),
            mem_kib: 131_072,
            iterations: 4,
            parallelism: 4,
        };
        assert_eq!(
            derive_account_keys("pw", "a@b.c", &salt, &KdfParams::default(), Some(&pinned))
                .unwrap_err(),
            CryptoError::KdfDowngradeRejected
        );

        // Tampering KDF params in AccountKeyset AAD fails unwrap
        let auk = SecretBytes32::random();
        let ks = AccountKeyset::generate();
        let good_params = KdfParams::default();
        let wrapped = wrap_keyset(&auk, &ks, "acc-1", &good_params, "a@b.c").unwrap();
        let mut tampered_params = good_params.clone();
        tampered_params.iterations = 4;
        assert!(unwrap_keyset(&auk, &wrapped, "acc-1", 1, &tampered_params, "a@b.c").is_err());

        // Ghost device without valid AccountSignKey signature rejected
        let dev_sign_sk = SecretBytes32::random();
        let dev_enc_sk = SecretBytes32::random();
        let mut cert = sign_device_cert(
            &ks.account_sign_sk,
            "dev-1",
            &ed25519_public_from_seed(&dev_sign_sk),
            &x25519_public_from_secret(&dev_enc_sk),
            1797000000,
        );
        verify_device_cert(&ks.account_sign_pk(), &cert).expect("valid device cert");

        // Wrong signer or tampered enc key fails
        cert.enc_public_key[0] ^= 0xFF;
        assert_eq!(
            verify_device_cert(&ks.account_sign_pk(), &cert),
            Err(CryptoError::InvalidSignature)
        );
        let attacker_sk = SecretBytes32::random();
        let ghost_cert = sign_device_cert(
            &attacker_sk,
            "ghost-1",
            &ed25519_public_from_seed(&dev_sign_sk),
            &x25519_public_from_secret(&dev_enc_sk),
            1797000000,
        );
        assert_eq!(
            verify_device_cert(&ks.account_sign_pk(), &ghost_cert),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn share_drop_and_x25519_box_roundtrip() {
        let recipient_sk = SecretBytes32::random();
        let recipient_pk = x25519_public_from_secret(&recipient_sk);
        let sealed = seal_for_recipient(&recipient_pk, b"vault-key-32-bytes", b"share-aad").unwrap();
        let opened = open_from_sender(&recipient_sk, &sealed, b"share-aad").unwrap();
        assert_eq!(&*opened, b"vault-key-32-bytes");
        assert!(open_from_sender(&recipient_sk, &sealed, b"wrong-aad").is_err());

        let (drop_bytes, fragment) = seal_share_drop(b"{\"env\":\"dev\"}", b"drop-aad").unwrap();
        let decrypted = open_share_drop(&drop_bytes, &fragment, b"drop-aad").unwrap();
        assert_eq!(&*decrypted, b"{\"env\":\"dev\"}");
        let wrong_fragment = URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert!(open_share_drop(&drop_bytes, &wrong_fragment, b"drop-aad").is_err());
    }
}
