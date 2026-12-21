# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities in cryptography, local proxy isolation, Chrome Native Messaging, sync relay authentication, or billing webhooks.

Report suspected security vulnerabilities privately via:
- Email: **security@kuropass.com**

Include:
1. Affected crate, client, or endpoint and commit/tag version.
2. Clear reproduction steps or proof-of-concept.
3. Expected vs. observed impact (e.g., plaintext exposure, host-allowlist bypass, signature verification bypass).

We aim to acknowledge reports within **48 hours** and coordinate remediation before public disclosure.

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Security fixes & updates |
| `< 1.0.0` | Unsupported pre-release |

---

## Security Architecture & Verification

- **Zero-Plaintext Local Storage**: Vault items are encrypted locally in SQLite using `XChaCha20-Poly1305` with keys derived from your master password via `Argon2id`.
- **Tamper-Evident Audit Log**: Every CLI/proxy/vault operation appends to a SHA-256 hash chain verified via `kuropass audit-verify`.
- **Binary & Self-Update Integrity**: Official releases publish `checksums.txt` and `latest.json`. Both `kuropass update` and release verification refuse artifacts whose SHA-256 does not match the manifest before extracting or atomically swapping binaries.
- **Zero-Knowledge Sync Relay (`kuropass-relay`)**: Stores opaque client-encrypted ciphertexts and Argon2id auth verifiers only; self-hosters can verify open-source build isolation via `deploy/Dockerfile.relay`.
