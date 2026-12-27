<div align="center">

# KuroPass

**Zero-plaintext password manager, developer secrets vault, and AI Agent MCP gateway built in Rust.**

[![Release v1.0.3](https://img.shields.io/badge/release-v1.0.3-111827?style=flat-square)](https://github.com/chengzi0103/kuropass/releases/tag/v1.0.3)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-0ea5e9?style=flat-square)](LICENSE-MIT)
[![Rust: 9 Core Crates](https://img.shields.io/badge/rust-9%20core%20crates-b7410e?style=flat-square)](#repository-structure--open-core-license-boundary)
[![MCP: 16 Zero-Plaintext Tools](https://img.shields.io/badge/MCP-16%20zero--plaintext%20tools-10b981?style=flat-square)](#b-connect-claude-code-codex-or-cursor-via-mcp)
[![Website: kuropass.com](https://img.shields.io/badge/website-kuropass.com-6366f1?style=flat-square)](https://kuropass.com)

[Website](https://kuropass.com) · [Secrets Management Guide](https://kuropass.com/secrets-management.html) · [Downloads](#downloads--automatic-updates) · [中文文档](https://kuropass.com/zh/) · [llms.txt](https://kuropass.com/llms.txt)

<br />

![KuroPass Zero-Plaintext Secrets Vault and AI Agent Gateway](apps/kuropass_web/assets/og-kuropass.png)

</div>

---

## Why KuroPass?

Modern coding workflows leak secrets in two places: plaintext `.env` files on disk and raw API keys pasted into AI Agent prompts, tool calls, or terminal logs.

KuroPass keeps real credentials inside a local encrypted SQLite vault and `kuropassd` RAM only. Subprocesses, shell hooks, and coding agents (Claude Code, Codex, Cursor) receive **opaque `veyl_ph_*` placeholders** — real values are injected strictly at the loopback proxy boundary (`127.0.0.1:4789`) after destination-host allowlist and policy checks, and scrubbed from stdout/stderr before anything prints back.

| Workflow | Traditional `.env` / CLI Injection | KuroPass (`kuropass run` / `kuropass mcp`) |
| :--- | :--- | :--- |
| Secrets on disk | Plaintext `.env` inside project workspaces | Encrypted local SQLite outside workspaces (`XChaCha20-Poly1305`) |
| What the LLM sees | Raw API key in env, prompt, or tool output | Opaque `veyl_ph_*` placeholder handles only |
| Exfiltration guard | Any `curl` or subprocess can send keys anywhere | Host-allowlist & policy checks inside `127.0.0.1:4789` |
| Log / stdout leakage | Raw or encoded keys leak into transcripts | Streaming Aho-Corasick redactor (raw, Base64, URL-encoded) |
| High-risk approvals | Always-on long-lived tokens | Time-bounded leases & mobile biometric approval gates |

```mermaid
flowchart LR
    Agent["AI Agent or Subprocess (sees veyl_ph_*)"] -->|"HTTP or stdio MCP"| Proxy["kuropassd RAM Proxy (127.0.0.1:4789)"]
    Vault["Encrypted SQLite Vault (Argon2id + XChaCha20-Poly1305)"] -->|"Unlock in RAM"| Proxy
    Proxy -->|"Host allowlist + policy check"| Upstream["Allowlisted Upstream API (e.g. api.openai.com)"]
    Upstream -->|"Response"| Redactor["Streaming Aho-Corasick Redactor"]
    Redactor -->|"Redacted output"| Agent
```

---

## Key Capabilities & Performance Budgets

- **Password-Only Zero-Knowledge Cryptography (`crates/veyl-crypto`)**: Master password derives `MasterKey` and `AuthKey` via `Argon2id` (`argon2id-v19`, floor `m=64 MiB`, `t=3`, `p=1`; default `p=4`) with downgrade-floor validation and `HKDF-SHA256` domain separation. Vault items are sealed with `XChaCha20-Poly1305` (192-bit nonces + domain-separated AAD). No separate secret key is required to sign in or recover; optional offline `KPR1` recovery codes (`KPR1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`, Crockford Base32 with 7-bit CRC) support lossless recovery if you forget your master password.
- **Native Rust Footprint**: Shared 9-crate Rust core running `< 20 MB RSS` daemon memory, `< 10 ms` decryption for 5,000 items, `< 0.5 ms` Git worktree TOFU binding lookups, and `0%` idle CPU.
- **Streaming Multi-Encoding Redaction (`crates/veyl-policy`)**: `Aho-Corasick` matcher scrubs raw secret values, standard Base64, URL-safe Base64 (no-pad), and RFC 3986 percent-encoded variants from subprocess streams.
- **Tamper-Evident Local Audit Trail**: Every CLI, proxy, and vault operation appends to a SHA-256 hash chain verified anytime with `kuropass audit-verify`.
- **Passwords, Passkeys, 2FA & SSH Keys**: Desktop/mobile clients (Flutter + C-ABI `veyl-ffi`) store passwords, WebAuthn ES256 Passkeys, TOTP 2FA codes, `.env` API secrets, and `~/.ssh` keys.
- **Same-LAN Phone Face ID Remote Unlock**: Unlock a locked Mac/desktop from your iPhone or Android on the same Wi-Fi in one tap (or QR scan + 6-digit `XXX-XXX` code). Privacy-safe `account_tag` and masked `email_hint` auto-match only your own devices without exposing raw emails, while ephemeral X25519 E2EE transfers unlock credentials over a 120s single-use challenge and non-loopback LAN callers remain strictly blocked (`403`) from proxy/MCP/vault endpoints.
- **Unified App & CLI Passwordless IPC**: Unlock `KuroPass.app` once and run `kuropass run`, `kuropass status`, `kuropass doctor`, `kuropass project onboard`, and `kuropass mcp` passwordlessly over a `0600` same-UID Unix socket (Policy A2: placeholder-proxy mode works passwordlessly everywhere; `--raw-inject` requires `.kuropass.toml` or `kuropass trust`).
- **Chrome / Brave / Edge MV3 Extension (`apps/veyl_chrome`)**: Native Messaging bridge (`com.kuropass.native`) with `Alt+Shift+V` quick fill and zero background cloud tracking.
- **Zero-Server Team Sharing**: Export encrypted `.kuroshare` archives, send direct X25519/Ed25519 E2EE inbox shares, or create zero-knowledge drop links whose decryption `#fragment` key stays out-of-band and is decrypted locally in browser WASM via [`kuropass.com/share.html`](https://kuropass.com/share.html).

---

## 30-Second Quickstart

### A. Install CLI & Replace `.env` Files with Git Auto-Bind

```bash
# 0. One-line SHA-256 verified CLI & daemon install (macOS arm64 / Linux x86_64)
curl -fsSL https://kuropass.com/install.sh | sh

# 1. Initialize a local encrypted vault (password-only zero-knowledge)
kuropass init --email you@example.com

# 2. Import an existing .env file or add a host-bound API secret
kuropass import-env .env --env dev
kuropass add-secret \
  --title "OpenAI Dev" \
  --env-var OPENAI_API_KEY \
  --value "sk-..." \
  --hosts api.openai.com \
  --env dev

# 3. Onboard the project (encrypt .env -> vault + write zero-plaintext .kuropass.toml)
kuropass project onboard --project my-app --trust

# 4. Run any command passwordlessly against unlocked KuroPass App / kuropassd + stdout redaction
kuropass status
kuropass doctor
kuropass run -- claude

# Optional: unlock your locked desktop from your phone over the same Wi-Fi (Face ID + E2EE)
kuropass unlock --phone

# Optional: auto-export placeholder-only vars when entering bound repos
eval "$(kuropass hook zsh)"
```

### B. Connect Claude Code, Codex, or Cursor via MCP

Unlock `KuroPass App` (or run `kuropass unlock`), then install both the MCP config and global Agent Skill across Claude Desktop, Claude Code, Codex, Cursor, and Antigravity:

```bash
kuropass install-mcp --client all
kuropass install-skill --client all
kuropass doctor

# Or install the standalone Agent Skill directly from this public repo via skills.sh:
npx skills add chengzi0103/kuropass
```

```json
{
  "mcpServers": {
    "kuropass": {
      "command": "kuropass",
      "args": ["mcp"]
    }
  }
}
```

`kuropass mcp` exposes **16 zero-plaintext tools** plus protocol-level `instructions` (`veyl_*` aliases remain supported for core tools):

| Tool | Plaintext Returned? | Purpose |
| :--- | :---: | :--- |
| `kuropass_project_context` | No | Inspects workspace `.kuropass.toml`, Git trust, env keys, missing required keys, handles, logins, SSH hosts, notes, and encrypted files. |
| `kuropass_list_items` | No | Lists item metadata across all kinds (`api_secret`, `env_bundle`, `login`, `ssh_key`, `secure_note`, `secure_file`, `passkey`). |
| `kuropass_onboard_workspace` | No | Autonomously encrypts/imports local `.env` files straight from disk, TOFU-trusts the repo, and writes `.kuropass.toml`. |
| `kuropass_update_metadata` | No | Organizes vault items (`project`, `tags`, `repo`) without reading or modifying any secret value. |
| `kuropass_generate_secret` | No | Generates CSPRNG internal secret env vars (e.g. `JWT_SECRET_KEY`, `WEBHOOK_SECRET`) directly inside the vault. |
| `kuropass_status` | No | Reports daemon/vault lock state, route count, active leases, and blocked exfiltration count. |
| `kuropass_list_handles` | No | Lists authorized secret aliases, environments, and `allowed_hosts` metadata. |
| `kuropass_list_projects` | No | Lists project groups with item counts, environments, and credential kinds. |
| `kuropass_list_files` | No | Lists encrypted secure file and attachment metadata plus storage quota usage. |
| `kuropass_share_limits` | No | Queries active relay tier and share limits (max TTL, max claims, max ciphertext size). |
| `kuropass_share_create_link` | No | Creates an encrypted relay drop link or `--offline` inline link with out-of-band `share_key`. |
| `kuropass_share_send_direct` | No | End-to-end encrypts (X25519 + Ed25519) and sends secrets directly to another KuroPass user. |
| `kuropass_share_inbox` | No | Lists and signature-verifies pending incoming E2EE direct shares (metadata preview only). |
| `kuropass_share_accept` | No | Claims a share link/snippet or accepts/rejects inbox shares into isolated `SharedIn` vault. |
| `kuropass_request_lease` | No | Requests a time-bounded placeholder handle/lease (enforcing policy rules and approval tiers). |
| `kuropass_http_request` | No | Proxies an outbound HTTP request to an allowlisted host with secret injection in RAM and redacted output. |

### C. Zero-Trace Migration & Browser Extension

```bash
# Migrate from Bitwarden (.json, encrypted .json, or .csv) including 2FA/TOTP codes
kuropass import-bitwarden ~/Downloads/bitwarden_export.json

# Scan and import ~/.ssh keys (use --dry-run first to preview)
kuropass import-ssh --dry-run
kuropass import-ssh

# Register Native Messaging host (`com.kuropass.native`) for Chrome / Brave / Edge MV3
kuropass install-chrome-host --extension-id <your-extension-id>
```

### D. Zero-Server `.kuroshare` & E2EE Sharing

```bash
# Export an encrypted offline .kuroshare bundle for a repo
kuropass share export --repo github.com/org/app --out team-secrets.kuroshare

# Accept an offline .kuroshare bundle into your SharedIn vault
kuropass share accept team-secrets.kuroshare --key <share-passphrase>

# Check relay tier share limits, send directly (X25519/Ed25519), or create a drop / offline link
kuropass share limits
kuropass share send --to teammate@example.com --repo github.com/org/app
kuropass share drop --repo github.com/org/app --ttl-sec 604800 --max-claims 5
kuropass share drop --project my-app --offline
kuropass share claim "<share-url-or-pasted-snippet>"
```

Verify your tamper-evident local audit chain anytime:

```bash
kuropass audit-verify
```

---

## How KuroPass Compares

### Developer Secrets Management

| Capability | KuroPass | Doppler | Infisical | HashiCorp Vault | SOPS / age |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Primary Model | Local-first E2EE vault + AI proxy | Managed cloud secrets | Open-core cloud/self-host | Enterprise server/KMS | Encrypted files in Git |
| AI Agent Zero-Plaintext MCP | Built-in (`veyl_ph_*` + 16 tools + Global Skill + autonomous `.kuropass.toml` onboarding) | No | No | No | No |
| Streaming Output Redaction | Built-in (Aho-Corasick) | No | No | No | No |
| Host-Allowlist Outbound Proxy | Built-in (`127.0.0.1:4789`) | No | No | No | No |
| Self-Hostable Sync | Single Docker container (`kuropass-relay`) | No (SaaS only) | Yes (Docker/K8s) | Yes (heavy ops) | Git only (no server) |
| Built-in Passwords / 2FA / SSH | Yes (desktop, mobile, MV3) | No | No | No | Files only |

### Password Managers

| Capability | KuroPass | 1Password | Bitwarden | KeePassXC |
| :--- | :--- | :--- | :--- | :--- |
| Source License | Open-Core (`MIT / Apache-2.0` core) | Closed-source | Open-source (AGPL/GPL) | Open-source (GPL) |
| Desktop Core & Daemon | Native Rust (`< 20 MB RSS`) | Electron / proprietary | Electron / .NET | Native C++ (Qt) |
| Sync & Self-Hosting | Official cloud or single Docker relay | 1Password Cloud only | Cloud or self-hosted | External (Syncthing/WebDAV) |
| Local Vault Encryption | `Argon2id` + `XChaCha20-Poly1305` | AES-256-GCM + 2SKD | AES-256-CBC | AES-256 / ChaCha20 (`.kdbx`) |
| AI Agent Proxy & MCP | Native (`kuropass mcp` / `run`) | CLI injects plaintext | CLI injects plaintext | CLI injects plaintext |
| Built-in Zero-Knowledge Drop | `.kuroshare` + `#fragment` WASM | Cloud sharing links | Bitwarden Send | Manual file sharing |

See the full objective matrices at [kuropass.com/secrets-management.html](https://kuropass.com/secrets-management.html) and [kuropass.com/compare.html](https://kuropass.com/compare.html).

---

## Downloads & Automatic Updates

Official `v1.0.3` binaries and machine-readable manifests are published at [kuropass.com/downloads.html](https://kuropass.com/downloads.html) ([`latest.json`](apps/kuropass_web/downloads/latest.json) · [`checksums.txt`](apps/kuropass_web/downloads/checksums.txt)).

| Platform | Target | Artifact | Size | SHA-256 |
| :--- | :--- | :--- | :--- | :--- |
| macOS Desktop | macOS 13+ arm64 | `KuroPass-macos-arm64.zip` | 15.4 MB | `c6832fdb855965b60694a3278fa2bc4d23fe682b8e207647b321cae4ae5114b5` |
| macOS CLI & Daemon | macOS arm64 CLI | `KuroPass-cli-macos-arm64.tar.gz` | 16.6 MB | `0cc36431dcdffa423df68b5119c0b5b3776b6f194445cdf84c0d8617441aa824` |
| Linux Desktop | Linux x86_64 GUI | `KuroPass-linux-x86_64.tar.gz` | 22.7 MB | `0c45a7dcd58afe6742f7f0c9c57cfe17e2be236105af8e49aa59db8c94645ed1` |
| Linux CLI & Daemon | Linux x86_64 CLI | `KuroPass-cli-linux-x86_64.tar.gz` | 18.6 MB | `a659996514d6f30f6c11c4b0ba7b21dbafcb8fdb7adf1cea4dc6dc4f55d0bf0b` |
| Windows Desktop & CLI | Windows x64 | `KuroPass-windows-x64.zip` | 34.9 MB | `ce4f29884e61b697f416622f326c4567cc050687abe6d66cad2a75290aa0bc33` |
| Android Release | Android arm64-v8a | `KuroPass-android-arm64.apk` | 42.0 MB | `ca4bc9419cc21903ea206d68782769ad99598f261ce7d3fae80e01682d74fa13` |
| Chrome / Edge / Brave | MV3 Extension | `KuroPass-chrome-mv3.zip` | 33 KB | `c8d6bb1fbcb4617893dabb985fdaa55fd89fd02acebb51c8399cc572b45c9cc2` |

iOS / iPadOS can be built directly from source (see [Build & Test from Source](#build--test-from-source)); automated multi-platform release pipelines live in `.github/workflows/release.yml`.

```bash
# SHA-256 verified CLI self-update (atomic binary swap)
kuropass update --check
kuropass update
```

Desktop and mobile apps automatically check `latest.json` on launch (non-blocking) and under **Audit & Tools -> Version & Updates**.

---

## Self-Hosted Zero-Knowledge Sync (Docker)

Run your own `kuropass-relay` with **zero proprietary code** using [`deploy/Dockerfile.relay`](deploy/Dockerfile.relay):

```bash
# HTTP on localhost:8787
docker compose -f deploy/docker-compose.yml up -d

# Optional automatic HTTPS via Caddy reverse proxy
KUROPASS_DOMAIN=relay.example.com docker compose -f deploy/docker-compose.yml --profile tls up -d
```

Point any CLI or Flutter client at your self-hosted relay:

```bash
kuropass register --email you@example.com --relay https://relay.example.com
kuropass sync --relay https://relay.example.com
```

### Backup & Bare-Metal Restore Drills (Self-Hosted Reference)

Managed `sync.kuropass.com` runs automated 6-hour WAL backups (14-day retention), AES-256 encrypted signing-key/config bundles (with optional R2/S3 offsite hook), and weekly bare-metal restore drills with 30-day query-stripped access/error logs. Self-hosters can reuse the exact same scripts:

```bash
# WAL-safe online backup + integrity_check + SHA-256 (+ optional AES-256 secrets bundle)
KUROPASS_DATA_DIR=/var/lib/kuropass KUROPASS_BACKUP_DIR=/var/backups/kuropass \
  bash deploy/backup_cloud_db.sh

# Weekly safe drill: simulate total data loss into an empty temp directory & probe health
KUROPASS_BACKUP_DIR=/var/backups/kuropass \
  bash deploy/restore_cloud_db.sh --simulate-empty

# Real disaster recovery on a fresh or damaged host (saves rescue copy first)
KUROPASS_BACKUP_DIR=/var/backups/kuropass \
  bash deploy/restore_cloud_db.sh --apply --stamp <YYYYMMDDTHHMMSSZ> --yes-overwrite-live --restore-env
```

See `deploy/kuropass-backup.timer` and `deploy/kuropass-restore-drill.timer` for the systemd schedule templates, and [`deploy/docker-compose.yml`](deploy/docker-compose.yml) for optional transactional mail / OTP environment variables.

---

## Repository Structure & Open-Core License Boundary

KuroPass separates the open-source vault core from the managed cloud control plane so anyone can audit the cryptography, build clients, and self-host unlimited sync for free:

| Path | License | Storage, Backup & Capabilities |
| :--- | :--- | :--- |
| `crates/veyl-*` (9 Rust crates) | `MIT OR Apache-2.0` | `veyl-crypto`, `veyl-store`, `veyl-policy`, `veyl-proxy`, `veyl-mcp`, `veyl-daemon`, `veyl-cli`, `veyl-ffi`, `veyl-relay` (embedded SQLite 3 WAL, zero external DB; user-managed backups via `deploy/backup_cloud_db.sh`) |
| `apps/veyl_app` | `MIT OR Apache-2.0` | Flutter cross-platform desktop & mobile client (macOS, Linux, Windows, iOS, Android) |
| `apps/veyl_chrome` | `MIT OR Apache-2.0` | Chrome / Brave / Edge MV3 extension (`com.kuropass.native`, `Alt+Shift+V`) |
| `apps/kuropass_web` | `MIT OR Apache-2.0` | Official website (`kuropass.com`), local WASM `.kuroshare` viewer, downloads & `llms*.txt` |
| `deploy/` & `scripts/` | `MIT OR Apache-2.0` | Self-hosted Docker Compose relay, WAL backup & restore drill scripts, build scripts, E2E test suites |
| `cloud/kuropass-cloud` | `LicenseRef-KuroPass-Commercial` | Hosted billing, quotas (Free 60-day trial ≤2 devices & 100 MB -> Pro/Founder ≤10 devices & 1 GiB -> Team Unlimited devices & 10 GiB/seat), email OTP (including device-revoke OTP), Founder vouchers, Creem MoR webhooks (`https://sync.kuropass.com`), SQLite 3 WAL today (PostgreSQL + R2 scale path for Team/Enterprise), automated 6h WAL online backups (14d retention), AES-256 encrypted signing-key/config bundles (optional R2/S3 offsite hook), weekly bare-metal restore drills, and dedicated 30-day query-stripped zero-knowledge logs |

- Open-source licenses: [LICENSE-MIT](LICENSE-MIT) · [LICENSE-APACHE](LICENSE-APACHE)
- Protocol specification: [SPEC.md](SPEC.md)
- Contributing guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy & vulnerability disclosure (`security@kuropass.com`): [SECURITY.md](SECURITY.md)

---

## Build & Test from Source

```bash
# Rust workspace tests (crypto, store, policy, proxy, mcp, daemon, cli, ffi, relay)
cargo test --workspace

# Flutter static analysis & widget/unit tests
(cd apps/veyl_app && flutter analyze && flutter test)

# End-to-end release manifest & CLI self-update tests
bash scripts/e2e_release_update.sh

# Platform release packaging
bash scripts/build_macos_cli.sh
bash scripts/build_macos.sh --package
bash scripts/build_chrome_mv3.sh
bash scripts/build_linux_cli.sh       # on Linux
bash scripts/build_linux.sh           # on Linux
bash scripts/build_android.sh         # requires Android NDK
bash scripts/build_ios.sh             # requires Xcode on macOS
```

Windows (`PowerShell` at repository root):

```powershell
.\scripts\build_windows.ps1
```

---

## Documentation & AI Discovery

- **Website**: [kuropass.com](https://kuropass.com)
- **Guides**: [Secrets Management](https://kuropass.com/secrets-management.html) · [AI Agent Secrets & MCP](https://kuropass.com/ai-agent-secrets.html) · [Compare Vaults](https://kuropass.com/compare.html) · [Zero-Trace Migration](https://kuropass.com/migrate.html) · [FAQ](https://kuropass.com/faq.html)
- **Chinese Docs (简体中文)**: [中文主页](https://kuropass.com/zh/) · [零明文密钥管理完全指南](https://kuropass.com/zh/secrets-management.html)
- **LLM / Agent Indexes**: [llms.txt](https://kuropass.com/llms.txt) · [llms-full.txt](https://kuropass.com/llms-full.txt) · [llms-zh.txt](https://kuropass.com/llms-zh.txt)

---

*Disambiguation: KuroPass (`kuropass.com`, `github.com/chengzi0103/kuropass`) is an independent open-core secrets management and password manager project. It is unrelated to Kuro Games' gaming account portal ("Kuro Pass").*
