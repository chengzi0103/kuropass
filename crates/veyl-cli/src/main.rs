mod env_classifier;
mod updater;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::{Parser, Subcommand};
use rand::Rng;
use veyl_cli::item_ops::{
    apply_edit_patch, extract_item_field, generate_cli_password, make_api_secret_payload,
    make_env_bundle_payload, make_login_payload, make_note_payload, make_ssh_key_payload,
    matches_project_filter, normalize_kind_name, parse_inject_mode, parse_kv_pair,
    parse_risk_tier, read_ssh_public_key, render_item_json, render_item_text, resolve_item,
    EditPatch,
};
use veyl_cli::mcp_install::{install_mcp_configs, McpClientTarget};
use veyl_cli::skill_install::{install_skill_files, SkillClientTarget};
use veyl_crypto::{
    derive_account_keys, evaluate_password_strength, validate_email, validate_master_password,
    KdfParams,
};
use veyl_policy::StreamingRedactor;
use veyl_store::{
    canonicalize_git_url, detect_git_workspace, discover_project_manifest,
    import_dotenv_for_project, render_project_manifest, ssh_import, AccountSharePubkeyBundle,
    ApiSecretPayload, GitRepoBinding, InjectMode, ItemPayload, ItemSummary, PolicyAction,
    PolicyRule, ResolvedEnvVar, RiskTier, SecureFilePayload, SyncAccountBundle, SyncApplyResult,
    SyncBlobRecord, SyncItemRecord, SyncVaultRecord, VaultStore, MANIFEST_FILE_NAME,
};
use zeroize::Zeroizing;

const DEFAULT_RELAY_URL: &str = "https://sync.kuropass.com";

#[derive(Parser)]
#[command(
    name = "kuropass",
    version,
    about = "KuroPass — Zero-plaintext vault & AI Agent gateway (kuropass.com)"
)]
struct Cli {
    /// Path to encrypted vault database (defaults to OS protected container outside workspaces)
    #[arg(long, env = "KUROPASS_DB", global = true)]
    db: Option<PathBuf>,

    /// Master password (prefer KUROPASS_MASTER_PASSWORD or interactive prompt)
    #[arg(long, env = "KUROPASS_MASTER_PASSWORD", global = true)]
    password: Option<String>,

    /// Path to kuropassd Unix IPC socket (defaults to ~/.kuropass/kuropassd.sock)
    #[arg(long, env = "KUROPASS_SOCK", global = true)]
    sock: Option<PathBuf>,

    /// Local KuroPass App / kuropassd proxy URL for metadata queries & live reload
    #[arg(long, env = "KUROPASS_PROXY_URL", default_value = "http://127.0.0.1:4789", global = true)]
    proxy_url: String,

    /// Skip automatic cloud sync after CLI write operations
    #[arg(long, global = true)]
    no_sync: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new encrypted vault account
    Init {
        #[arg(long)]
        email: String,
        #[arg(long)]
        json: bool,
    },
    /// Register a new KuroPass account locally and optionally enroll in zero-knowledge cloud sync (with email OTP)
    Register {
        #[arg(long)]
        email: String,
        #[arg(long, default_value = DEFAULT_RELAY_URL)]
        relay: String,
        #[arg(long)]
        local_only: bool,
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Log into an existing KuroPass cloud account from a new device (zero-knowledge sync pull)
    Login {
        #[arg(long)]
        email: String,
        #[arg(long, default_value = DEFAULT_RELAY_URL)]
        relay: String,
        #[arg(long)]
        json: bool,
    },
    /// Synchronize encrypted vaults and items with KuroPass cloud relay and publish share public key
    Sync {
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Rotate master password (2-phase atomic local + cloud sync update)
    Passwd {
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        local_only: bool,
        #[arg(long)]
        new_password: Option<String>,
    },
    /// Evaluate password strength using zxcvbn without touching any vault
    PasswordCheck {
        #[arg(long)]
        email: Option<String>,
    },
    /// Create a new encrypted vault item (login, api-secret, note, env-bundle, ssh-key)
    Add {
        #[command(subcommand)]
        kind: AddCommands,
    },
    /// Inspect an encrypted item by ID or title (masked by default; pass --reveal or --field)
    #[command(visible_alias = "show")]
    Get {
        /// Item ID or title (exact or unique substring)
        id_or_title: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        field: Option<String>,
        #[arg(long)]
        reveal: bool,
        #[arg(long)]
        json: bool,
    },
    /// Partially update an existing vault item by ID or title
    Edit {
        /// Item ID or title (exact or unique substring)
        id_or_title: String,
        #[arg(long)]
        filter_project: Option<String>,
        #[arg(long)]
        filter_kind: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        clear_project: bool,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Option<Vec<String>>,
        #[arg(long)]
        clear_tags: bool,
        #[arg(long = "add-tag")]
        add_tags: Vec<String>,
        #[arg(long = "remove-tag")]
        remove_tags: Vec<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        clear_notes: bool,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, visible_alias = "pw")]
        login_password: Option<String>,
        #[arg(long)]
        generate: bool,
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long = "url")]
        urls: Option<Vec<String>>,
        #[arg(long = "add-url")]
        add_urls: Vec<String>,
        #[arg(long)]
        clear_urls: bool,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long)]
        clear_totp: bool,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        env_var: Option<String>,
        #[arg(long, value_delimiter = ',')]
        hosts: Option<Vec<String>>,
        #[arg(long = "add-host")]
        add_hosts: Vec<String>,
        #[arg(long = "remove-host")]
        remove_hosts: Vec<String>,
        #[arg(long)]
        header_name: Option<String>,
        #[arg(long)]
        header_prefix: Option<String>,
        #[arg(long)]
        inject_mode: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        clear_repos: bool,
        #[arg(long)]
        risk_tier: Option<String>,
        #[arg(long)]
        content: Option<String>,
        #[arg(long)]
        content_file: Option<PathBuf>,
        #[arg(long = "set")]
        set_secrets: Vec<String>,
        #[arg(long = "set-public")]
        set_public: Vec<String>,
        #[arg(long = "unset")]
        unset: Vec<String>,
        #[arg(long)]
        private_key_file: Option<PathBuf>,
        #[arg(long)]
        public_key_file: Option<PathBuf>,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        algorithm: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        clear_passphrase: bool,
        #[arg(long)]
        json: bool,
    },
    /// Add an API secret bound to allowed hosts and optional project/GitHub repository
    AddSecret {
        #[arg(long)]
        title: String,
        #[arg(long)]
        env_var: String,
        #[arg(long)]
        value: String,
        #[arg(long, value_delimiter = ',')]
        hosts: Vec<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, default_value = "dev")]
        env: String,
    },
    /// Import and auto-classify a .env file into encrypted api_secret and env_bundle items
    ImportEnv {
        path: PathBuf,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, default_value = "dev")]
        env: String,
    },
    /// Import items & 2FA/TOTP codes from a Bitwarden export (.json, encrypted .json, or .csv)
    ImportBitwarden {
        path: PathBuf,
        #[arg(long)]
        export_password: Option<String>,
    },
    /// Scan and import local `~/.ssh` keys and host accounts into the encrypted vault
    ImportSsh {
        #[arg(long)]
        ssh_dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        sync: bool,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List decrypted item metadata from in-memory index (zero plaintext values printed)
    List {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List projects and their secret/file counts (zero plaintext values)
    Projects {
        #[arg(long)]
        json: bool,
    },
    /// Manage projects: create/import env, list projects, inspect items, or share a project
    Project {
        #[command(subcommand)]
        action: ProjectCommands,
    },
    /// Manage E2EE encrypted file storage & attachments (10 MB/file, 50 MB total)
    File {
        #[command(subcommand)]
        action: FileCommands,
    },
    /// TOFU-pin a local Git repository or Git Worktree so `kuropass run` / `kuropass hook` auto-loads secrets
    Trust {
        dir: Option<PathBuf>,
        #[arg(long, default_value = "dev")]
        env: String,
    },
    /// Create/claim encrypted share links, send/receive E2EE direct shares, export offline bundles, or inspect tier limits
    Share {
        #[command(subcommand)]
        action: ShareCommands,
    },
    /// Run a subprocess with bound project/repo env vars (placeholders by default; --raw-inject for memory-only values) + streaming redaction
    Run {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        raw_inject: bool,
        #[arg(long)]
        proxy_connect: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Emit shell auto-hook snippet (zsh / bash / fish)
    Hook {
        #[arg(default_value = "zsh")]
        shell: String,
    },
    /// Emit placeholder-only export lines for the current directory (used by `kuropass hook`)
    HookEnv {
        dir: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        proxy_connect: bool,
    },
    /// Show KuroPass daemon/App unlock status and current project workspace binding (zero plaintext)
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run a full environment check (daemon/App, MCP clients, global skill, shell hook, workspace manifest)
    Doctor {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Manage the Local Proxy Root CA and inspect live HTTPS CONNECT proxy status
    Proxy {
        #[command(subcommand)]
        action: ProxyCommands,
    },
    /// Verify tamper-evident SHA-256 hash chain over audit_log
    AuditVerify,
    /// Install Chrome/Brave/Edge Native Messaging host manifest (`com.kuropass.native`)
    InstallChromeHost {
        /// Additional chrome-extension://<ID> values allowed to talk to kuropass-native-host
        #[arg(long)]
        extension_id: Vec<String>,
        /// Override path to `kuropass-native-host` executable
        #[arg(long)]
        host_bin: Option<PathBuf>,
    },
    /// Run native zero-plaintext Model Context Protocol (MCP) server over stdio
    Mcp {
        /// Run standalone in-process MCP server (requires --password or KUROPASS_MASTER_PASSWORD)
        #[arg(long)]
        standalone: bool,
    },
    /// Install or print MCP client config for Claude Desktop, Claude Code, Cursor, Codex, or Antigravity
    InstallMcp {
        #[arg(long, value_enum, default_value_t = McpClientTarget::Print)]
        client: McpClientTarget,
        #[arg(long)]
        bin: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Install or print the global `kuropass` Agent Skill (`SKILL.md`) for Claude Code, Codex, Cursor, and Antigravity
    InstallSkill {
        #[arg(long, value_enum, default_value_t = SkillClientTarget::All)]
        client: SkillClientTarget,
        #[arg(long)]
        dry_run: bool,
    },
    /// Unlock kuropassd in memory (auto-starts daemon if stopped) so MCP & shell hooks work without prompts
    Unlock {
        #[arg(long)]
        no_autostart: bool,
        #[arg(long)]
        bind: Option<String>,
        #[arg(long)]
        lan: bool,
        /// Request E2EE Face ID / Touch ID unlock approval from an unlocked phone on the same LAN
        #[arg(long)]
        phone: bool,
        /// Timeout in seconds when waiting for `--phone` approval (default 120)
        #[arg(long, default_value_t = 120)]
        timeout_sec: u64,
    },
    /// Lock kuropassd and wipe in-memory keys, routes, leases, and pending approvals
    Lock,
    /// Manage the kuropassd background daemon
    Daemon {
        #[command(subcommand)]
        action: DaemonCommands,
    },
    /// Check for or install verified KuroPass CLI/daemon updates from release manifest
    Update {
        /// Check if a newer release is available without modifying binaries
        #[arg(long)]
        check: bool,
        /// Override release manifest JSON URL
        #[arg(
            long,
            env = "KUROPASS_UPDATE_URL",
            default_value = updater::DEFAULT_UPDATE_MANIFEST_URL
        )]
        manifest_url: String,
        /// Override destination directory for updated binaries
        #[arg(long)]
        install_dir: Option<PathBuf>,
        /// Reinstall even when already at or above manifest version
        #[arg(long)]
        force: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DaemonCommands {
    /// Start kuropassd in background
    Start {
        #[arg(long)]
        bind: Option<String>,
        #[arg(long)]
        lan: bool,
    },
    /// Stop running kuropassd background process
    Stop,
    /// Inspect kuropassd IPC & vault unlock status
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AddCommands {
    /// Add a website/app login item (supports optional TOTP & strong password generation)
    Login {
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long, visible_alias = "pw")]
        login_password: Option<String>,
        #[arg(long)]
        generate: bool,
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long)]
        project: Option<String>,
        #[arg(long = "url")]
        urls: Vec<String>,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Add an API secret bound to allowed hosts and optional project/GitHub repo
    #[command(visible_alias = "secret")]
    ApiSecret {
        #[arg(long)]
        title: String,
        #[arg(long)]
        env_var: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long, value_delimiter = ',')]
        hosts: Vec<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value = "dev")]
        env: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, default_value = "header")]
        inject_mode: String,
        #[arg(long)]
        header_name: Option<String>,
        #[arg(long)]
        header_prefix: Option<String>,
        #[arg(long, default_value = "medium")]
        risk_tier: String,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Add an encrypted secure note (markdown text)
    #[command(visible_alias = "secure-note")]
    Note {
        #[arg(long)]
        title: String,
        #[arg(long)]
        content: Option<String>,
        #[arg(long)]
        content_file: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Add a project environment variable bundle (.env equivalent)
    #[command(visible_alias = "env")]
    EnvBundle {
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "dev")]
        env: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long = "set")]
        set_secrets: Vec<String>,
        #[arg(long = "set-public")]
        set_public: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Add an encrypted SSH keypair from local key file(s)
    #[command(visible_alias = "ssh")]
    SshKey {
        #[arg(long)]
        title: String,
        #[arg(long)]
        private_key_file: PathBuf,
        #[arg(long)]
        public_key_file: Option<PathBuf>,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        algorithm: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum FileCommands {
    /// Show encrypted file storage quota and usage (bytes & file count)
    Usage {
        #[arg(long)]
        json: bool,
    },
    /// Encrypt and store a local file as a standalone secure_file item
    Add {
        path: PathBuf,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List secure_file items and items with encrypted attachments (metadata only)
    List {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Decrypt and export a secure_file (by item_id or blob_id) to disk
    Export {
        id: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Encrypt and attach a local file to an existing vault item
    Attach {
        item_id: String,
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Remove an encrypted attachment from an item and reclaim blob quota
    Detach {
        item_id: String,
        blob_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Delete a vault item and clean up any orphaned encrypted file blobs
    Rm {
        item_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ProjectCommands {
    /// Create a project env bundle or import a .env file into a project
    Create {
        name: String,
        #[arg(long, default_value = "dev")]
        env: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long = "set")]
        set_secrets: Vec<String>,
        #[arg(long = "set-public")]
        set_public: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// List all projects with item counts and credential kinds (metadata only)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show all credentials and files inside a project (metadata only)
    Show {
        name: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Onboard a workspace: optionally import `.env` into KuroPass, bind trust, and write zero-plaintext `.kuropass.toml`
    #[command(visible_alias = "init")]
    Onboard {
        dir: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value = "dev")]
        env: String,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long)]
        no_import: bool,
        #[arg(long)]
        trust: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Share all credentials, env vars, and encrypted files of a project (`--to`, `--out`, or `--drop`)
    Share {
        name: String,
        #[arg(long, conflicts_with_all = ["out", "drop"])]
        to: Option<String>,
        #[arg(long, conflicts_with_all = ["to", "drop"])]
        out: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["to", "out", "offline"])]
        drop: bool,
        #[arg(long, conflicts_with_all = ["to", "out", "drop"])]
        offline: bool,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        ttl_hours: Option<u64>,
        #[arg(long, default_value_t = 86400)]
        ttl_sec: i64,
        #[arg(long, default_value_t = 1)]
        max_claims: i64,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        no_share_key: bool,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
}


#[derive(Subcommand)]
enum ShareCommands {
    /// Export item(s), project, or repo secrets & encrypted files to an offline E2EE .kuroshare file
    Export {
        #[arg(long, conflicts_with = "project")]
        repo: Option<String>,
        #[arg(long, conflicts_with = "repo")]
        project: Option<String>,
        #[arg(long = "item")]
        item_ids: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        no_share_key: bool,
    },
    /// Accept an offline .kuroshare file into a SharedIn vault
    Accept {
        file: PathBuf,
        #[arg(long)]
        key: String,
        #[arg(long)]
        share_key: Option<String>,
    },
    /// Publish this account's self-signed X25519/Ed25519 sharing public key to relay
    Pubkey {
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// End-to-end encrypt and send item(s), project, or repo secrets & files directly to another KuroPass user by email
    Send {
        #[arg(long)]
        to: String,
        #[arg(long, conflicts_with = "project")]
        repo: Option<String>,
        #[arg(long, conflicts_with = "repo")]
        project: Option<String>,
        #[arg(long = "item")]
        item_ids: Vec<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        ttl_hours: Option<u64>,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        no_share_key: bool,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List and decrypt-preview pending E2EE direct shares in your cloud inbox (zero local write)
    Inbox {
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Accept (into SharedIn) or reject direct E2EE share(s) from your cloud inbox
    AcceptInbox {
        share_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        reject: bool,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create a zero-knowledge relay encrypted share link (or offline `kuropass://share-inline#...` with `--offline`)
    Drop {
        #[arg(long, conflicts_with = "project")]
        repo: Option<String>,
        #[arg(long, conflicts_with = "repo")]
        project: Option<String>,
        #[arg(long = "item")]
        item_ids: Vec<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long, default_value_t = 604_800)]
        ttl_sec: i64,
        #[arg(long, default_value_t = 5)]
        max_claims: i64,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        no_share_key: bool,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Claim and decrypt a relay share link, offline `kuropass://share-inline#...` link, or multi-line share snippet
    Claim {
        uri_or_id: String,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        share_key: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show active relay tier and share limits (max TTL, max claims, max ciphertext payload size)
    Limits {
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ProxyCommands {
    /// Initialize or reload persistent Local Proxy Root CA (`kuropass-root-ca.pem` & `kuropass-ca-bundle.pem`)
    InitCa {
        #[arg(long, env = "KUROPASS_CA_DIR")]
        ca_dir: Option<PathBuf>,
    },
    /// Print paths to the Local Proxy Root CA and combined CA bundle
    CaPath {
        #[arg(long, env = "KUROPASS_CA_DIR")]
        ca_dir: Option<PathBuf>,
    },
    /// Install Local Proxy Root CA into OS trust store (macOS Keychain / platform instructions)
    TrustCa {
        #[arg(long, env = "KUROPASS_CA_DIR")]
        ca_dir: Option<PathBuf>,
        #[arg(long)]
        system: bool,
    },
    /// Remove Local Proxy Root CA from macOS trust store
    UntrustCa {
        #[arg(long, env = "KUROPASS_CA_DIR")]
        ca_dir: Option<PathBuf>,
    },
    /// Inspect running kuropassd proxy routes, allowed_hosts, and CONNECT metrics
    Status,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let clean_proxy = cli.proxy_url.trim().trim_end_matches('/').to_string();
    let db_path = cli
        .db
        .clone()
        .unwrap_or_else(veyl_cli::native_host::default_db_path);
    let sock_path = cli
        .sock
        .clone()
        .unwrap_or_else(veyl_cli::daemon_ipc::default_sock_path);

    let can_use_daemon_metadata = cli.db.is_none() && cli.password.is_none();
    if can_use_daemon_metadata {
        match &cli.command {
            Commands::List {
                query,
                project,
                kind,
                env,
                json,
            } => {
                if try_daemon_list(
                    &clean_proxy,
                    query.as_deref(),
                    project.as_deref(),
                    kind.as_deref(),
                    env.as_deref(),
                    *json,
                )? {
                    return Ok(());
                }
            }
            Commands::Projects { json }
            | Commands::Project {
                action: ProjectCommands::List { json },
            } => {
                if try_daemon_projects(&clean_proxy, *json)? {
                    return Ok(());
                }
            }
            Commands::Project {
                action:
                    ProjectCommands::Show {
                        name,
                        env,
                        kind,
                        json,
                    },
            } => {
                if try_daemon_list(
                    &clean_proxy,
                    None,
                    Some(name.as_str()),
                    kind.as_deref(),
                    env.as_deref(),
                    *json,
                )? {
                    return Ok(());
                }
            }
            Commands::File {
                action: FileCommands::List { project, query, json },
            } => {
                if try_daemon_file_list(&clean_proxy, project.as_deref(), query.as_deref(), *json)? {
                    return Ok(());
                }
            }
            Commands::Run {
                project,
                env,
                raw_inject,
                proxy_connect,
                dir,
                cmd,
            } => {
                if let Some(code) = try_daemon_run(
                    &sock_path,
                    &clean_proxy,
                    dir.as_deref(),
                    project.as_deref(),
                    env.as_deref(),
                    *raw_inject,
                    *proxy_connect,
                    cmd,
                )? {
                    std::process::exit(code);
                }
            }
            Commands::Project {
                action:
                    ProjectCommands::Onboard {
                        dir,
                        project,
                        env,
                        env_file,
                        no_import,
                        trust,
                        force,
                        json,
                    },
            } => {
                if try_daemon_project_onboard(
                    &sock_path,
                    &clean_proxy,
                    dir.as_deref(),
                    project.as_deref(),
                    env,
                    env_file.as_deref(),
                    *no_import,
                    *trust,
                    *force,
                    *json,
                )? {
                    return Ok(());
                }
            }
            _ => {}
        }
    }

    match &cli.command {
        Commands::Status {
            dir,
            project,
            env,
            json,
        } => {
            veyl_cli::doctor::run_status_command(
                &sock_path,
                &clean_proxy,
                &db_path,
                dir.as_deref(),
                project.as_deref(),
                env.as_deref(),
                *json,
            )?;
            return Ok(());
        }
        Commands::Doctor { dir, json } => {
            veyl_cli::doctor::run_doctor_command(
                &sock_path,
                &clean_proxy,
                &db_path,
                dir.as_deref(),
                *json,
            )?;
            return Ok(());
        }
        Commands::InstallSkill { client, dry_run } => {
            let results = install_skill_files(*client, *dry_run)?;
            for r in results {
                if let Some(path) = r.path {
                    let verb = if r.dry_run { "Would install" } else { "Installed" };
                    println!("{verb} {} -> {}", r.client_name, path.display());
                } else {
                    println!("{}", r.content);
                }
            }
            return Ok(());
        }
        Commands::Hook { shell } => {
            print_shell_hook(shell)?;
            return Ok(());
        }
        Commands::Init { email, json } => {
            let email_norm = validate_email(email)?;
            let mut store = VaultStore::open(&db_path)?;
            let password = obtain_master_password(cli.password.as_deref(), true)?;
            validate_master_password(&password, Some(&email_norm))?;
            let device_name = cli_device_name();
            let account_id = store.init_account(
                &email_norm,
                &password,
                &device_name,
                std::env::consts::OS,
            )?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "account_id": account_id,
                        "db_path": db_path,
                    }))?
                );
            } else {
                println!("Initialized KuroPass vault at {}", db_path.display());
                println!("Account ID : {account_id}");
            }
            return Ok(());
        }
        Commands::Register {
            email,
            relay,
            local_only,
            code,
            json,
        } => {
            run_register(
                &db_path,
                email,
                relay,
                *local_only,
                code.as_deref(),
                cli.password.as_deref(),
                *json,
            )?;
            return Ok(());
        }
        Commands::Login { email, relay, json } => {
            run_login(
                &db_path,
                email,
                relay,
                cli.password.as_deref(),
                *json,
            )?;
            return Ok(());
        }
        Commands::PasswordCheck { email } => {
            run_password_check(cli.password.as_deref(), email.as_deref())?;
            return Ok(());
        }
        Commands::Passwd {
            relay,
            local_only,
            new_password,
        } => {
            run_passwd(
                &db_path,
                cli.password.as_deref(),
                new_password.as_deref(),
                relay.as_deref(),
                *local_only,
            )?;
            return Ok(());
        }
        Commands::AuditVerify => {
            let store = VaultStore::open(&db_path)?;
            let count = store.verify_audit_chain()?;
            println!("Audit log SHA-256 chain verified ({count} entries intact).");
            return Ok(());
        }
        Commands::InstallChromeHost {
            extension_id,
            host_bin,
        } => {
            let resolved_bin = match host_bin {
                Some(p) => p.clone(),
                None => {
                    let exe = std::env::current_exe()?;
                    let sibling = exe
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(if cfg!(windows) {
                            "kuropass-native-host.exe"
                        } else {
                            "kuropass-native-host"
                        });
                    if sibling.exists() {
                        sibling
                    } else {
                        PathBuf::from("kuropass-native-host")
                    }
                }
            };
            let paths =
                veyl_cli::native_host::install_chrome_native_host(&resolved_bin, &extension_id)?;
            println!(
                "Registered KuroPass Chrome Native Host (`{}`) -> {}",
                veyl_cli::native_host::NATIVE_HOST_NAME,
                resolved_bin.display()
            );
            for p in paths {
                println!("  [+] {}", p.display());
            }
            return Ok(());
        }
        Commands::Proxy { action } => {
            handle_proxy_command(action, &clean_proxy)?;
            return Ok(());
        }
        Commands::InstallMcp {
            client,
            bin,
            dry_run,
        } => {
            let results = install_mcp_configs(*client, bin.as_deref(), &clean_proxy, *dry_run)?;
            for r in results {
                if let Some(path) = r.path {
                    let verb = if r.dry_run { "Would update" } else { "Updated" };
                    println!("{verb} {} MCP config -> {}", r.client_name, path.display());
                } else {
                    println!("# {}\n{}", r.client_name, r.snippet);
                }
            }
            return Ok(());
        }
        Commands::ImportSsh {
            ssh_dir,
            dry_run: true,
            json,
            ..
        } => {
            let dir = match ssh_dir {
                Some(d) => d.clone(),
                None => ssh_import::default_ssh_dir()
                    .ok_or_else(|| anyhow::anyhow!("cannot resolve ~/.ssh directory"))?,
            };
            let preview = ssh_import::preview_local_ssh(None, &dir)
                .map_err(|e| anyhow::anyhow!(e))?;
            if *json {
                println!("{}", serde_json::to_string_pretty(&preview)?);
            } else {
                println!(
                    "SSH directory: {} (exists={})",
                    preview.ssh_dir, preview.exists
                );
                println!("Detected {} private key(s):", preview.total_keys);
                for k in &preview.keys {
                    let fp = k.fingerprint.as_deref().unwrap_or("-");
                    let hosts = if k.bound_hosts.is_empty() {
                        "-".to_string()
                    } else {
                        k.bound_hosts.join(", ")
                    };
                    println!(
                        "  [key] {} (algo={}, fp={}, encrypted={}, pub={}, hosts={})",
                        k.filename, k.algorithm, fp, k.encrypted, k.has_public_key, hosts
                    );
                }
                println!("Detected {} SSH host account(s):", preview.total_hosts);
                for h in &preview.hosts {
                    println!(
                        "  [host] {} -> {} (cmd: {})",
                        h.alias,
                        h.hostname.as_deref().unwrap_or(&h.alias),
                        h.ssh_command
                    );
                }
            }
            return Ok(());
        }
        Commands::Mcp { standalone } => {
            let ipc_online = !*standalone
                && veyl_cli::daemon_ipc::ipc_call(
                    &sock_path,
                    &serde_json::json!({ "cmd": "status" }),
                )
                .is_ok();
            if ipc_online {
                let rt = tokio::runtime::Runtime::new()?;
                rt.block_on(run_mcp_proxy_stdio(&sock_path, &clean_proxy))?;
                return Ok(());
            }
            let proxy_url_owned = clean_proxy.clone();
            let standalone = *standalone;
            let rt = tokio::runtime::Runtime::new()?;
            let handled_http = rt.block_on(async {
                if !standalone && probe_daemon_unlocked(&proxy_url_owned).await {
                    let server = veyl_mcp::McpServer::daemon(proxy_url_owned.clone());
                    veyl_mcp::run_stdio(server).await?;
                    return Ok::<bool, anyhow::Error>(true);
                }
                Ok(false)
            })?;
            if handled_http {
                return Ok(());
            }
            let use_standalone = standalone || cli.password.is_some();
            if use_standalone {
                let store = open_and_unlock(&db_path, cli.password.as_deref())?;
                let db_clone = db_path.clone();
                let proxy_url_owned = clean_proxy.clone();
                rt.block_on(async move {
                    let store_arc = std::sync::Arc::new(tokio::sync::Mutex::new(store));
                    let proxy_state = veyl_proxy::ProxyState::new(Some(store_arc), true);
                    proxy_state.attach_db_path(db_clone).await;
                    proxy_state.sync_from_store().await;
                    let server = veyl_mcp::McpServer::new(proxy_state, proxy_url_owned);
                    veyl_mcp::run_stdio(server).await
                })?;
            } else {
                rt.block_on(run_mcp_proxy_stdio(&sock_path, &clean_proxy))?;
            }
            return Ok(());
        }
        Commands::HookEnv {
            dir,
            project,
            env,
            proxy_connect,
        } => {
            let proxy_url = &clean_proxy;
            let target = dir.clone().unwrap_or_else(|| PathBuf::from("."));
            let target_abs = fs::canonicalize(&target).unwrap_or(target);
            let ipc_req = serde_json::json!({
                "cmd": "hook_env",
                "dir": target_abs.to_string_lossy(),
                "project": project,
                "env": env,
                "proxy_connect": *proxy_connect,
            });
            match veyl_cli::daemon_ipc::ipc_call(&sock_path, &ipc_req) {
                Ok(resp) => {
                    if resp["ok"].as_bool() == Some(true) {
                        if let Some(arr) = resp["exports"].as_array() {
                            for pair in arr {
                                if let (Some(k), Some(v)) =
                                    (pair[0].as_str(), pair[1].as_str())
                                {
                                    println!("export {}='{}'", k, shell_escape(v));
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    if cli.password.is_some() {
                        if let Ok(store) = open_and_unlock(&db_path, cli.password.as_deref()) {
                            if let Ok(res) = store.resolve_workspace_env(
                                &target_abs,
                                project.as_deref(),
                                env.as_deref(),
                            ) {
                                let resolved =
                                    resolve_proxy_env_bindings(&res.vars, proxy_url, *proxy_connect);
                                for (k, v) in resolved.exports {
                                    println!("export {}='{}'", k, shell_escape(&v));
                                }
                            }
                        }
                    }
                }
            }
            return Ok(());
        }
        Commands::Unlock {
            no_autostart,
            bind,
            lan,
            phone,
            timeout_sec,
        } => {
            if *phone {
                run_phone_lan_unlock(
                    &sock_path,
                    &db_path,
                    &clean_proxy,
                    *no_autostart,
                    bind.as_deref(),
                    *timeout_sec,
                )?;
            } else {
                run_daemon_unlock(
                    &sock_path,
                    &db_path,
                    cli.password.as_deref(),
                    *no_autostart,
                    bind.as_deref(),
                    *lan,
                )?;
            }
            return Ok(());
        }
        Commands::Lock => {
            run_daemon_lock(&sock_path)?;
            return Ok(());
        }
        Commands::Daemon { action } => {
            handle_daemon_command(action, &sock_path, &db_path, &clean_proxy)?;
            return Ok(());
        }
        Commands::Update {
            check,
            manifest_url,
            install_dir,
            force,
            json,
        } => {
            updater::run_update(
                *check,
                manifest_url,
                install_dir.as_deref(),
                *force,
                *json,
            )?;
            return Ok(());
        }
        _ => {}
    }

    let mut store = open_and_unlock(&db_path, cli.password.as_deref())?;
    let no_sync = cli.no_sync;

    match cli.command {
        Commands::Add { kind } => {
            handle_add_command(&mut store, kind)?;
            post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
        }
        Commands::Get {
            id_or_title,
            project,
            kind,
            env,
            field,
            reveal,
            json,
        } => {
            handle_get_command(
                &store,
                &id_or_title,
                project.as_deref(),
                kind.as_deref(),
                env.as_deref(),
                field.as_deref(),
                reveal,
                json,
            )?;
        }
        Commands::Edit {
            id_or_title,
            filter_project,
            filter_kind,
            title,
            project,
            clear_project,
            env,
            tags,
            clear_tags,
            add_tags,
            remove_tags,
            notes,
            clear_notes,
            username,
            login_password,
            generate,
            length,
            no_symbols,
            urls,
            add_urls,
            clear_urls,
            totp,
            clear_totp,
            value,
            env_var,
            hosts,
            add_hosts,
            remove_hosts,
            header_name,
            header_prefix,
            inject_mode,
            repo,
            clear_repos,
            risk_tier,
            content,
            content_file,
            set_secrets,
            set_public,
            unset,
            private_key_file,
            public_key_file,
            public_key,
            algorithm,
            passphrase,
            clear_passphrase,
            json,
        } => {
            let resolved_pw = if generate && login_password.is_some() {
                bail!("pass either --login-password or --generate, not both");
            } else if generate {
                Some(generate_cli_password(length, !no_symbols))
            } else {
                login_password
            };
            let resolved_content = if content.is_some() && content_file.is_some() {
                bail!("pass either --content or --content-file, not both");
            } else if let Some(ref p) = content_file {
                Some(read_note_content(None, Some(p.as_path()), false)?)
            } else {
                content
            };
            let resolved_priv_key = if let Some(ref p) = private_key_file {
                Some(
                    fs::read_to_string(p)
                        .with_context(|| format!("failed to read {}", p.display()))?,
                )
            } else {
                None
            };
            let resolved_pub_key = if let Some(inline) = public_key {
                Some(inline.trim().to_string())
            } else if let Some(ref p) = public_key_file {
                Some(
                    fs::read_to_string(p)
                        .with_context(|| format!("failed to read {}", p.display()))?
                        .trim()
                        .to_string(),
                )
            } else if let Some(ref p) = private_key_file {
                let auto_pub = read_ssh_public_key(p, None, None)?;
                if auto_pub.is_empty() {
                    None
                } else {
                    Some(auto_pub)
                }
            } else {
                None
            };
            let parsed_inject = inject_mode
                .as_deref()
                .map(parse_inject_mode)
                .transpose()?;
            let parsed_risk = risk_tier
                .as_deref()
                .map(parse_risk_tier)
                .transpose()?;
            let parsed_secrets: Vec<(String, String)> = set_secrets
                .iter()
                .map(|s| parse_kv_pair(s))
                .collect::<Result<_>>()?;
            let parsed_public: Vec<(String, String)> = set_public
                .iter()
                .map(|s| parse_kv_pair(s))
                .collect::<Result<_>>()?;

            let patch = EditPatch {
                title,
                project,
                clear_project,
                env,
                tags,
                clear_tags,
                add_tags,
                remove_tags,
                notes,
                clear_notes,
                username,
                password: resolved_pw,
                urls,
                add_urls,
                clear_urls,
                totp,
                clear_totp,
                value,
                env_var,
                hosts,
                add_hosts,
                remove_hosts,
                header_name,
                header_prefix,
                inject_mode: parsed_inject,
                repo,
                clear_repos,
                risk_tier: parsed_risk,
                content: resolved_content,
                set_secrets: parsed_secrets,
                set_public: parsed_public,
                unset,
                private_key: resolved_priv_key,
                public_key: resolved_pub_key,
                algorithm,
                passphrase,
                clear_passphrase,
            };

            let mut resolved = resolve_item(
                &store,
                &id_or_title,
                filter_project.as_deref(),
                filter_kind.as_deref(),
                None,
            )?;
            let changed = apply_edit_patch(&mut resolved.payload, &patch)?;
            let updated_title = resolved.payload.title().to_string();
            let updated_kind = resolved.payload.kind_name().to_string();
            store.put_item(&resolved.vault_id, Some(&resolved.item_id), resolved.payload)?;
            let _ = store.append_audit(
                "cli",
                "item_updated",
                Some(&resolved.item_id),
                None,
                None,
                None,
                Some(200),
                &serde_json::json!({ "title": updated_title, "fields": changed }).to_string(),
            );
            post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "item_id": resolved.item_id,
                        "title": updated_title,
                        "kind": updated_kind,
                        "updated_fields": changed,
                    }))?
                );
            } else {
                println!(
                    "Updated `{}` ({}) [{}]: {}",
                    updated_title,
                    resolved.item_id,
                    updated_kind,
                    changed.join(", ")
                );
            }
        }
        Commands::AddSecret {
            title,
            env_var,
            value,
            hosts,
            project,
            repo,
            env,
        } => {
            let vault_id = store.default_personal_vault_id()?;
            let git_repos = normalize_repo_arg(repo.as_deref())?;
            let clean_proj = clean_opt_str(project.as_deref());
            let id = store.put_item(
                &vault_id,
                None,
                ItemPayload::ApiSecret(ApiSecretPayload {
                    title: title.clone(),
                    project: clean_proj,
                    env,
                    tags: vec![],
                    value,
                    env_var,
                    inject_mode: InjectMode::Header,
                    header_name: Some("Authorization".into()),
                    header_prefix: Some("Bearer ".into()),
                    allowed_hosts: hosts,
                    risk_tier: RiskTier::Medium,
                    expires_at: None,
                    previous_value: None,
                    rotation_grace_until: None,
                    history: vec![],
                    git_repos,
                    rules: vec![PolicyRule {
                        methods: vec!["GET".into(), "POST".into()],
                        path_prefix: "/".into(),
                        action: PolicyAction::Allow,
                        max_ttl_sec: 3600,
                        body_constraints: vec![],
                    }],
                    attachments: vec![],
                }),
            )?;
            println!("Added api_secret `{title}` ({id}).");
            post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
        }
        Commands::ImportEnv {
            path,
            project,
            repo,
            env,
        } => {
            let content = Zeroizing::new(
                fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?,
            );
            let detected_repo = match repo.as_deref() {
                Some("none") => None,
                Some(r) => Some(normalize_repo_str(r)?),
                None => {
                    let parent = match path.parent() {
                        Some(p) if !p.as_os_str().is_empty() => p,
                        _ => Path::new("."),
                    };
                    detect_git_workspace(parent)?.map(|d| d.repo_id)
                }
            };

            let vault_id = store.default_personal_vault_id()?;
            let result = import_dotenv_for_project(
                &mut store,
                &vault_id,
                &content,
                &env,
                detected_repo.as_deref(),
                clean_opt_str(project.as_deref()).as_deref(),
                "imported",
            )?;

            let secret_count = result.api_secrets.len();
            for sec in &result.api_secrets {
                let verb = if sec.updated { "~" } else { "+" };
                println!(
                    "  [{verb}] api_secret `{}` -> hosts={:?} risk={:?}",
                    sec.title, sec.allowed_hosts, sec.risk_tier
                );
            }

            let bundle_count = result.bundle_entries;
            if bundle_count > 0 {
                println!("  [+] env_bundle ({bundle_count} entries)");
            }
            store.append_audit(
                "user",
                "import_env",
                None,
                None,
                None,
                None,
                Some(200),
                &serde_json::json!({ "api_secrets": secret_count, "bundle_entries": bundle_count })
                    .to_string(),
            )?;
            println!(
                "Imported {secret_count} api_secret(s) and {bundle_count} env_bundle variable(s). Repo binding: {}",
                detected_repo.as_deref().unwrap_or("none")
            );
            post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
        }
        Commands::List {
            query,
            project,
            kind,
            env,
            json,
        } => {
            let kind_clean = clean_opt_str(kind.as_deref()).map(|k| normalize_kind_name(&k));
            let items: Vec<_> = store
                .list_summaries(query.as_deref(), env.as_deref())?
                .into_iter()
                .filter(|it| matches_project_filter(it.project.as_deref(), project.as_deref()))
                .filter(|it| match kind_clean.as_deref() {
                    Some(k) => it.kind.eq_ignore_ascii_case(k),
                    None => true,
                })
                .collect();
            print_item_summaries(&items, json)?;
        }
        Commands::Projects { json } => {
            handle_projects_command(&store, json)?;
        }
        Commands::Project { action } => match action {
            ProjectCommands::Create {
                name,
                env,
                repo,
                env_file,
                set_secrets,
                set_public,
                tags,
                json,
            } => {
                handle_project_create(
                    &mut store,
                    &name,
                    &env,
                    repo.as_deref(),
                    env_file.as_deref(),
                    &set_secrets,
                    &set_public,
                    tags,
                    json,
                )?;
                post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
            }
            ProjectCommands::List { json } => {
                handle_projects_command(&store, json)?;
            }
            ProjectCommands::Show {
                name,
                env,
                kind,
                json,
            } => {
                let kind_clean = clean_opt_str(kind.as_deref()).map(|k| normalize_kind_name(&k));
                let items: Vec<_> = store
                    .list_summaries(None, env.as_deref())?
                    .into_iter()
                    .filter(|it| matches_project_filter(it.project.as_deref(), Some(&name)))
                    .filter(|it| match kind_clean.as_deref() {
                        Some(k) => it.kind.eq_ignore_ascii_case(k),
                        None => true,
                    })
                    .collect();
                print_item_summaries(&items, json)?;
            }
            ProjectCommands::Onboard {
                dir,
                project,
                env,
                env_file,
                no_import,
                trust,
                force,
                json,
            } => {
                let mutated = handle_project_onboard_local(
                    &mut store,
                    dir.as_deref(),
                    project.as_deref(),
                    &env,
                    env_file.as_deref(),
                    no_import,
                    trust,
                    force,
                    json,
                )?;
                if mutated {
                    post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
                }
            }
            ProjectCommands::Share {
                name,
                to,
                out,
                drop,
                offline,
                title,
                ttl_hours,
                ttl_sec,
                max_claims,
                share_key,
                no_share_key,
                relay,
                json,
            } => {
                let target = name.trim().to_string();
                if target.is_empty() {
                    bail!("project name cannot be empty");
                }
                if let Some(recipient) = to {
                    run_share_send(
                        &store,
                        &recipient,
                        None,
                        Some(&target),
                        &[],
                        title.as_deref(),
                        ttl_hours,
                        share_key.as_deref(),
                        !no_share_key,
                        relay.as_deref(),
                        json,
                    )?;
                } else if let Some(out_path) = out {
                    let use_share_key = !no_share_key;
                    let res = store.export_protected_share_bytes(
                        None,
                        Some(&target),
                        title.as_deref(),
                        None,
                        share_key.as_deref(),
                        use_share_key,
                    )?;
                    fs::write(&out_path, &res.sealed_bytes)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": true,
                                "project": target,
                                "item_count": res.count,
                                "out": out_path,
                                "fragment_key": res.fragment_key,
                                "share_key": res.share_key,
                            }))?
                        );
                    } else {
                        println!(
                            "Exported {} item(s) for project `{target}` -> {}",
                            res.count,
                            out_path.display()
                        );
                        println!("Share Fragment Key (send out-of-band): {}", res.fragment_key);
                        if let Some(sk) = res.share_key {
                            println!("Share Access Key (send separately)  : {sk}");
                        }
                    }
                } else if drop || offline {
                    run_share_drop(
                        &store,
                        None,
                        Some(&target),
                        &[],
                        title.as_deref(),
                        ttl_sec,
                        max_claims,
                        share_key.as_deref(),
                        !no_share_key,
                        offline,
                        relay.as_deref(),
                        json,
                    )?;
                } else {
                    bail!("specify one share mode: --to <EMAIL>, --out <FILE>, --drop, or --offline");
                }
            }
        },
        Commands::File { action } => {
            let mutates = matches!(
                action,
                FileCommands::Add { .. }
                    | FileCommands::Attach { .. }
                    | FileCommands::Detach { .. }
                    | FileCommands::Rm { .. }
            );
            handle_file_command(&mut store, action)?;
            if mutates {
                post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
            }
        }
        Commands::Trust { dir, env } => {
            let target = dir.unwrap_or_else(|| PathBuf::from("."));
            let tw = store.trust_workspace(&target, Some(&env))?;
            store.append_audit(
                "user",
                "workspace_trusted",
                None,
                None,
                None,
                None,
                Some(200),
                &serde_json::json!({ "repo_id": tw.repo_id, "path": tw.workspace_realpath })
                    .to_string(),
            )?;
            println!(
                "Trusted workspace {} -> {} (default_env={})",
                tw.workspace_realpath, tw.repo_id, tw.default_env
            );
        }
        Commands::Sync { relay, json } => {
            run_sync(&mut store, relay.as_deref(), json)?;
            notify_daemon_reload(&clean_proxy);
        }
        Commands::Share { action } => match action {
            ShareCommands::Export {
                repo,
                project,
                item_ids,
                out,
                title,
                share_key,
                no_share_key,
            } => {
                let (item_ids_opt, norm_repo) =
                    resolve_cli_share_target(repo.as_deref(), project.as_deref(), &item_ids)?;
                let use_share_key = !no_share_key;
                let res = store.export_protected_share_bytes(
                    item_ids_opt.as_deref(),
                    norm_repo.as_deref(),
                    title.as_deref(),
                    None,
                    share_key.as_deref(),
                    use_share_key,
                )?;
                fs::write(&out, &res.sealed_bytes)?;
                println!(
                    "Exported {} item(s) (`{}`) -> {}",
                    res.count,
                    res.title,
                    out.display()
                );
                println!("Share Fragment Key (send out-of-band): {}", res.fragment_key);
                if let Some(sk) = res.share_key {
                    println!("Share Access Key (send separately)  : {sk}");
                }
            }
            ShareCommands::Accept {
                file,
                key,
                share_key,
            } => {
                let sealed = fs::read(&file)?;
                let res = store.accept_share_bytes_with_key(
                    &sealed,
                    &key,
                    share_key.as_deref(),
                )?;
                if let Some(warn) = res.warning {
                    eprintln!("{warn}");
                }
                let target_label = if res.repo_id.is_empty() {
                    res.title
                } else {
                    res.repo_id
                };
                let file_note = if res.imported_blobs > 0 {
                    format!(" ({} encrypted file(s))", res.imported_blobs)
                } else {
                    String::new()
                };
                println!(
                    "Accepted {} shared item(s){file_note} for `{}` into SharedIn vault {}",
                    res.imported_count, target_label, res.vault_id
                );
                post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
            }
            ShareCommands::Pubkey { relay, json } => {
                let relay_url = resolve_cli_relay_url(&store, relay.as_deref());
                let (rt, client) = build_http_client()?;
                let pubkey = publish_share_pubkey_inner(&rt, &client, &relay_url, &store)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "relay_url": relay_url,
                            "pubkey": pubkey,
                        }))?
                    );
                } else {
                    println!("Published share public key to {relay_url}");
                    println!("Account ID : {}", pubkey.account_id);
                    println!("Email      : {}", pubkey.email);
                    println!("Enc PK     : {}", pubkey.enc_public_key_b64);
                    println!("Sign PK    : {}", pubkey.sign_public_key_b64);
                }
            }
            ShareCommands::Send {
                to,
                repo,
                project,
                item_ids,
                title,
                ttl_hours,
                share_key,
                no_share_key,
                relay,
                json,
            } => {
                run_share_send(
                    &store,
                    &to,
                    repo.as_deref(),
                    project.as_deref(),
                    &item_ids,
                    title.as_deref(),
                    ttl_hours,
                    share_key.as_deref(),
                    !no_share_key,
                    relay.as_deref(),
                    json,
                )?;
            }
            ShareCommands::Inbox {
                relay,
                share_key,
                json,
            } => {
                run_share_inbox(&store, relay.as_deref(), share_key.as_deref(), json)?;
            }
            ShareCommands::AcceptInbox {
                share_id,
                all,
                reject,
                share_key,
                relay,
                json,
            } => {
                run_share_accept_inbox(
                    &mut store,
                    share_id.as_deref(),
                    all,
                    reject,
                    share_key.as_deref(),
                    relay.as_deref(),
                    json,
                )?;
                if !reject {
                    post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
                }
            }
            ShareCommands::Drop {
                repo,
                project,
                item_ids,
                title,
                ttl_sec,
                max_claims,
                share_key,
                no_share_key,
                offline,
                relay,
                json,
            } => {
                run_share_drop(
                    &store,
                    repo.as_deref(),
                    project.as_deref(),
                    &item_ids,
                    title.as_deref(),
                    ttl_sec,
                    max_claims,
                    share_key.as_deref(),
                    !no_share_key,
                    offline,
                    relay.as_deref(),
                    json,
                )?;
            }
            ShareCommands::Claim {
                uri_or_id,
                key,
                share_key,
                relay,
                json,
            } => {
                run_share_claim(
                    &mut store,
                    &uri_or_id,
                    key.as_deref(),
                    share_key.as_deref(),
                    relay.as_deref(),
                    json,
                )?;
                post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
            }
            ShareCommands::Limits { relay, json } => {
                run_share_limits(&store, relay.as_deref(), json)?;
            }
        },
        Commands::Run {
            project,
            env,
            raw_inject,
            proxy_connect,
            dir,
            cmd,
        } => {
            let target = dir.unwrap_or_else(|| PathBuf::from("."));
            let resolution =
                store.resolve_workspace_env(&target, project.as_deref(), env.as_deref())?;
            if !resolution.missing_required.is_empty() {
                eprintln!(
                    "kuropass: warning: missing required env key(s) from .kuropass.toml: {}",
                    resolution.missing_required.join(", ")
                );
            }
            let code = exec_with_redactor(
                &mut store,
                &resolution.vars,
                raw_inject,
                proxy_connect,
                &clean_proxy,
                &cmd,
            )?;
            std::process::exit(code);
        }
        Commands::ImportBitwarden {
            path,
            export_password,
        } => {
            let content = Zeroizing::new(
                fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?,
            );
            let (preview, payloads) =
                veyl_store::bitwarden::parse_bitwarden_items(&content, export_password.as_deref())
                    .map_err(|e| anyhow::anyhow!(e))?;
            let vault_id = store.default_personal_vault_id()?;
            for p in payloads {
                store.put_item(&vault_id, None, p)?;
            }
            println!(
                "Imported {} items from Bitwarden ({}) — {} logins ({} with 2FA), {} notes, {} ssh keys.",
                preview.total_items,
                preview.format,
                preview.login_count,
                preview.totp_count,
                preview.note_count,
                preview.ssh_count
            );
            post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
        }
        Commands::ImportSsh {
            ssh_dir,
            dry_run,
            sync,
            relay,
            json,
        } => {
            if dry_run {
                unreachable!();
            }
            let dir = match ssh_dir {
                Some(d) => d,
                None => ssh_import::default_ssh_dir()
                    .ok_or_else(|| anyhow::anyhow!("cannot resolve ~/.ssh directory"))?,
            };
            let res = ssh_import::import_local_ssh_into_vault(&mut store, &dir)
                .map_err(|e| anyhow::anyhow!(e))?;
            if json && !sync {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if !json {
                println!(
                    "Imported {} SSH key(s) and {} host account(s) from {} (skipped {} existing key(s), {} host(s)).",
                    res.imported_keys,
                    res.imported_hosts,
                    res.ssh_dir,
                    res.skipped_keys,
                    res.skipped_hosts
                );
                for t in &res.key_titles {
                    println!("  [+] {t}");
                }
                for a in &res.host_aliases {
                    println!("  [+] SSH 账户 · {a}");
                }
            }
            if sync {
                run_sync(&mut store, relay.as_deref(), json)?;
                notify_daemon_reload(&clean_proxy);
            } else {
                post_write_sync_and_reload(&mut store, &clean_proxy, no_sync);
            }
        }
        Commands::Hook { .. }
        | Commands::HookEnv { .. }
        | Commands::Status { .. }
        | Commands::Doctor { .. }
        | Commands::Mcp { .. }
        | Commands::InstallMcp { .. }
        | Commands::InstallSkill { .. }
        | Commands::Unlock { .. }
        | Commands::Lock
        | Commands::Daemon { .. }
        | Commands::Update { .. }
        | Commands::Init { .. }
        | Commands::Register { .. }
        | Commands::Login { .. }
        | Commands::Passwd { .. }
        | Commands::PasswordCheck { .. }
        | Commands::AuditVerify
        | Commands::InstallChromeHost { .. }
        | Commands::Proxy { .. } => unreachable!(),
    }

    Ok(())
}

fn open_unlock_with_creds(
    db_path: &Path,
    pw_opt: Option<&str>,
) -> Result<(VaultStore, Zeroizing<String>)> {
    let mut store = VaultStore::open(db_path)?;
    if !store.is_initialized()? {
        bail!(
            "vault not initialized at {}; run `kuropass register --email <email>` first",
            db_path.display()
        );
    }
    let password = obtain_master_password(pw_opt, false)?;
    store.unlock(&password)?;
    Ok((store, password))
}

fn open_and_unlock(db_path: &Path, pw_opt: Option<&str>) -> Result<VaultStore> {
    let (store, _) = open_unlock_with_creds(db_path, pw_opt)?;
    Ok(store)
}

fn obtain_master_password(pw_opt: Option<&str>, confirm: bool) -> Result<Zeroizing<String>> {
    obtain_password_prompt(pw_opt, confirm, "Master Password: ", "Confirm Master Password: ")
}

fn obtain_password_prompt(
    pw_opt: Option<&str>,
    confirm: bool,
    prompt1: &str,
    prompt2: &str,
) -> Result<Zeroizing<String>> {
    if let Some(pw) = pw_opt {
        return Ok(Zeroizing::new(pw.to_string()));
    }
    if !std::io::stdin().is_terminal() {
        bail!("KUROPASS_MASTER_PASSWORD or --password required in non-interactive mode");
    }
    let pw = Zeroizing::new(rpassword::prompt_password(prompt1)?);
    if confirm {
        let pw2 = Zeroizing::new(rpassword::prompt_password(prompt2)?);
        if *pw != *pw2 {
            bail!("passwords do not match");
        }
    }
    Ok(pw)
}

fn run_password_check(pw_opt: Option<&str>, email_opt: Option<&str>) -> Result<()> {
    let pw = obtain_password_prompt(pw_opt, false, "Password to check: ", "")?;
    let email_lower = email_opt.map(|e| e.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut inputs: Vec<&str> = vec!["kuropass", "veyl"];
    if !email_lower.is_empty() {
        inputs.push(&email_lower);
        if let Some((local, domain)) = email_lower.split_once('@') {
            if !local.is_empty() {
                inputs.push(local);
            }
            if !domain.is_empty() {
                inputs.push(domain);
            }
        }
    }
    let report = evaluate_password_strength(&pw, &inputs);
    println!(
        "Score: {}/4 ({}) | Length: {} | Crack time: {} | Master policy (>=8 & score>=2): {}",
        report.score,
        report.label,
        report.char_count,
        report.crack_time_display,
        if report.meets_master_policy { "PASS" } else { "FAIL" }
    );
    if let Some(w) = report.warning {
        println!("Warning: {w}");
    }
    for s in report.suggestions {
        println!("Suggestion: {s}");
    }
    Ok(())
}

fn run_register(
    db_path: &Path,
    email: &str,
    relay: &str,
    local_only: bool,
    code_opt: Option<&str>,
    pw_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let email_norm = validate_email(email)?;
    let mut store = VaultStore::open(db_path)?;
    if store.is_initialized()? {
        bail!(
            "vault already initialized at {}; use `kuropass passwd` or reset first",
            db_path.display()
        );
    }

    let password = obtain_master_password(pw_opt, true)?;
    let report = validate_master_password(&password, Some(&email_norm))?;
    if !json_out {
        println!(
            "Password strength: {}/4 ({}, crack estimate: {})",
            report.score, report.label, report.crack_time_display
        );
    }

    let device_name = cli_device_name();
    if local_only {
        let account_id = store.init_account(
            &email_norm,
            &password,
            &device_name,
            std::env::consts::OS,
        )?;
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "account_id": account_id,
                    "email": email_norm,
                    "relay_url": serde_json::Value::Null,
                    "db_path": db_path,
                }))?
            );
        } else {
            println!("Initialized local KuroPass vault at {}", db_path.display());
            println!("Account ID : {account_id}");
        }
        return Ok(());
    }

    let clean_relay = relay.trim().trim_end_matches('/').to_string();
    let rt = tokio::runtime::Runtime::new()?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;

    let health_json: serde_json::Value = rt.block_on(async {
        let resp = client
            .get(format!("{clean_relay}/_veyl/sync/health"))
            .send()
            .await
            .context("failed to reach relay health endpoint")?;
        if !resp.status().is_success() {
            bail!("relay health check failed: HTTP {}", resp.status());
        }
        resp.json::<serde_json::Value>()
            .await
            .context("invalid relay health JSON")
    })?;

    let requires_otp = health_json["email_verification_required"]
        .as_bool()
        .unwrap_or(false);
    let verification_code = if requires_otp {
        if let Some(c) = code_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(c.to_string())
        } else {
            rt.block_on(async {
                let resp = client
                    .post(format!("{clean_relay}/_veyl/auth/send-code"))
                    .json(&serde_json::json!({
                        "email": email_norm,
                        "purpose": "register",
                    }))
                    .send()
                    .await
                    .context("failed to request email verification code")?;
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                if !st.is_success() {
                    bail!("send-code failed (HTTP {st}): {txt}");
                }
                Ok(())
            })?;
            if !std::io::stdin().is_terminal() {
                bail!("--code required when email_verification_required is true in non-interactive mode");
            }
            print!("6-digit verification code sent to {email_norm}: ");
            std::io::stdout().flush()?;
            let mut buf = String::new();
            std::io::stdin().read_line(&mut buf)?;
            Some(buf.trim().to_string())
        }
    } else {
        None
    };

    let account_id = store.init_account(
        &email_norm,
        &password,
        &device_name,
        std::env::consts::OS,
    )?;
    let exp = store.export_sync_state(true)?;

    let reg_res: Result<serde_json::Value> = rt.block_on(async {
        let resp = client
            .post(format!("{clean_relay}/_veyl/auth/register"))
            .json(&serde_json::json!({
                "bundle": exp.bundle,
                "auth_token_b64": exp.auth_token_b64,
                "verification_code": verification_code,
                "vaults": exp.vaults,
                "items": exp.items,
            }))
            .send()
            .await
            .context("failed to reach relay register endpoint")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!("relay registration failed (HTTP {st}): {body}");
        }
        serde_json::from_str(&body).context("invalid register response JSON")
    });

    let reg_json = match reg_res {
        Ok(v) => v,
        Err(e) => {
            let _ = store.reset_local_vault();
            return Err(e);
        }
    };

    let accepted = parse_accepted_pairs(&reg_json["accepted"]);
    let cursor = reg_json["cursor"].as_i64();
    store.set_sync_relay_url(&clean_relay)?;
    store.mark_items_synced(&accepted, cursor)?;
    publish_share_pubkey_best_effort(&rt, &client, &clean_relay, &store);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "account_id": account_id,
                "email": email_norm,
                "relay_url": clean_relay,
                "cursor": cursor,
                "db_path": db_path,
            }))?
        );
    } else {
        println!("Registered KuroPass account with zero-knowledge cloud sync!");
        println!("Account ID : {account_id}");
        println!("Email      : {email_norm}");
        println!("Relay URL  : {clean_relay}");
    }
    Ok(())
}

fn cli_device_name() -> String {
    for key in ["KUROPASS_DEVICE_NAME", "HOST", "HOSTNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "LocalDevice".to_string()
}

fn attach_device_headers(
    mut req: reqwest::RequestBuilder,
    device_id: Option<&str>,
    device_name: Option<&str>,
    platform: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(id) = device_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("X-Veyl-Device", id);
        if let Some(name) = device_name.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("X-Veyl-Device-Name", name);
        }
        if let Some(plat) = platform.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("X-Veyl-Platform", plat);
        }
    }
    req
}

fn build_http_client() -> Result<(tokio::runtime::Runtime, reqwest::Client)> {
    let rt = tokio::runtime::Runtime::new()?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()?;
    Ok((rt, client))
}

fn resolve_cli_relay_url(store: &VaultStore, override_relay: Option<&str>) -> String {
    if let Some(ov) = override_relay.map(str::trim).filter(|s| !s.is_empty()) {
        return ov.trim_end_matches('/').to_string();
    }
    if let Ok(meta) = store.get_sync_meta() {
        if let Some(url) = meta.relay_url.map(|u| u.trim().trim_end_matches('/').to_string()) {
            if !url.is_empty() {
                return url;
            }
        }
    }
    DEFAULT_RELAY_URL.to_string()
}

fn parse_accepted_pairs(val: &serde_json::Value) -> Vec<(String, u64)> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let a = p.as_array()?;
                    if a.len() == 2 {
                        Some((a[0].as_str()?.to_string(), a[1].as_u64()?))
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn publish_share_pubkey_inner(
    rt: &tokio::runtime::Runtime,
    client: &reqwest::Client,
    relay: &str,
    store: &VaultStore,
) -> Result<AccountSharePubkeyBundle> {
    let (pubkey, auth_token_b64) = store.export_share_pubkey_bundle()?;
    let clean_relay = relay.trim().trim_end_matches('/');
    rt.block_on(async {
        let resp = client
            .post(format!("{clean_relay}/_veyl/shares/pubkey"))
            .header("X-Veyl-Account", &pubkey.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .json(&pubkey)
            .send()
            .await
            .context("failed to reach relay pubkey endpoint")?;
        let st = resp.status();
        if !st.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("publish share pubkey failed (HTTP {st}): {body}");
        }
        Ok(())
    })?;
    Ok(pubkey)
}

fn publish_share_pubkey_best_effort(
    rt: &tokio::runtime::Runtime,
    client: &reqwest::Client,
    relay: &str,
    store: &VaultStore,
) {
    let _ = publish_share_pubkey_inner(rt, client, relay, store);
}

fn run_login(
    db_path: &Path,
    email: &str,
    relay: &str,
    pw_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let email_norm = validate_email(email)?;
    let mut store = VaultStore::open(db_path)?;
    if store.is_initialized()? {
        bail!(
            "vault already initialized at {}; remove or pass a different --db to login to another account",
            db_path.display()
        );
    }

    let clean_relay = relay.trim().trim_end_matches('/').to_string();
    let (rt, client) = build_http_client()?;

    let pre: serde_json::Value = rt.block_on(async {
        let resp = client
            .post(format!("{clean_relay}/_veyl/sync/prelogin"))
            .json(&serde_json::json!({ "email": email_norm }))
            .send()
            .await
            .context("failed to reach relay prelogin endpoint")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!("relay prelogin failed (HTTP {st}): {body}");
        }
        serde_json::from_str(&body).context("invalid prelogin JSON")
    })?;

    let salt_b64 = pre["account_salt_b64"]
        .as_str()
        .context("missing account_salt_b64")?;
    let salt_vec = STANDARD
        .decode(salt_b64.trim())
        .context("invalid account_salt_b64")?;
    let account_salt: [u8; 32] = salt_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("account_salt must be 32 bytes"))?;
    let kdf_json = pre["kdf_params_json"]
        .as_str()
        .context("missing kdf_params_json")?;
    let kdf_params: KdfParams = serde_json::from_str(kdf_json)?;

    let password = obtain_master_password(pw_opt, false)?;

    let derived = derive_account_keys(
        &password,
        &email_norm,
        &account_salt,
        &kdf_params,
        None,
    )?;
    let auth_token_b64 = STANDARD.encode(derived.server_auth_key.0);

    let device_name = cli_device_name();
    let device_id = uuid::Uuid::now_v7().to_string();

    let login_json: serde_json::Value = rt.block_on(async {
        let resp = client
            .post(format!("{clean_relay}/_veyl/sync/login"))
            .json(&serde_json::json!({
                "email": email_norm,
                "auth_token_b64": auth_token_b64,
                "device_id": &device_id,
                "device_name": &device_name,
                "platform": std::env::consts::OS,
            }))
            .send()
            .await
            .context("failed to reach relay login endpoint")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!("relay login failed (HTTP {st}): {body}");
        }
        serde_json::from_str(&body).context("invalid login JSON")
    })?;

    let bundle: SyncAccountBundle = serde_json::from_value(login_json["account"].clone())?;
    let vaults: Vec<SyncVaultRecord> = serde_json::from_value(login_json["vaults"].clone())?;
    let items: Vec<SyncItemRecord> = serde_json::from_value(login_json["items"].clone())?;
    let cursor = login_json["cursor"].as_i64().unwrap_or(0);

    let imported_items = store.import_remote_account_bundle_with_device_id(
        &bundle,
        &vaults,
        &items,
        cursor,
        &password,
        &device_name,
        std::env::consts::OS,
        Some(&clean_relay),
        Some(&device_id),
    )?;
    publish_share_pubkey_best_effort(&rt, &client, &clean_relay, &store);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "account_id": bundle.account_id,
                "email": bundle.email,
                "device_id": device_id,
                "relay_url": clean_relay,
                "imported_items": imported_items,
                "vault_count": vaults.len(),
                "cursor": cursor,
                "db_path": db_path,
            }))?
        );
    } else {
        println!("Logged into KuroPass account `{}` via {}", bundle.email, clean_relay);
        println!("Account ID     : {}", bundle.account_id);
        println!("Imported items : {imported_items} across {} vault(s) (cursor={cursor})", vaults.len());
    }
    Ok(())
}

fn run_sync(store: &mut VaultStore, relay_opt: Option<&str>, json_out: bool) -> Result<()> {
    run_sync_inner(store, relay_opt, json_out, false)
}

fn run_sync_inner(
    store: &mut VaultStore,
    relay_opt: Option<&str>,
    json_out: bool,
    quiet: bool,
) -> Result<()> {
    let relay = resolve_cli_relay_url(store, relay_opt);
    store.set_sync_relay_url(&relay)?;
    let (rt, client) = build_http_client()?;
    let mut meta = store.get_sync_meta()?;
    let device_name = cli_device_name();
    let mut pushed_count = 0usize;

    if meta.cursor == 0 {
        let full = store.export_sync_state(true)?;
        let req_device_name = full
            .device_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&device_name);
        let req_platform = full
            .platform
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(std::env::consts::OS);
        let bj: serde_json::Value = rt.block_on(async {
            let resp = client
                .post(format!("{relay}/_veyl/sync/bootstrap"))
                .json(&serde_json::json!({
                    "bundle": full.bundle,
                    "auth_token_b64": full.auth_token_b64,
                    "vaults": full.vaults,
                    "items": full.items,
                    "device_id": full.device_id,
                    "device_name": req_device_name,
                    "platform": req_platform,
                }))
                .send()
                .await
                .context("failed to reach relay bootstrap endpoint")?;
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if !st.is_success() {
                bail!("relay bootstrap failed (HTTP {st}): {body}");
            }
            serde_json::from_str(&body).context("invalid bootstrap JSON")
        })?;
        let accepted = parse_accepted_pairs(&bj["accepted"]);
        let cursor = bj["cursor"].as_i64();
        pushed_count = accepted.len();
        store.mark_items_synced(&accepted, cursor)?;
    } else {
        let dirty = store.export_sync_state(false)?;
        if !dirty.items.is_empty() {
            let push_items: Vec<serde_json::Value> = dirty
                .items
                .iter()
                .map(|it| {
                    let expected_base = if it.revision > 1 { it.revision - 1 } else { 0 };
                    serde_json::json!({
                        "item": it,
                        "expected_base_revision": expected_base,
                    })
                })
                .collect();
            let pj: serde_json::Value = rt.block_on(async {
                let req = client
                    .post(format!("{relay}/_veyl/sync/push"))
                    .header("X-Veyl-Account", &dirty.account_id)
                    .header("X-Veyl-Auth", &dirty.auth_token_b64);
                let resp = attach_device_headers(
                    req,
                    dirty.device_id.as_deref(),
                    dirty.device_name.as_deref().or(Some(&device_name)),
                    dirty.platform.as_deref().or(Some(std::env::consts::OS)),
                )
                .json(&serde_json::json!({
                    "vaults": dirty.vaults,
                    "items": push_items,
                }))
                .send()
                .await
                .context("failed to reach relay push endpoint")?;
                let st = resp.status();
                let body = resp.text().await.unwrap_or_default();
                if !st.is_success() {
                    bail!("relay push failed (HTTP {st}): {body}");
                }
                serde_json::from_str(&body).context("invalid push JSON")
            })?;
            let conflicts: Vec<SyncItemRecord> =
                serde_json::from_value(pj["conflicts"].clone()).unwrap_or_default();
            if !conflicts.is_empty() {
                store.apply_remote_sync_items(&[], &conflicts, meta.cursor, &device_name)?;
            }
            let accepted = parse_accepted_pairs(&pj["accepted"]);
            pushed_count = accepted.len();
            store.mark_items_synced(&accepted, None)?;
        }
    }

    meta = store.get_sync_meta()?;
    let full = store.export_sync_state(true)?;
    let pull_json: serde_json::Value = rt.block_on(async {
        let req = client
            .get(format!("{relay}/_veyl/sync/pull?since={}", meta.cursor))
            .header("X-Veyl-Account", &full.account_id)
            .header("X-Veyl-Auth", &full.auth_token_b64);
        let resp = attach_device_headers(
            req,
            full.device_id.as_deref(),
            full.device_name.as_deref().or(Some(&device_name)),
            full.platform.as_deref().or(Some(std::env::consts::OS)),
        )
        .send()
        .await
        .context("failed to reach relay pull endpoint")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!("relay pull failed (HTTP {st}): {body}");
        }
        serde_json::from_str(&body).context("invalid pull JSON")
    })?;

    let remote_vaults: Vec<SyncVaultRecord> =
        serde_json::from_value(pull_json["vaults"].clone()).unwrap_or_default();
    let remote_items: Vec<SyncItemRecord> =
        serde_json::from_value(pull_json["items"].clone()).unwrap_or_default();
    let pull_cursor = pull_json["cursor"].as_i64().unwrap_or(meta.cursor);
    let applied_res = if !remote_items.is_empty() || !remote_vaults.is_empty() {
        store.apply_remote_sync_items(&remote_vaults, &remote_items, pull_cursor, &device_name)?
    } else {
        store.mark_items_synced(&[], Some(pull_cursor))?;
        SyncApplyResult {
            applied: 0,
            deleted: 0,
            conflicts: vec![],
        }
    };

    let (blobs_pushed, blobs_pulled) = sync_blobs_with_relay(
        &rt,
        &client,
        &relay,
        &full.account_id,
        &full.auth_token_b64,
        store,
    )?;

    publish_share_pubkey_best_effort(&rt, &client, &relay, store);

    if json_out && !quiet {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "relay_url": relay,
                "pushed": pushed_count,
                "pulled": applied_res.applied,
                "deleted": applied_res.deleted,
                "conflicts": applied_res.conflicts.len(),
                "blobs_pushed": blobs_pushed,
                "blobs_pulled": blobs_pulled,
                "cursor": pull_cursor,
            }))?
        );
    } else if !quiet {
        println!(
            "Synced with {relay}: pushed={pushed_count}, pulled={}, deleted={}, blobs_pushed={blobs_pushed}, blobs_pulled={blobs_pulled}, cursor={pull_cursor}",
            applied_res.applied, applied_res.deleted
        );
    }
    Ok(())
}

fn fetch_share_inbox_raw(
    rt: &tokio::runtime::Runtime,
    client: &reqwest::Client,
    relay: &str,
    account_id: &str,
    auth_token_b64: &str,
) -> Result<Vec<serde_json::Value>> {
    let inbox_json: serde_json::Value = rt.block_on(async {
        let resp = client
            .get(format!("{relay}/_veyl/shares/inbox"))
            .header("X-Veyl-Account", account_id)
            .header("X-Veyl-Auth", auth_token_b64)
            .send()
            .await
            .context("failed to reach relay inbox endpoint")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!(
                "{}",
                veyl_proxy::format_relay_share_error(
                    st.as_u16(),
                    &body,
                    "读取分享收件箱失败"
                )
            );
        }
        serde_json::from_str(&body).context("invalid inbox JSON")
    })?;
    Ok(inbox_json["shares"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}

fn ack_share_inbox_raw(
    rt: &tokio::runtime::Runtime,
    client: &reqwest::Client,
    relay: &str,
    account_id: &str,
    auth_token_b64: &str,
    share_id: &str,
    action: &str,
) -> Result<()> {
    rt.block_on(async {
        let resp = client
            .post(format!("{relay}/_veyl/shares/inbox/{share_id}/ack"))
            .header("X-Veyl-Account", account_id)
            .header("X-Veyl-Auth", auth_token_b64)
            .json(&serde_json::json!({ "action": action }))
            .send()
            .await
            .context("failed to acknowledge inbox share")?;
        let st = resp.status();
        if !st.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "{}",
                veyl_proxy::format_relay_share_error(
                    st.as_u16(),
                    &body,
                    "确认分享收件箱失败"
                )
            );
        }
        Ok(())
    })
}

fn resolve_cli_share_target(
    repo_opt: Option<&str>,
    project_opt: Option<&str>,
    item_ids: &[String],
) -> Result<(Option<Vec<String>>, Option<String>)> {
    let clean_proj = project_opt.map(str::trim).filter(|s| !s.is_empty());
    let clean_repo = repo_opt.map(str::trim).filter(|s| !s.is_empty());
    if clean_proj.is_some() && clean_repo.is_some() {
        bail!("pass either --project or --repo, not both");
    }
    let target = match (clean_proj, clean_repo) {
        (Some(p), None) => Some(p.to_string()),
        (None, Some(r)) => Some(normalize_repo_str(r)?),
        _ => None,
    };
    let clean_items: Vec<String> = item_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean_items.is_empty() {
        return Ok((Some(clean_items), target));
    }
    if target.is_some() {
        return Ok((None, target));
    }
    bail!("provide `--item <ITEM_ID>`, `--project <PROJECT>`, or `--repo <REPO_ID>`");
}

fn parse_share_claim_input(
    uri_or_id: &str,
) -> Result<(String, Option<String>, Option<String>, Option<String>)> {
    let trimmed = uri_or_id.trim();
    let (raw_left, frag_from_uri) = match trimmed.split_once('#') {
        Some((l, f)) => (
            l.trim(),
            Some(f.trim().to_string()).filter(|s| !s.is_empty()),
        ),
        None => (trimmed, None),
    };

    if raw_left.starts_with("http://") || raw_left.starts_with("https://") {
        let parsed = reqwest::Url::parse(raw_left).context("invalid share web URL")?;
        let mut id_param: Option<String> = None;
        let mut relay_param: Option<String> = None;
        let mut key_param: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.as_ref() {
                "id" => id_param = Some(val.to_string()),
                "relay" => relay_param = Some(val.trim_end_matches('/').to_string()),
                "k" | "share_key" => key_param = Some(val.to_string()),
                _ => {}
            }
        }
        let share_id = id_param
            .or_else(|| {
                parsed
                    .path_segments()
                    .and_then(|mut s| s.next_back())
                    .filter(|seg| !seg.is_empty() && !seg.ends_with(".html"))
                    .map(ToString::to_string)
            })
            .context("missing `id` query parameter in share URL")?;
        let inferred_relay = relay_param.or_else(|| {
            let host = parsed.host_str()?;
            if host.eq_ignore_ascii_case("kuropass.com")
                || host.eq_ignore_ascii_case("www.kuropass.com")
            {
                return Some("https://sync.kuropass.com".to_string());
            }
            let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            Some(format!("{}://{host}{port_part}", parsed.scheme()))
        });
        return Ok((share_id, frag_from_uri, inferred_relay, key_param));
    }

    if raw_left.starts_with("kuropass://share/") {
        let parsed = reqwest::Url::parse(raw_left).context("invalid kuropass:// share link")?;
        let share_id = parsed.path().trim_matches('/').to_string();
        if share_id.is_empty() {
            bail!("missing share_id in kuropass:// share link");
        }
        let mut relay_param: Option<String> = None;
        let mut key_param: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.as_ref() {
                "relay" => relay_param = Some(val.trim_end_matches('/').to_string()),
                "k" | "share_key" => key_param = Some(val.to_string()),
                _ => {}
            }
        }
        return Ok((share_id, frag_from_uri, relay_param, key_param));
    }

    let share_id = raw_left.trim_matches('/').to_string();
    if share_id.is_empty() {
        bail!("invalid share URI or share_id");
    }
    Ok((share_id, frag_from_uri, None, None))
}

#[allow(clippy::too_many_arguments)]
fn run_share_send(
    store: &VaultStore,
    to_email: &str,
    repo_opt: Option<&str>,
    project_opt: Option<&str>,
    item_ids: &[String],
    title_opt: Option<&str>,
    ttl_hours: Option<u64>,
    share_key_opt: Option<&str>,
    use_share_key: bool,
    relay_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let recipient_norm = validate_email(to_email)?;
    let (item_ids_opt, norm_repo) = resolve_cli_share_target(repo_opt, project_opt, item_ids)?;
    let relay = resolve_cli_relay_url(store, relay_opt);
    let (rt, client) = build_http_client()?;

    let (sender_pub, auth_token_b64) = store.export_share_pubkey_bundle()?;
    publish_share_pubkey_inner(&rt, &client, &relay, store)?;

    let lookup_json: serde_json::Value = rt.block_on(async {
        let mut req_url = reqwest::Url::parse(&format!("{relay}/_veyl/shares/pubkey"))?;
        req_url.query_pairs_mut().append_pair("email", &recipient_norm);
        let resp = client
            .get(req_url)
            .header("X-Veyl-Account", &sender_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .send()
            .await
            .context("failed to lookup recipient share pubkey")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!(
                "{}",
                veyl_proxy::format_relay_share_error(
                    st.as_u16(),
                    &body,
                    "查询接收方公钥失败"
                )
            );
        }
        serde_json::from_str(&body).context("invalid pubkey lookup JSON")
    })?;
    let recipient_pub: AccountSharePubkeyBundle =
        serde_json::from_value(lookup_json["pubkey"].clone())?;

    let expires_at = ttl_hours.map(|h| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        now + (h.max(1) as i64) * 3600
    });

    let (sealed, resolved_key) = store.seal_direct_share_with_key(
        item_ids_opt.as_deref(),
        norm_repo.as_deref(),
        title_opt,
        expires_at,
        share_key_opt,
        use_share_key,
        &recipient_pub,
    )?;

    let send_resp: serde_json::Value = rt.block_on(async {
        let resp = client
            .post(format!("{relay}/_veyl/shares/send"))
            .header("X-Veyl-Account", &sender_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .json(&serde_json::json!({
                "share_id": sealed.share_id,
                "recipient_email": recipient_norm,
                "sealed_b64": sealed.sealed_b64,
                "sender_sig_b64": sealed.sender_sig_b64,
                "expires_at": sealed.expires_at,
            }))
            .send()
            .await
            .context("failed to post direct share to relay")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!(
                "{}",
                veyl_proxy::format_relay_share_error(
                    st.as_u16(),
                    &body,
                    "发送端到端加密分享失败"
                )
            );
        }
        serde_json::from_str(&body).context("invalid send share JSON")
    })?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "share_id": send_resp["share_id"],
                "share_scope": sealed.share_scope,
                "repo_id": sealed.repo_id,
                "title": sealed.title,
                "item_count": sealed.item_count,
                "recipient_email": sealed.recipient_email,
                "recipient_account_id": sealed.recipient_account_id,
                "requires_share_key": sealed.requires_share_key,
                "share_key": resolved_key,
                "relay_url": relay,
            }))?
        );
    } else {
        println!(
            "Sent E2EE share `{}` ({} item(s), `{}`) to `{}` via {}",
            sealed.share_id, sealed.item_count, sealed.title, sealed.recipient_email, relay
        );
        if let Some(sk) = resolved_key {
            println!("Share Access Key (send separately): {sk}");
        }
    }
    Ok(())
}

fn run_share_inbox(
    store: &VaultStore,
    relay_opt: Option<&str>,
    share_key_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let relay = resolve_cli_relay_url(store, relay_opt);
    let (rt, client) = build_http_client()?;
    let (my_pub, auth_token_b64) = store.export_share_pubkey_bundle()?;
    publish_share_pubkey_best_effort(&rt, &client, &relay, store);

    let raw_shares =
        fetch_share_inbox_raw(&rt, &client, &relay, &my_pub.account_id, &auth_token_b64)?;
    let mut previews = Vec::new();
    let mut errors = Vec::new();

    for entry in &raw_shares {
        let Some(sid) = entry["share_id"].as_str() else {
            continue;
        };
        let Some(sender_acct) = entry["sender_account_id"].as_str() else {
            continue;
        };
        let Some(sender_email) = entry["sender_email"].as_str() else {
            continue;
        };
        let Some(sender_pk) = entry["sender_sign_pk_b64"].as_str() else {
            continue;
        };
        let Some(sealed_b64) = entry["sealed_b64"].as_str() else {
            continue;
        };
        let Some(sender_sig) = entry["sender_sig_b64"].as_str() else {
            continue;
        };

        match store.preview_direct_share_with_key(
            sid,
            sender_acct,
            sender_email,
            sender_pk,
            sealed_b64,
            sender_sig,
            share_key_opt,
        ) {
            Ok(p) => previews.push(p),
            Err(e) => errors.push(serde_json::json!({ "share_id": sid, "error": e.to_string() })),
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "relay_url": relay,
                "shares": previews,
                "invalid": errors,
            }))?
        );
    } else if previews.is_empty() {
        println!("Inbox on {relay} is empty.");
        for err in errors {
            eprintln!("Ignored unverified share: {err}");
        }
    } else {
        println!("Verified E2EE shares waiting on {relay}:");
        for p in &previews {
            let lock_tag = if p.requires_share_key && !p.unlocked {
                " [LOCKED - pass --share-key <KEY>]"
            } else {
                ""
            };
            println!(
                "  [{}] from {} | title={} | repo={} | items={} | vars={:?} | hosts={:?}{}",
                p.share_id,
                p.sender_email,
                p.title,
                p.repo_id,
                p.item_count,
                p.env_vars,
                p.allowed_hosts,
                lock_tag
            );
            if let Some(ref w) = p.warning {
                println!("      {w}");
            }
        }
    }
    Ok(())
}

fn run_share_accept_inbox(
    store: &mut VaultStore,
    share_id_opt: Option<&str>,
    all: bool,
    reject: bool,
    share_key_opt: Option<&str>,
    relay_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    if share_id_opt.is_none() && !all {
        bail!("provide <SHARE_ID> or pass --all");
    }
    let relay = resolve_cli_relay_url(store, relay_opt);
    let (rt, client) = build_http_client()?;
    let (my_pub, auth_token_b64) = store.export_share_pubkey_bundle()?;
    let raw_shares =
        fetch_share_inbox_raw(&rt, &client, &relay, &my_pub.account_id, &auth_token_b64)?;

    let selected: Vec<&serde_json::Value> = if let Some(target_id) = share_id_opt {
        let clean = target_id.trim();
        let found: Vec<&serde_json::Value> = raw_shares
            .iter()
            .filter(|e| e["share_id"].as_str() == Some(clean))
            .collect();
        if found.is_empty() {
            bail!("share `{clean}` not found in inbox");
        }
        found
    } else {
        raw_shares.iter().collect()
    };

    let mut results = Vec::new();
    for entry in selected {
        let sid = entry["share_id"].as_str().context("missing share_id")?;
        if reject {
            ack_share_inbox_raw(
                &rt,
                &client,
                &relay,
                &my_pub.account_id,
                &auth_token_b64,
                sid,
                "reject",
            )?;
            results.push(serde_json::json!({ "share_id": sid, "action": "reject" }));
            if !json_out {
                println!("Rejected share `{sid}`.");
            }
            continue;
        }

        let res = store.accept_direct_share_with_key(
            sid,
            entry["sender_account_id"]
                .as_str()
                .context("missing sender_account_id")?,
            entry["sender_email"].as_str().context("missing sender_email")?,
            entry["sender_sign_pk_b64"]
                .as_str()
                .context("missing sender_sign_pk_b64")?,
            entry["sealed_b64"].as_str().context("missing sealed_b64")?,
            entry["sender_sig_b64"]
                .as_str()
                .context("missing sender_sig_b64")?,
            share_key_opt,
        )?;
        ack_share_inbox_raw(
            &rt,
            &client,
            &relay,
            &my_pub.account_id,
            &auth_token_b64,
            sid,
            "accept",
        )?;

        if !json_out {
            if let Some(ref w) = res.warning {
                eprintln!("{w}");
            }
            let target_label = if res.repo_id.is_empty() {
                &res.title
            } else {
                &res.repo_id
            };
            println!(
                "Accepted `{sid}`: imported {} item(s) for `{}` into SharedIn vault {}",
                res.imported_count, target_label, res.vault_id
            );
        }
        results.push(serde_json::to_value(&res)?);
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "relay_url": relay,
                "results": results,
            }))?
        );
    }
    Ok(())
}

fn run_share_limits(
    store: &VaultStore,
    relay_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let relay = resolve_cli_relay_url(store, relay_opt);
    let (rt, client) = build_http_client()?;
    let (my_pub, auth_token_b64) = store.export_share_pubkey_bundle()?;
    let decoded: serde_json::Value = rt.block_on(async {
        let resp = client
            .get(format!("{relay}/_veyl/devices"))
            .header("X-Veyl-Account", &my_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .send()
            .await
            .context("failed to fetch relay share limits")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!(
                "{}",
                veyl_proxy::format_relay_share_error(
                    st.as_u16(),
                    &body,
                    "读取分享套餐上限失败"
                )
            );
        }
        serde_json::from_str(&body).context("invalid devices JSON")
    })?;
    let tier = decoded["tier"].as_str().unwrap_or("").trim().to_ascii_lowercase();
    let max_ttl = decoded["max_share_ttl_sec"].as_i64().or_else(|| {
        if tier.is_empty() {
            None
        } else if tier == "free" {
            Some(7 * 86_400)
        } else {
            Some(30 * 86_400)
        }
    });
    let max_claims = decoded["max_share_claims"].as_i64().or_else(|| {
        if tier.is_empty() {
            None
        } else if tier == "free" {
            Some(5)
        } else {
            Some(100)
        }
    });
    let max_bytes = decoded["max_share_payload_bytes"].as_u64().or_else(|| {
        if tier.is_empty() {
            None
        } else if tier == "free" {
            Some(5 * 1024 * 1024)
        } else {
            Some(64 * 1024 * 1024)
        }
    });
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "relay_url": relay,
                "tier": tier,
                "max_share_ttl_sec": max_ttl,
                "max_share_claims": max_claims,
                "max_share_payload_bytes": max_bytes,
            }))?
        );
    } else {
        println!("Relay Share Limits ({relay}):");
        println!("  Tier            : {}", if tier.is_empty() { "unknown" } else { &tier });
        println!(
            "  Max TTL         : {}",
            max_ttl.map(|s| format!("{s}s ({}d)", s / 86_400)).unwrap_or_else(|| "-".into())
        );
        println!(
            "  Max Claims      : {}",
            max_claims.map(|c| c.to_string()).unwrap_or_else(|| "-".into())
        );
        println!(
            "  Max Payload B64 : {}",
            max_bytes.map(format_bytes).unwrap_or_else(|| "-".into())
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_share_drop(
    store: &VaultStore,
    repo_opt: Option<&str>,
    project_opt: Option<&str>,
    item_ids: &[String],
    title_opt: Option<&str>,
    ttl_sec: i64,
    max_claims: i64,
    share_key_opt: Option<&str>,
    use_share_key: bool,
    offline: bool,
    relay_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let (item_ids_opt, norm_repo) = resolve_cli_share_target(repo_opt, project_opt, item_ids)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let clamped_ttl = ttl_sec.clamp(60, 2_592_000);
    let clamped_claims = max_claims.clamp(1, 100);
    let exported = store.export_protected_share_bytes(
        item_ids_opt.as_deref(),
        norm_repo.as_deref(),
        title_opt,
        Some(now + clamped_ttl),
        share_key_opt,
        use_share_key,
    )?;

    if offline {
        let sealed_b64u =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&exported.sealed_bytes);
        let deep_link = format!("kuropass://share-inline#{sealed_b64u}.{}", exported.fragment_key);
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "mode": "offline",
                    "deep_link": deep_link,
                    "fragment_key": exported.fragment_key,
                    "share_key": exported.share_key,
                    "requires_share_key": use_share_key,
                    "share_scope": exported.share_scope,
                    "repo_id": exported.repo_id,
                    "title": exported.title,
                    "item_count": exported.count,
                    "expires_at": exported.expires_at,
                    "max_claims": 0,
                }))?
            );
        } else {
            println!(
                "Created offline share link ({} item(s), `{}`):",
                exported.count, exported.title
            );
            println!("App Link         : {deep_link}");
            if let Some(sk) = exported.share_key {
                println!("Share Access Key : {sk}");
            }
            println!("Note             : Zero relay upload; ciphertext and fragment key stay client-side.");
        }
        return Ok(());
    }

    let sealed_b64 = STANDARD.encode(&exported.sealed_bytes);
    let relay = resolve_cli_relay_url(store, relay_opt);
    let (rt, client) = build_http_client()?;
    let (my_pub, auth_token_b64) = store.export_share_pubkey_bundle()?;

    let resp_json: serde_json::Value = rt.block_on(async {
        let resp = client
            .post(format!("{relay}/_veyl/shares/drop"))
            .header("X-Veyl-Account", &my_pub.account_id)
            .header("X-Veyl-Auth", &auth_token_b64)
            .json(&serde_json::json!({
                "sealed_b64": sealed_b64,
                "ttl_sec": clamped_ttl,
                "max_claims": clamped_claims,
            }))
            .send()
            .await
            .context("failed to create zero-knowledge share drop")?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!(
                "{}",
                veyl_proxy::format_relay_share_error(
                    st.as_u16(),
                    &body,
                    "创建云端加密分享链接失败"
                )
            );
        }
        serde_json::from_str(&body).context("invalid share drop JSON")
    })?;

    let share_id = resp_json["share_id"].as_str().context("missing share_id")?;
    let (web_url, uri) = build_share_drop_links(&relay, share_id, &exported.fragment_key)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "share_id": share_id,
                "uri": uri,
                "web_url": web_url,
                "fragment_key": exported.fragment_key,
                "share_key": exported.share_key,
                "requires_share_key": use_share_key,
                "share_scope": exported.share_scope,
                "repo_id": exported.repo_id,
                "title": exported.title,
                "item_count": exported.count,
                "expires_at": resp_json["expires_at"],
                "max_claims": resp_json["max_claims"],
                "relay_url": relay,
            }))?
        );
    } else {
        println!(
            "Created zero-knowledge share drop ({} item(s), `{}`):",
            exported.count, exported.title
        );
        println!("Web Link         : {web_url}");
        println!("App Link         : {uri}");
        if let Some(sk) = exported.share_key {
            println!("Share Access Key : {sk}");
        }
        println!("Note             : `#fragment` and Share Access Key never touch the relay server.");
    }
    Ok(())
}

fn build_share_drop_links(
    relay: &str,
    share_id: &str,
    fragment_key: &str,
) -> Result<(String, String)> {
    let clean_relay = relay.trim().trim_end_matches('/');
    let is_custom_relay =
        !clean_relay.is_empty() && !clean_relay.eq_ignore_ascii_case("https://sync.kuropass.com");

    let mut web_url = reqwest::Url::parse("https://kuropass.com/share.html")
        .context("failed to construct share web URL")?;
    {
        let mut qp = web_url.query_pairs_mut();
        qp.append_pair("id", share_id);
        if is_custom_relay {
            qp.append_pair("relay", clean_relay);
        }
    }
    web_url.set_fragment(Some(fragment_key));

    let mut app_url = reqwest::Url::parse(&format!("kuropass://share/{share_id}"))
        .context("failed to construct kuropass:// share link")?;
    if is_custom_relay {
        app_url.query_pairs_mut().append_pair("relay", clean_relay);
    }
    app_url.set_fragment(Some(fragment_key));

    Ok((web_url.to_string(), app_url.to_string()))
}

fn run_share_claim(
    store: &mut VaultStore,
    uri_or_id: &str,
    key_opt: Option<&str>,
    share_key_opt: Option<&str>,
    relay_opt: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let parsed = veyl_proxy::parse_share_link_or_snippet(uri_or_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let (share_id_opt, remaining_claims, sealed_bytes, frag_from_uri, key_from_uri) = match parsed {
        veyl_proxy::ParsedShareLink::InlineArchive {
            sealed_b64,
            fragment_key,
            share_key,
        } => {
            let bytes = STANDARD
                .decode(sealed_b64.trim())
                .context("invalid inline share sealed_b64")?;
            (None, None, bytes, fragment_key, share_key)
        }
        veyl_proxy::ParsedShareLink::RelayDrop {
            share_id,
            fragment_key,
            relay_url,
            share_key,
        } => {
            let effective_relay_opt = relay_opt.or(relay_url.as_deref());
            let relay = resolve_cli_relay_url(store, effective_relay_opt);
            let (rt, client) = build_http_client()?;
            let claim_json: serde_json::Value = rt.block_on(async {
                let resp = client
                    .post(format!("{relay}/_veyl/shares/drop/{share_id}/claim"))
                    .send()
                    .await
                    .context("failed to claim share drop")?;
                let st = resp.status();
                let body = resp.text().await.unwrap_or_default();
                if !st.is_success() {
                    bail!(
                        "{}",
                        veyl_proxy::format_relay_share_error(
                            st.as_u16(),
                            &body,
                            "提取云端分享密文失败"
                        )
                    );
                }
                serde_json::from_str(&body).context("invalid claim response JSON")
            })?;
            let sealed_b64 = claim_json["sealed_b64"]
                .as_str()
                .context("missing sealed_b64 in claim response")?;
            let bytes = STANDARD
                .decode(sealed_b64.trim())
                .context("invalid sealed_b64")?;
            (
                Some(share_id),
                claim_json["remaining_claims"].as_i64(),
                bytes,
                fragment_key,
                share_key,
            )
        }
    };

    let fragment = key_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(frag_from_uri)
        .context("missing fragment key (pass share URL with `#<frag>` or `--key <key>`)")?;
    let resolved_share_key = share_key_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(key_from_uri);

    let res = store.accept_share_bytes_with_key(
        &sealed_bytes,
        &fragment,
        resolved_share_key.as_deref(),
    )?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "share_id": share_id_opt,
                "remaining_claims": remaining_claims,
                "vault_id": res.vault_id,
                "share_scope": res.share_scope,
                "repo_id": res.repo_id,
                "title": res.title,
                "imported_count": res.imported_count,
                "imported_item_ids": res.imported_item_ids,
                "has_higher_trust_conflict": res.has_higher_trust_conflict,
                "warning": res.warning,
            }))?
        );
    } else {
        if let Some(ref w) = res.warning {
            eprintln!("{w}");
        }
        let target_label = if res.repo_id.is_empty() {
            &res.title
        } else {
            &res.repo_id
        };
        let src = share_id_opt
            .map(|id| format!("share drop `{id}`"))
            .unwrap_or_else(|| "offline share link".to_string());
        println!(
            "Claimed {src} -> imported {} item(s) for `{}` into SharedIn vault {}",
            res.imported_count, target_label, res.vault_id
        );
    }
    Ok(())
}

fn run_passwd(
    db_path: &Path,
    current_pw_opt: Option<&str>,
    new_pw_opt: Option<&str>,
    relay_override: Option<&str>,
    local_only: bool,
) -> Result<()> {
    let (mut store, current_pw) = open_unlock_with_creds(db_path, current_pw_opt)?;
    let email = store.account_email().ok();

    let effective_new_pw = if let Some(np) = new_pw_opt {
        let report = validate_master_password(np, email.as_deref())?;
        println!(
            "New password strength: {}/4 ({}, crack estimate: {})",
            report.score, report.label, report.crack_time_display
        );
        Zeroizing::new(np.to_string())
    } else {
        let np = obtain_password_prompt(
            None,
            true,
            "New Master Password: ",
            "Confirm New Master Password: ",
        )?;
        let report = validate_master_password(&np, email.as_deref())?;
        println!(
            "New password strength: {}/4 ({}, crack estimate: {})",
            report.score, report.label, report.crack_time_display
        );
        np
    };

    let prep = store.prepare_master_password_change(&current_pw, &effective_new_pw)?;
    let meta = store.get_sync_meta()?;
    let effective_relay = if local_only {
        None
    } else if let Some(ov) = relay_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ov.trim_end_matches('/').to_string())
    } else {
        meta.relay_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
    };

    if let Some(ref relay_url) = effective_relay {
        let rt = tokio::runtime::Runtime::new()?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?;
        let sync_res: Result<()> = rt.block_on(async {
            let resp = client
                .post(format!("{relay_url}/_veyl/sync/change-password"))
                .header("X-Veyl-Account", &prep.account_id)
                .header("X-Veyl-Auth", &prep.old_auth_token_b64)
                .json(&serde_json::json!({
                    "new_auth_token_b64": prep.new_auth_token_b64,
                    "bundle": prep.bundle,
                }))
                .send()
                .await
                .context("failed to reach relay change-password endpoint")?;
            let st = resp.status();
            if st == reqwest::StatusCode::NOT_FOUND {
                eprintln!(
                    "Note: account not yet bootstrapped on relay ({relay_url}); committing local update only."
                );
                return Ok(());
            }
            if !st.is_success() {
                let body = resp.text().await.unwrap_or_default();
                bail!("relay change-password failed (HTTP {st}): {body}");
            }
            Ok(())
        });
        if let Err(e) = sync_res {
            store.cancel_master_password_change();
            return Err(e);
        }
    }

    let committed = store.commit_master_password_change()?;
    println!(
        "Master password updated successfully (keyset_version={}).",
        committed.keyset_version
    );
    Ok(())
}

fn normalize_repo_str(raw: &str) -> Result<String> {
    if raw.contains("://") || raw.contains(':') {
        canonicalize_git_url(raw).context("invalid git repository URL")
    } else {
        Ok(raw.trim().trim_end_matches(".git").to_ascii_lowercase())
    }
}

fn normalize_repo_arg(raw: Option<&str>) -> Result<Vec<GitRepoBinding>> {
    match raw {
        Some(r) => Ok(vec![GitRepoBinding {
            repo_id: normalize_repo_str(r)?,
            branch_env_map: BTreeMap::new(),
            auto_inject_mode: "proxy_placeholder".into(),
        }]),
        None => Ok(Vec::new()),
    }
}

struct ResolvedProxyEnv {
    exports: Vec<(String, String)>,
    non_http_masked: Vec<String>,
    relay_unreachable: bool,
}

fn push_export_if_unset(
    exports: &mut Vec<(String, String)>,
    explicit_keys: &mut HashSet<String>,
    key: &str,
    val: String,
) {
    if explicit_keys.insert(key.to_string()) {
        exports.push((key.to_string(), val));
    }
}

fn host_only_lower(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let after = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let auth = after.split('/').next().unwrap_or(after);
    if auth.starts_with('[') {
        auth.find(']')
            .map(|i| &auth[1..i])
            .unwrap_or(auth)
            .to_string()
    } else {
        auth.split(':').next().unwrap_or(auth).trim().to_string()
    }
}

fn resolve_proxy_env_bindings(
    vars: &[ResolvedEnvVar],
    proxy_url: &str,
    proxy_connect: bool,
) -> ResolvedProxyEnv {
    let clean_proxy = proxy_url.trim().trim_end_matches('/').to_string();
    let mut explicit_keys: HashSet<String> = vars.iter().map(|v| v.key.clone()).collect();
    let mut exports = Vec::with_capacity(vars.len() * 2 + 12);
    let mut non_http_masked = Vec::new();
    let mut relay_unreachable = false;

    let needs_proxy_lease = vars
        .iter()
        .any(|v| v.is_secret && !v.allowed_hosts.is_empty());

    let rt_and_client = if needs_proxy_lease || proxy_connect {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok();
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(600))
            .timeout(Duration::from_secs(2))
            .build()
            .ok();
        rt.zip(client)
    } else {
        None
    };

    for v in vars {
        if !v.is_secret {
            exports.push((v.key.clone(), v.value.clone()));
            continue;
        }
        if v.allowed_hosts.is_empty() {
            non_http_masked.push(v.key.clone());
            exports.push((v.key.clone(), make_placeholder()));
            continue;
        }

        let leased = rt_and_client.as_ref().and_then(|(rt, client)| {
            rt.block_on(async {
                let resp = client
                    .post(format!("{clean_proxy}/_veyl/leases"))
                    .json(&serde_json::json!({
                        "item_id": v.item_id,
                        "ttl_sec": 3600,
                    }))
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let body: serde_json::Value = resp.json().await.ok()?;
                let ph = body["placeholder"].as_str()?.to_string();
                let alias = body["route_alias"].as_str()?.to_string();
                Some((ph, alias))
            })
        });

        match leased {
            Some((ph, alias)) => {
                exports.push((v.key.clone(), ph));
                let route_url = format!("{clean_proxy}/r/{alias}");
                exports.push((format!("KUROPASS_ROUTE_{}", v.key), route_url.clone()));
                if !proxy_connect {
                    match v.key.as_str() {
                        "OPENAI_API_KEY" => {
                            push_export_if_unset(
                                &mut exports,
                                &mut explicit_keys,
                                "OPENAI_BASE_URL",
                                format!("{route_url}/v1"),
                            );
                        }
                        "ANTHROPIC_API_KEY" => {
                            push_export_if_unset(
                                &mut exports,
                                &mut explicit_keys,
                                "ANTHROPIC_BASE_URL",
                                route_url,
                            );
                        }
                        "GITHUB_TOKEN" | "GH_TOKEN" => {
                            push_export_if_unset(
                                &mut exports,
                                &mut explicit_keys,
                                "GITHUB_API_URL",
                                route_url,
                            );
                        }
                        _ => {}
                    }
                }
            }
            None => {
                relay_unreachable = true;
                exports.push((v.key.clone(), make_placeholder()));
            }
        }
    }

    push_export_if_unset(
        &mut exports,
        &mut explicit_keys,
        "KUROPASS_PROXY_URL",
        clean_proxy.clone(),
    );

    if proxy_connect {
        let mut ca_cert_path: Option<String> = None;
        let mut ca_bundle_path: Option<String> = None;
        if let Some((rt, client)) = rt_and_client.as_ref() {
            if let Some(health) = rt.block_on(async {
                let resp = client
                    .get(format!("{clean_proxy}/_veyl/health"))
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<serde_json::Value>().await.ok()
            }) {
                ca_cert_path = health["ca_cert_path"].as_str().map(ToString::to_string);
                ca_bundle_path = health["ca_bundle_path"].as_str().map(ToString::to_string);
            }
        }
        let default_dir = veyl_proxy::default_ca_dir();
        if ca_cert_path.is_none() {
            let p = default_dir.join("kuropass-root-ca.pem");
            if p.is_file() {
                ca_cert_path = Some(p.display().to_string());
            }
        }
        if ca_bundle_path.is_none() {
            let p = default_dir.join("kuropass-ca-bundle.pem");
            if p.is_file() {
                ca_bundle_path = Some(p.display().to_string());
            }
        }

        let mut no_proxy_list = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        no_proxy_list.retain(|candidate| {
            !vars.iter().any(|v| {
                v.allowed_hosts
                    .iter()
                    .any(|h| host_only_lower(h) == *candidate)
            })
        });
        let no_proxy_val = no_proxy_list.join(",");

        push_export_if_unset(&mut exports, &mut explicit_keys, "HTTPS_PROXY", clean_proxy.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "HTTP_PROXY", clean_proxy.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "https_proxy", clean_proxy.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "http_proxy", clean_proxy);
        push_export_if_unset(&mut exports, &mut explicit_keys, "NO_PROXY", no_proxy_val.clone());
        push_export_if_unset(&mut exports, &mut explicit_keys, "no_proxy", no_proxy_val);
        push_export_if_unset(
            &mut exports,
            &mut explicit_keys,
            "NODE_USE_ENV_PROXY",
            "1".to_string(),
        );
        if let Some(cert_p) = ca_cert_path {
            push_export_if_unset(&mut exports, &mut explicit_keys, "NODE_EXTRA_CA_CERTS", cert_p);
        }
        if let Some(bundle_p) = ca_bundle_path {
            push_export_if_unset(
                &mut exports,
                &mut explicit_keys,
                "SSL_CERT_FILE",
                bundle_p.clone(),
            );
            push_export_if_unset(
                &mut exports,
                &mut explicit_keys,
                "REQUESTS_CA_BUNDLE",
                bundle_p.clone(),
            );
            push_export_if_unset(&mut exports, &mut explicit_keys, "CURL_CA_BUNDLE", bundle_p);
        }
    }

    ResolvedProxyEnv {
        exports,
        non_http_masked,
        relay_unreachable,
    }
}

fn handle_proxy_command(action: &ProxyCommands, proxy_url: &str) -> Result<()> {
    match action {
        ProxyCommands::InitCa { ca_dir } => {
            let dir = ca_dir.clone().unwrap_or_else(veyl_proxy::default_ca_dir);
            let ca = veyl_proxy::LocalCa::load_or_create(&dir).map_err(|e| anyhow::anyhow!(e))?;
            println!("Local Proxy Root CA ready.");
            println!("  CA Cert   : {}", ca.cert_path().display());
            println!("  CA Bundle : {}", ca.bundle_path().display());
            println!("  SHA-256   : {}", ca.fingerprint_sha256());
        }
        ProxyCommands::CaPath { ca_dir } => {
            let dir = ca_dir.clone().unwrap_or_else(veyl_proxy::default_ca_dir);
            let ca = veyl_proxy::LocalCa::load_or_create(&dir).map_err(|e| anyhow::anyhow!(e))?;
            println!("cert_path={}", ca.cert_path().display());
            println!("bundle_path={}", ca.bundle_path().display());
        }
        ProxyCommands::TrustCa { ca_dir, system } => {
            let dir = ca_dir.clone().unwrap_or_else(veyl_proxy::default_ca_dir);
            let ca = veyl_proxy::LocalCa::load_or_create(&dir).map_err(|e| anyhow::anyhow!(e))?;
            println!("Root CA SHA-256: {}", ca.fingerprint_sha256());
            #[cfg(target_os = "macos")]
            {
                let cert_str = ca.cert_path().to_string_lossy().to_string();
                let mut cmd = Command::new("security");
                cmd.arg("add-trusted-cert");
                if *system {
                    cmd.args([
                        "-d",
                        "-r",
                        "trustRoot",
                        "-k",
                        "/Library/Keychains/System.keychain",
                        &cert_str,
                    ]);
                } else {
                    let home = dirs::home_dir().context("cannot determine HOME directory")?;
                    let login_kc = home.join("Library/Keychains/login.keychain-db");
                    cmd.args([
                        "-r",
                        "trustRoot",
                        "-k",
                        &login_kc.to_string_lossy(),
                        &cert_str,
                    ]);
                }
                let status = cmd.status().context("failed to run `security add-trusted-cert`")?;
                if !status.success() {
                    bail!("`security add-trusted-cert` exited with status {status}");
                }
                println!("Trusted KuroPass Local Proxy Root CA in macOS Keychain.");
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = system;
                println!("CA Cert: {}", ca.cert_path().display());
                println!(
                    "Linux: copy to /usr/local/share/ca-certificates/kuropass-root-ca.crt and run `sudo update-ca-certificates`"
                );
                println!("Windows: run `certutil -user -addstore Root \"{}\"`", ca.cert_path().display());
            }
        }
        ProxyCommands::UntrustCa { ca_dir } => {
            let dir = ca_dir.clone().unwrap_or_else(veyl_proxy::default_ca_dir);
            let cert_path = dir.join("kuropass-root-ca.pem");
            if !cert_path.is_file() {
                bail!("Root CA not found at {}", cert_path.display());
            }
            #[cfg(target_os = "macos")]
            {
                let status = Command::new("security")
                    .args(["remove-trusted-cert", &cert_path.to_string_lossy()])
                    .status()
                    .context("failed to run `security remove-trusted-cert`")?;
                if !status.success() {
                    bail!("`security remove-trusted-cert` exited with status {status}");
                }
                println!("Removed trust for {}", cert_path.display());
            }
            #[cfg(not(target_os = "macos"))]
            {
                println!("Remove {} from your OS trust store manually.", cert_path.display());
            }
        }
        ProxyCommands::Status => {
            let clean_proxy = proxy_url.trim().trim_end_matches('/');
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let client = reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(3))
                .build()?;
            let v: serde_json::Value = rt.block_on(async {
                let resp = client
                    .get(format!("{clean_proxy}/_veyl/health"))
                    .send()
                    .await
                    .with_context(|| format!("failed to reach proxy at {clean_proxy}"))?;
                if !resp.status().is_success() {
                    bail!("proxy status failed: HTTP {}", resp.status());
                }
                resp.json::<serde_json::Value>()
                    .await
                    .context("invalid health JSON")
            })?;
            println!("KuroPass Proxy Status ({clean_proxy})");
            println!("  routes_count        : {}", v["routes_count"]);
            println!("  allowed_hosts       : {}", v["allowed_hosts"]);
            println!("  connect_intercepted : {}", v["connect_intercepted"]);
            println!("  passthrough_tunnels : {}", v["passthrough_tunnels"]);
            println!("  blocked_exfils      : {}", v["blocked_exfils"]);
            println!("  ca_cert_path        : {}", v["ca_cert_path"]);
            println!("  ca_bundle_path      : {}", v["ca_bundle_path"]);
            println!("  ca_fingerprint      : {}", v["ca_fingerprint_sha256"]);
        }
    }
    Ok(())
}

fn exec_with_redactor(
    store: &mut VaultStore,
    vars: &[ResolvedEnvVar],
    raw_inject: bool,
    proxy_connect: bool,
    proxy_url: &str,
    cmd: &[String],
) -> Result<i32> {
    let redactor_seeds: Vec<(String, String)> = vars
        .iter()
        .filter(|v| v.is_secret)
        .map(|v| (v.handle.clone(), v.value.clone()))
        .collect();

    let exports: Vec<(String, String)> = if raw_inject {
        vars.iter()
            .map(|v| (v.key.clone(), v.value.clone()))
            .collect()
    } else {
        let resolved = resolve_proxy_env_bindings(vars, proxy_url, proxy_connect);
        if resolved.relay_unreachable {
            eprintln!(
                "kuropass: proxy unreachable at {proxy_url}; using unleased placeholders (start `kuropassd` for live secret injection)"
            );
        }
        if !resolved.non_http_masked.is_empty() {
            eprintln!(
                "kuropass: masked non-HTTP secret(s) {:?} with placeholders; pass --raw-inject for memory-only injection",
                resolved.non_http_masked
            );
        }
        resolved.exports
    };

    let (code, total_redactions) = run_subprocess_with_redactor(&exports, redactor_seeds, cmd)?;

    let _ = store.append_audit(
        &cmd[0],
        if total_redactions > 0 {
            "redacted_output"
        } else {
            "run_exec"
        },
        None,
        None,
        None,
        None,
        Some(i64::from(code)),
        &serde_json::json!({
            "raw_inject": raw_inject,
            "redactions": total_redactions,
            "var_count": vars.len()
        })
        .to_string(),
    );

    Ok(code)
}

fn run_subprocess_with_redactor(
    exports: &[(String, String)],
    redactor_seeds: Vec<(String, String)>,
    cmd: &[String],
) -> Result<(i32, usize)> {
    let mut command = Command::new(&cmd[0]);
    if cmd.len() > 1 {
        command.args(&cmd[1..]);
    }
    for (k, val) in exports {
        command.env(k, val);
    }

    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to spawn {}", cmd[0]))?;

    let child_stdout = child.stdout.take().context("missing stdout pipe")?;
    let child_stderr = child.stderr.take().context("missing stderr pipe")?;

    let seeds_out = redactor_seeds.clone();
    let t_out = thread::spawn(move || pipe_redacted(child_stdout, std::io::stdout(), seeds_out));

    let seeds_err = redactor_seeds;
    let t_err = thread::spawn(move || pipe_redacted(child_stderr, std::io::stderr(), seeds_err));

    let status = child.wait()?;
    let redacted_out = t_out
        .join()
        .map_err(|_| anyhow::anyhow!("stdout thread panicked"))??;
    let redacted_err = t_err
        .join()
        .map_err(|_| anyhow::anyhow!("stderr thread panicked"))??;
    Ok((status.code().unwrap_or(1), redacted_out + redacted_err))
}

#[allow(clippy::too_many_arguments)]
fn try_daemon_run(
    sock_path: &Path,
    proxy_url: &str,
    dir: Option<&Path>,
    project: Option<&str>,
    env: Option<&str>,
    raw_inject: bool,
    proxy_connect: bool,
    cmd: &[String],
) -> Result<Option<i32>> {
    let target = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let target_abs = fs::canonicalize(&target).unwrap_or(target);

    let req = serde_json::json!({
        "cmd": "resolve_run_env",
        "dir": target_abs.to_string_lossy(),
        "project": project,
        "env": env,
        "raw_inject": raw_inject,
        "proxy_connect": proxy_connect,
    });

    match veyl_cli::daemon_ipc::ipc_call(sock_path, &req) {
        Ok(resp) => {
            if resp["ok"].as_bool() == Some(true) {
                let exports: Vec<(String, String)> = resp["exports"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|p| {
                                Some((p[0].as_str()?.to_string(), p[1].as_str()?.to_string()))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let redactor_seeds: Vec<(String, String)> = resp["redactor_seeds"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|p| {
                                Some((p[0].as_str()?.to_string(), p[1].as_str()?.to_string()))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                if let Some(missing) = resp["missing_required"].as_array() {
                    if !missing.is_empty() {
                        let names: Vec<&str> = missing.iter().filter_map(|v| v.as_str()).collect();
                        eprintln!(
                            "kuropass: warning: missing required env key(s) from .kuropass.toml: {}",
                            names.join(", ")
                        );
                    }
                }
                if !raw_inject {
                    if let Some(masked) = resp["non_http_masked"].as_array() {
                        if !masked.is_empty() {
                            let names: Vec<&str> =
                                masked.iter().filter_map(|v| v.as_str()).collect();
                            eprintln!(
                                "kuropass: masked non-HTTP secret(s) {:?} with placeholders; pass --raw-inject for memory-only injection",
                                names
                            );
                        }
                    }
                }

                let (code, total_redactions) =
                    run_subprocess_with_redactor(&exports, redactor_seeds, cmd)?;
                let _ = veyl_cli::daemon_ipc::ipc_call(
                    sock_path,
                    &serde_json::json!({
                        "cmd": "audit_run",
                        "actor": &cmd[0],
                        "project": resp["project"],
                        "raw_inject": raw_inject,
                        "redactions": total_redactions,
                        "var_count": resp["var_count"].as_u64().unwrap_or(exports.len() as u64),
                        "exit_code": code,
                    }),
                );
                return Ok(Some(code));
            }

            if resp["denied"].as_bool() == Some(true) {
                bail!(
                    "{}",
                    resp["error"]
                        .as_str()
                        .unwrap_or("request denied by KuroPass security policy")
                );
            }
            if resp["locked"].as_bool() == Some(true) {
                if !std::io::stdin().is_terminal() {
                    bail!(
                        "{}",
                        resp["error"]
                            .as_str()
                            .unwrap_or("KuroPass vault is locked; unlock KuroPass App or run `kuropass unlock`")
                    );
                }
                return Ok(None);
            }
            bail!(
                "{}",
                resp["error"]
                    .as_str()
                    .unwrap_or("kuropassd failed to resolve workspace environment")
            );
        }
        Err(_) => {
            if !std::io::stdin().is_terminal() {
                if let Some(h) = veyl_cli::doctor::probe_http_health(proxy_url) {
                    let src = h["source"].as_str().unwrap_or("kuropass");
                    bail!(
                        "KuroPass HTTP proxy ({src}) is online at {proxy_url}, but local Unix IPC socket {} is unavailable. Restart updated KuroPass App or run `kuropass unlock`.",
                        sock_path.display()
                    );
                }
                bail!(
                    "KuroPass daemon/App is not running. Unlock KuroPass App or run `kuropass unlock` first."
                );
            }
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_daemon_project_onboard(
    sock_path: &Path,
    proxy_url: &str,
    dir: Option<&Path>,
    project: Option<&str>,
    env: &str,
    env_file: Option<&Path>,
    no_import: bool,
    trust: bool,
    force: bool,
    json_out: bool,
) -> Result<bool> {
    let target_dir = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let target_abs = fs::canonicalize(&target_dir).unwrap_or(target_dir);

    // Prefer passwordless local IPC onboarding (handles `.env` import, `--trust`, and `.kuropass.toml` directly inside unlocked daemon/App).
    let ipc_req = serde_json::json!({
        "cmd": "onboard_workspace",
        "cwd": target_abs.to_string_lossy(),
        "project": project,
        "env": env,
        "env_file": env_file.map(|p| p.to_string_lossy().to_string()),
        "import_dotenv": !no_import,
        "trust": trust,
        "write_manifest": true,
        "force_manifest": force,
    });
    if let Ok(resp) = veyl_cli::daemon_ipc::ipc_call(sock_path, &ipc_req) {
        if resp["ok"].as_bool() == Some(true) {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let pname = resp["project"].as_str().unwrap_or("project");
                let mpath = resp["manifest_path"].as_str().unwrap_or(".kuropass.toml");
                let key_count = resp["required_env_keys"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0);
                println!(
                    "Onboarded `{pname}` -> {mpath} ({key_count} env key(s) linked, zero plaintext)"
                );
                if let Some(files) = resp["imported_files"].as_array() {
                    if !files.is_empty() {
                        let api_n = resp["imported_api_secrets"].as_u64().unwrap_or(0);
                        let bnd_n = resp["imported_bundle_entries"].as_u64().unwrap_or(0);
                        println!(
                            "  Imported   : {} file(s) ({api_n} API secret(s), {bnd_n} bundle var(s))",
                            files.len()
                        );
                    }
                }
                if resp["trusted"].as_bool() == Some(true) {
                    println!("  Git Trust  : TOFU-pinned current workspace (env={env})");
                }
                println!("  Next       : kuropass status");
                println!("               kuropass run -- <your-command>");
            }
            return Ok(true);
        }
        if let Some(err) = resp["error"].as_str() {
            if !err.contains("locked") && !err.contains("unsupported ipc cmd") {
                bail!("{err}");
            }
        }
    }

    if trust {
        return Ok(false);
    }

    let detected_env_file = if no_import {
        None
    } else if let Some(p) = env_file {
        Some(p.to_path_buf())
    } else {
        let candidate = target_abs.join(".env");
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    };
    if detected_env_file.is_some() {
        // Needs vault write to import `.env`
        return Ok(false);
    }

    let Some(ctx) =
        veyl_cli::doctor::fetch_http_project_context(proxy_url, &target_abs, project, Some(env))
    else {
        return Ok(false);
    };
    if ctx["unlocked"].as_bool() != Some(true) {
        return Ok(false);
    }

    let existing_manifest = discover_project_manifest(&target_abs).ok().flatten();
    let detected_git = detect_git_workspace(&target_abs).ok().flatten();
    let project_name = resolve_onboard_project_name(
        project,
        existing_manifest.as_ref().map(|m| m.project.as_str()),
        ctx["project"].as_str(),
        detected_git.as_ref().map(|g| g.repo_id.as_str()),
        &target_abs,
    );
    let repo_id = detected_git.map(|g| g.repo_id);

    let mut required_keys: Vec<String> = ctx["env_keys"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|k| {
                    let e = k["env"].as_str().unwrap_or("dev");
                    e.eq_ignore_ascii_case(env) || e == "*" || e == "oauth"
                })
                .filter_map(|k| k["key"].as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    required_keys.sort();
    required_keys.dedup();

    let mut files_map = BTreeMap::new();
    if let Some(arr) = ctx["files"].as_array() {
        for f in arr {
            if let Some(fname) = f["file_name"].as_str() {
                let alias = fname
                    .split('.')
                    .next()
                    .unwrap_or(fname)
                    .to_ascii_lowercase();
                files_map.entry(alias).or_insert_with(|| fname.to_string());
            }
        }
    }

    let manifest_path = target_abs.join(MANIFEST_FILE_NAME);
    if manifest_path.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            manifest_path.display()
        );
    }
    let rendered = render_project_manifest(
        &project_name,
        env,
        repo_id.as_deref(),
        &required_keys,
        &BTreeMap::new(),
        &files_map,
    );
    fs::write(&manifest_path, rendered)?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "mode": "daemon_metadata",
                "project": project_name,
                "env": env,
                "repo": repo_id,
                "manifest_path": manifest_path.display().to_string(),
                "required_env_count": required_keys.len(),
                "imported_env_file": serde_json::Value::Null,
                "trusted": false,
            }))?
        );
    } else {
        println!(
            "Onboarded `{}` -> {} ({} vault env key(s) linked, zero plaintext written)",
            project_name,
            manifest_path.display(),
            required_keys.len()
        );
        println!("  Next: kuropass status");
        println!("        kuropass run -- <your-command>");
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn handle_project_onboard_local(
    store: &mut VaultStore,
    dir: Option<&Path>,
    project: Option<&str>,
    env: &str,
    env_file: Option<&Path>,
    no_import: bool,
    trust: bool,
    force: bool,
    json_out: bool,
) -> Result<bool> {
    let target_dir = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let target_abs = fs::canonicalize(&target_dir).unwrap_or(target_dir);

    let existing_manifest = discover_project_manifest(&target_abs).ok().flatten();
    let detected_git = detect_git_workspace(&target_abs).ok().flatten();
    let project_name = resolve_onboard_project_name(
        project,
        existing_manifest.as_ref().map(|m| m.project.as_str()),
        None,
        detected_git.as_ref().map(|g| g.repo_id.as_str()),
        &target_abs,
    );
    let repo_id = detected_git.as_ref().map(|g| g.repo_id.clone());

    let mut mutated = false;
    let mut imported_file_str: Option<String> = None;
    let mut imported_api_count = 0usize;
    let mut imported_bundle_count = 0usize;

    let env_path = if no_import {
        None
    } else if let Some(p) = env_file {
        Some(p.to_path_buf())
    } else {
        let candidate = target_abs.join(".env");
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    };

    if let Some(p) = env_path {
        let content = Zeroizing::new(
            fs::read_to_string(&p)
                .with_context(|| format!("failed to read {}", p.display()))?,
        );
        let vault_id = store.default_personal_vault_id()?;
        let res = import_dotenv_for_project(
            store,
            &vault_id,
            &content,
            env,
            repo_id.as_deref(),
            Some(&project_name),
            &project_name,
        )?;
        imported_api_count = res.api_secrets.len();
        imported_bundle_count = res.bundle_entries;
        imported_file_str = Some(p.display().to_string());
        mutated = true;
    }

    let mut trusted_now = false;
    if trust && detected_git.is_some() {
        let _ = store.trust_workspace(&target_abs, Some(env))?;
        trusted_now = true;
        mutated = true;
    }

    let resolved = store
        .resolve_project_env(&project_name, Some(env))
        .unwrap_or_default();
    let mut required_keys: Vec<String> = resolved.into_iter().map(|v| v.key).collect();
    required_keys.sort();
    required_keys.dedup();

    let manifest_path = target_abs.join(MANIFEST_FILE_NAME);
    if manifest_path.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            manifest_path.display()
        );
    }
    let rendered = render_project_manifest(
        &project_name,
        env,
        repo_id.as_deref(),
        &required_keys,
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    fs::write(&manifest_path, rendered)?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "mode": "local",
                "project": project_name,
                "env": env,
                "repo": repo_id,
                "manifest_path": manifest_path.display().to_string(),
                "imported_env_file": imported_file_str,
                "imported_api_secrets": imported_api_count,
                "imported_bundle_entries": imported_bundle_count,
                "required_env_count": required_keys.len(),
                "trusted": trusted_now,
            }))?
        );
    } else {
        println!(
            "Onboarded `{}` -> {} ({} env key(s) declared, zero plaintext)",
            project_name,
            manifest_path.display(),
            required_keys.len()
        );
        if let Some(ref f) = imported_file_str {
            println!(
                "  Imported   : {f} ({imported_api_count} API secret(s), {imported_bundle_count} bundle var(s))"
            );
            println!("  Cleanup    : You can now remove `{f}` after verifying `kuropass run -- <cmd>`");
        }
        if trusted_now {
            println!("  Git Trust  : TOFU-pinned current workspace (env={env})");
        }
        println!("  Next       : kuropass status");
        println!("               kuropass run -- <your-command>");
    }

    Ok(mutated)
}

fn resolve_onboard_project_name(
    explicit: Option<&str>,
    manifest_proj: Option<&str>,
    ctx_proj: Option<&str>,
    repo_id: Option<&str>,
    dir: &Path,
) -> String {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return p.to_string();
    }
    if let Some(p) = manifest_proj.map(str::trim).filter(|s| !s.is_empty()) {
        return p.to_string();
    }
    if let Some(p) = ctx_proj.map(str::trim).filter(|s| !s.is_empty()) {
        return p.to_string();
    }
    if let Some(tail) = repo_id
        .and_then(|r| r.rsplit('/').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return tail.to_string();
    }
    dir.file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default-project")
        .to_string()
}

fn pipe_redacted<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    seeds: Vec<(String, String)>,
) -> Result<usize> {
    let mut redactor = StreamingRedactor::new(&seeds);
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let clean = redactor.push(&buf[..n]);
        if !clean.is_empty() {
            writer.write_all(&clean)?;
        }
    }
    let tail = redactor.finish();
    if !tail.is_empty() {
        writer.write_all(&tail)?;
    }
    writer.flush()?;
    Ok(redactor.redaction_count)
}

fn make_placeholder() -> String {
    const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let mut out = String::from("veyl_ph_");
    for _ in 0..32 {
        let idx = rng.gen_range(0..62);
        out.push(BASE62[idx] as char);
    }
    out
}

fn shell_escape(val: &str) -> String {
    val.replace('\'', "'\"'\"'")
}

fn print_shell_hook(shell: &str) -> Result<()> {
    match shell {
        "zsh" => {
            println!(
                r#"# KuroPass zero-plaintext shell hook (placeholders only; never injects raw secrets into shell)
_kuropass_chpwd() {{
  if command -v kuropass >/dev/null 2>&1; then
    eval "$(kuropass hook-env "$PWD" 2>/dev/null)"
  fi
}}
autoload -Uz add-zsh-hook
add-zsh-hook chpwd _kuropass_chpwd"#
            );
        }
        "bash" => {
            println!(
                r#"# KuroPass zero-plaintext bash hook
_kuropass_prompt() {{
  if [ "$PWD" != "$_KUROPASS_LAST_PWD" ]; then
    _KUROPASS_LAST_PWD="$PWD"
    eval "$(kuropass hook-env "$PWD" 2>/dev/null)"
  fi
}}
PROMPT_COMMAND="_kuropass_prompt${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}""#
            );
        }
        "fish" => {
            println!(
                r#"# KuroPass zero-plaintext fish hook
function _kuropass_on_pwd --on-variable PWD
  kuropass hook-env "$PWD" 2>/dev/null | source
end"#
            );
        }
        other => bail!("unsupported shell `{other}`; supported: zsh, bash, fish"),
    }
    Ok(())
}

async fn run_mcp_proxy_stdio(sock_path: &Path, proxy_url: &str) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let req = serde_json::json!({
            "cmd": "mcp_rpc",
            "payload": line,
        });
        let reply_opt = match veyl_cli::daemon_ipc::ipc_call_async(sock_path, &req).await {
            Ok(resp) if resp["ok"].as_bool() == Some(true) => {
                resp["reply"].as_str().map(ToString::to_string)
            }
            _ => veyl_mcp::offline_handle_line(&line, proxy_url),
        };
        if let Some(reply) = reply_opt {
            stdout.write_all(reply.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

fn run_phone_lan_unlock(
    sock_path: &Path,
    db_path: &Path,
    proxy_url: &str,
    no_autostart: bool,
    bind: Option<&str>,
    timeout_sec: u64,
) -> Result<()> {
    let clean_proxy = proxy_url.trim().trim_end_matches('/').to_string();
    let http_already_online = veyl_cli::doctor::probe_http_health(&clean_proxy).is_some();
    if !http_already_online && !no_autostart {
        let _ = veyl_cli::daemon_ipc::ensure_daemon_started(sock_path, db_path, bind, true)?;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()?;

    let host_label = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("KuroPass CLI ({})", std::env::consts::OS));

    let created: serde_json::Value = rt.block_on(async {
        let resp = client
            .post(format!("{clean_proxy}/_veyl/unlock/challenge"))
            .json(&serde_json::json!({
                "requester_name": host_label,
                "ttl_sec": timeout_sec.clamp(30, 300),
            }))
            .send()
            .await
            .with_context(|| format!("failed to reach KuroPass daemon at {clean_proxy}"))?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.context("invalid challenge response")?;
        if !status.is_success() {
            bail!(
                "{}",
                body["error"]
                    .as_str()
                    .unwrap_or("failed to create remote unlock challenge")
            );
        }
        Ok::<_, anyhow::Error>(body)
    })?;

    if created["already_unlocked"].as_bool() == Some(true) {
        println!(
            "KuroPass is already unlocked ({}).",
            created["email"].as_str().unwrap_or("vault")
        );
        return Ok(());
    }

    let ch = &created["challenge"];
    let cid = ch["challenge_id"]
        .as_str()
        .context("missing challenge_id")?;
    let code = ch["verification_code"]
        .as_str()
        .context("missing verification_code")?;
    let lan_ip = detect_lan_ipv4().unwrap_or_else(|| "127.0.0.1".to_string());
    let port = clean_proxy.rsplit(':').next().unwrap_or("4789");

    println!("Waiting for phone Face ID / Touch ID unlock on same LAN (up to {timeout_sec}s)...");
    println!("  LAN URL           : http://{lan_ip}:{port}");
    println!("  Verification Code : {code}");
    println!("  Phone Action      : Open KuroPass on your phone -> Agent 审批 -> verify `{code}` -> Approve");

    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_sec.clamp(30, 300));
    loop {
        if std::time::Instant::now() >= deadline {
            bail!("remote unlock timed out after {timeout_sec}s");
        }
        std::thread::sleep(Duration::from_secs(1));
        let poll: Option<serde_json::Value> = rt.block_on(async {
            let resp = client
                .get(format!("{clean_proxy}/_veyl/unlock/challenge/{cid}"))
                .send()
                .await
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            resp.json::<serde_json::Value>().await.ok()
        });
        let Some(v) = poll else {
            continue;
        };
        let status_str = v["challenge"]["status"].as_str().unwrap_or("pending");
        if v["unlocked"].as_bool() == Some(true) || status_str == "approved" {
            let by = v["challenge"]["approved_by"]
                .as_str()
                .unwrap_or("phone");
            println!("Unlocked KuroPass via {by}!");
            return Ok(());
        }
        if status_str == "denied" {
            bail!("remote unlock request was denied on phone");
        }
        if status_str == "expired" {
            bail!("remote unlock challenge expired");
        }
    }
}

fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_ipv4() && !ip.is_loopback() {
        Some(ip.to_string())
    } else {
        None
    }
}

fn run_daemon_unlock(
    sock_path: &Path,
    db_path: &Path,
    pw_opt: Option<&str>,
    no_autostart: bool,
    bind: Option<&str>,
    lan: bool,
) -> Result<()> {
    let status = if no_autostart {
        veyl_cli::daemon_ipc::ipc_call(sock_path, &serde_json::json!({ "cmd": "status" }))?
    } else {
        veyl_cli::daemon_ipc::ensure_daemon_started(sock_path, db_path, bind, lan)?
    };
    if status["initialized"].as_bool() != Some(true) {
        bail!(
            "vault not initialized at {}; run `kuropass register --email <email>` first",
            db_path.display()
        );
    }

    let password = obtain_master_password(pw_opt, false)?;

    let resp = veyl_cli::daemon_ipc::ipc_call(
        sock_path,
        &serde_json::json!({
            "cmd": "unlock",
            "password": &*password,
        }),
    )?;
    if resp["ok"].as_bool() != Some(true) {
        bail!(
            "{}",
            resp["error"].as_str().unwrap_or("failed to unlock kuropassd")
        );
    }

    println!(
        "Unlocked kuropassd ({}) — {} proxy route(s) active",
        resp["email"].as_str().unwrap_or("vault"),
        resp["routes"].as_u64().unwrap_or(0)
    );
    println!(
        "  Proxy URL : {}",
        resp["proxy_base_url"].as_str().unwrap_or("http://127.0.0.1:4789")
    );
    println!("  Socket    : {}", sock_path.display());
    Ok(())
}

fn run_daemon_lock(sock_path: &Path) -> Result<()> {
    let resp = veyl_cli::daemon_ipc::ipc_call(sock_path, &serde_json::json!({ "cmd": "lock" }))?;
    if resp["ok"].as_bool() != Some(true) {
        bail!(
            "{}",
            resp["error"].as_str().unwrap_or("failed to lock kuropassd")
        );
    }
    println!("Locked kuropassd (in-memory keys, routes, leases, and pending approvals cleared).");
    Ok(())
}

fn handle_daemon_command(
    action: &DaemonCommands,
    sock_path: &Path,
    db_path: &Path,
    proxy_url: &str,
) -> Result<()> {
    match action {
        DaemonCommands::Start { bind, lan } => {
            let st = veyl_cli::daemon_ipc::ensure_daemon_started(
                sock_path,
                db_path,
                bind.as_deref(),
                *lan,
            )?;
            println!(
                "kuropassd running (pid={}, unlocked={}, routes={})",
                st["pid"].as_u64().unwrap_or(0),
                st["unlocked"].as_bool().unwrap_or(false),
                st["routes"].as_u64().unwrap_or(0)
            );
            println!(
                "  Proxy URL : {}",
                st["proxy_base_url"].as_str().unwrap_or("http://127.0.0.1:4789")
            );
            println!("  Socket    : {}", sock_path.display());
            println!(
                "  Log       : {}",
                veyl_cli::daemon_ipc::log_path_for_sock(sock_path).display()
            );
        }
        DaemonCommands::Stop => {
            if veyl_cli::daemon_ipc::stop_daemon(sock_path)? {
                println!("Stopped kuropassd ({}).", sock_path.display());
            } else {
                println!("kuropassd is not running.");
            }
        }
        DaemonCommands::Status { json } => {
            match veyl_cli::daemon_ipc::ipc_call(sock_path, &serde_json::json!({ "cmd": "status" })) {
                Ok(mut st) => {
                    st["online"] = serde_json::json!(true);
                    st["sock_path"] = serde_json::json!(sock_path.to_string_lossy());
                    if *json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!("kuropassd Status: ONLINE");
                        println!("  PID               : {}", st["pid"]);
                        println!("  Unlocked          : {}", st["unlocked"]);
                        println!(
                            "  Account           : {}",
                            st["email"].as_str().unwrap_or("-")
                        );
                        println!("  Routes            : {}", st["routes"]);
                        println!("  Active Leases     : {}", st["active_leases"]);
                        println!("  Pending Approvals : {}", st["pending_approvals"]);
                        println!("  Total Requests    : {}", st["total_requests"]);
                        println!("  Blocked Exfils    : {}", st["blocked_exfils"]);
                        println!(
                            "  Proxy URL         : {}",
                            st["proxy_base_url"].as_str().unwrap_or("-")
                        );
                        println!("  Socket            : {}", sock_path.display());
                    }
                }
                Err(e) => {
                    if let Some(health) = veyl_cli::doctor::probe_http_health(proxy_url) {
                        let source = health["source"].as_str().unwrap_or("kuropass-app");
                        let unlocked = health["unlocked"].as_bool().unwrap_or(false);
                        let routes = health["routes_count"].as_u64().unwrap_or(0);
                        if *json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "online": true,
                                    "ipc_online": false,
                                    "http_online": true,
                                    "source": source,
                                    "unlocked": unlocked,
                                    "routes": routes,
                                    "proxy_base_url": proxy_url,
                                    "sock_path": sock_path.to_string_lossy(),
                                    "db_path": db_path.to_string_lossy(),
                                    "hint": "HTTP proxy is active; restart updated KuroPass App to also expose Unix IPC",
                                }))?
                            );
                        } else {
                            println!("KuroPass Daemon Status: HTTP ONLINE ({source}, IPC socket offline)");
                            println!("  Unlocked          : {unlocked}");
                            println!("  Routes            : {routes}");
                            println!("  Proxy URL         : {proxy_url}");
                            println!("  Socket            : {} (offline)", sock_path.display());
                        }
                    } else if *json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "online": false,
                                "ipc_online": false,
                                "http_online": false,
                                "sock_path": sock_path.to_string_lossy(),
                                "db_path": db_path.to_string_lossy(),
                                "error": e.to_string(),
                            }))?
                        );
                    } else {
                        println!("kuropassd Status: OFFLINE ({})", sock_path.display());
                        println!("  Start & unlock with `kuropass unlock` (or unlock KuroPass App).");
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod share_cli_tests {
    use super::*;

    #[test]
    fn parses_web_and_deeplink_share_claim_inputs() {
        let (sid, frag, relay, key) = parse_share_claim_input(
            "https://kuropass.com/share.html?id=drop-123&relay=https%3A%2F%2Fsync.kuropass.com#fragABC",
        )
        .unwrap();
        assert_eq!(sid, "drop-123");
        assert_eq!(frag.as_deref(), Some("fragABC"));
        assert_eq!(relay.as_deref(), Some("https://sync.kuropass.com"));
        assert_eq!(key, None);

        let (sid2, frag2, relay2, key2) = parse_share_claim_input(
            "kuropass://share/drop-456?relay=http%3A%2F%2F127.0.0.1%3A8787&k=KP-2345-6789#fragXYZ",
        )
        .unwrap();
        assert_eq!(sid2, "drop-456");
        assert_eq!(frag2.as_deref(), Some("fragXYZ"));
        assert_eq!(relay2.as_deref(), Some("http://127.0.0.1:8787"));
        assert_eq!(key2.as_deref(), Some("KP-2345-6789"));

        let (def_web, def_app) =
            build_share_drop_links("https://sync.kuropass.com", "drop-1", "frag1").unwrap();
        assert_eq!(def_web, "https://kuropass.com/share.html?id=drop-1#frag1");
        assert_eq!(def_app, "kuropass://share/drop-1#frag1");

        let (sid3, frag3, relay3, key3) = parse_share_claim_input(&def_web).unwrap();
        assert_eq!(sid3, "drop-1");
        assert_eq!(frag3.as_deref(), Some("frag1"));
        assert_eq!(relay3.as_deref(), Some("https://sync.kuropass.com"));
        assert_eq!(key3, None);

        let (cust_web, cust_app) =
            build_share_drop_links("http://127.0.0.1:8787/", "drop-2", "frag2").unwrap();
        assert_eq!(
            cust_web,
            "https://kuropass.com/share.html?id=drop-2&relay=http%3A%2F%2F127.0.0.1%3A8787#frag2"
        );
        assert_eq!(
            cust_app,
            "kuropass://share/drop-2?relay=http%3A%2F%2F127.0.0.1%3A8787#frag2"
        );
        let (sid4, frag4, relay4, _) = parse_share_claim_input(&cust_web).unwrap();
        assert_eq!(sid4, "drop-2");
        assert_eq!(frag4.as_deref(), Some("frag2"));
        assert_eq!(relay4.as_deref(), Some("http://127.0.0.1:8787"));
        let (sid5, frag5, relay5, _) = parse_share_claim_input(&cust_app).unwrap();
        assert_eq!(sid5, "drop-2");
        assert_eq!(frag5.as_deref(), Some("frag2"));
        assert_eq!(relay5.as_deref(), Some("http://127.0.0.1:8787"));
    }

    #[test]
    fn parses_offline_inline_links_and_snippets_and_formats_relay_errors() {
        let sample = b"cli-offline-share-payload-bytes-0123456789";
        let b64u = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sample);
        let inline_uri = format!("kuropass://share-inline#{b64u}.fragCli");
        match veyl_proxy::parse_share_link_or_snippet(&inline_uri).unwrap() {
            veyl_proxy::ParsedShareLink::InlineArchive {
                sealed_b64,
                fragment_key,
                share_key,
            } => {
                assert_eq!(STANDARD.decode(sealed_b64).unwrap(), sample);
                assert_eq!(fragment_key.as_deref(), Some("fragCli"));
                assert_eq!(share_key, None);
            }
            other => panic!("expected InlineArchive, got {other:?}"),
        }

        let snippet = "KuroPass 加密分享（API）\n打开或导入：https://kuropass.com/share.html?id=drop-cli#FragCLI\n提取密钥：KP-CLI9-8765";
        match veyl_proxy::parse_share_link_or_snippet(snippet).unwrap() {
            veyl_proxy::ParsedShareLink::RelayDrop {
                share_id,
                fragment_key,
                relay_url,
                share_key,
            } => {
                assert_eq!(share_id, "drop-cli");
                assert_eq!(fragment_key.as_deref(), Some("FragCLI"));
                assert_eq!(relay_url.as_deref(), Some("https://sync.kuropass.com"));
                assert_eq!(share_key.as_deref(), Some("KP-CLI9-8765"));
            }
            other => panic!("expected RelayDrop, got {other:?}"),
        }

        assert!(veyl_proxy::format_relay_share_error(
            402,
            r#"{"code":"SHARE_TTL_EXCEEDED","max_share_ttl_sec":604800}"#,
            "fail"
        )
        .contains("7 天"));
        assert!(veyl_proxy::format_relay_share_error(413, "length limit exceeded", "fail")
            .contains("载荷上限"));
        assert!(veyl_proxy::format_relay_share_error(
            410,
            r#"{"error":"share drop claim limit reached"}"#,
            "fail"
        )
        .contains("次数已用完"));
    }
}


fn clean_opt_str(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.2} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn print_item_summaries(items: &[ItemSummary], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(items)?);
    } else if items.is_empty() {
        println!("(no matching items)");
    } else {
        for it in items {
            let file_note = match (it.file_name.as_deref(), it.file_size) {
                (Some(name), Some(sz)) => format!(" | file={name} ({})", format_bytes(sz)),
                _ if it.attachment_count > 0 => {
                    format!(" | attachments={}", it.attachment_count)
                }
                _ => String::new(),
            };
            println!(
                "{} | {} | {} | project={} | env={} | repos={:?} | hosts={:?}{}",
                it.item_id,
                it.title,
                it.kind,
                it.project.as_deref().unwrap_or("未归类"),
                it.env.as_deref().unwrap_or("-"),
                it.git_repos,
                it.allowed_hosts,
                file_note,
            );
        }
    }
    Ok(())
}

fn print_project_rows(rows: &[serde_json::Value], json_out: bool) -> Result<()> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(rows)?);
    } else if rows.is_empty() {
        println!("(no items in vault)");
    } else {
        for r in rows {
            println!(
                "{} | count={} | envs={:?} | kinds={}",
                r["project"].as_str().unwrap_or("未归类"),
                r["item_count"],
                r["envs"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
                    .unwrap_or_default(),
                r["kinds"],
            );
        }
    }
    Ok(())
}

fn print_file_entries(
    usage: &serde_json::Value,
    entries: &[serde_json::Value],
    json_out: bool,
) -> Result<()> {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "usage": usage,
                "items": entries,
            }))?
        );
    } else if entries.is_empty() {
        println!("(no encrypted files or attachments)");
    } else {
        for e in entries {
            let files: Vec<String> = e["attachments"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| {
                    Some(format!(
                        "{}:{} ({})",
                        a["blob_id"].as_str()?,
                        a["file_name"].as_str()?,
                        format_bytes(a["size_bytes"].as_u64()?)
                    ))
                })
                .collect();
            println!(
                "{} | {} | {} | project={} | blobs=[{}]",
                e["item_id"].as_str().unwrap_or("-"),
                e["title"].as_str().unwrap_or("-"),
                e["kind"].as_str().unwrap_or("-"),
                e["project"].as_str().unwrap_or("未归类"),
                files.join(", "),
            );
        }
    }
    Ok(())
}

fn daemon_get_json(
    proxy_url: &str,
    path: &str,
    params: &[(&str, Option<&str>)],
) -> Option<serde_json::Value> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    rt.block_on(async {
        if !probe_daemon_unlocked(proxy_url).await {
            return None;
        }
        let mut url = reqwest::Url::parse(&format!("{proxy_url}{path}")).ok()?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                if let Some(val) = v.map(str::trim).filter(|s| !s.is_empty()) {
                    pairs.append_pair(k, val);
                }
            }
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .ok()?;
        let resp = client.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<serde_json::Value>().await.ok()
    })
}

fn try_daemon_list(
    proxy_url: &str,
    query: Option<&str>,
    project: Option<&str>,
    kind: Option<&str>,
    env: Option<&str>,
    json: bool,
) -> Result<bool> {
    let norm_kind = kind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_kind_name);
    let Some(v) = daemon_get_json(
        proxy_url,
        "/_veyl/items",
        &[
            ("query", query),
            ("project", project),
            ("kind", norm_kind.as_deref()),
            ("env", env),
        ],
    ) else {
        return Ok(false);
    };
    let Ok(items) = serde_json::from_value::<Vec<ItemSummary>>(v["items"].clone()) else {
        return Ok(false);
    };
    print_item_summaries(&items, json)?;
    Ok(true)
}

fn try_daemon_projects(proxy_url: &str, json: bool) -> Result<bool> {
    let Some(v) = daemon_get_json(proxy_url, "/_veyl/projects", &[]) else {
        return Ok(false);
    };
    let Some(rows) = v["projects"].as_array() else {
        return Ok(false);
    };
    print_project_rows(rows, json)?;
    Ok(true)
}

fn try_daemon_file_list(
    proxy_url: &str,
    project: Option<&str>,
    query: Option<&str>,
    json: bool,
) -> Result<bool> {
    let Some(v) = daemon_get_json(
        proxy_url,
        "/_veyl/files",
        &[("project", project), ("query", query)],
    ) else {
        return Ok(false);
    };
    let usage = v["usage"].clone();
    let Some(entries) = v["files"].as_array() else {
        return Ok(false);
    };
    print_file_entries(&usage, entries, json)?;
    Ok(true)
}

fn notify_daemon_reload(proxy_url: &str) {
    let clean = proxy_url.trim().trim_end_matches('/');
    if clean.is_empty() {
        return;
    }
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        rt.block_on(async {
            if let Ok(client) = reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_millis(500))
                .timeout(Duration::from_secs(1))
                .build()
            {
                let _ = client.post(format!("{clean}/_veyl/reload")).send().await;
            }
        });
    }
}

fn post_write_sync_and_reload(store: &mut VaultStore, proxy_url: &str, no_sync: bool) {
    if !no_sync {
        if let Ok(meta) = store.get_sync_meta() {
            if let Some(relay) = meta
                .relay_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Err(e) = run_sync_inner(store, Some(relay), false, true) {
                    eprintln!(
                        "Note: saved locally; cloud sync deferred ({e}); run `kuropass sync` when online."
                    );
                }
            }
        }
    }
    notify_daemon_reload(proxy_url);
}

fn read_note_content(
    content: Option<&str>,
    content_file: Option<&Path>,
    allow_piped_stdin: bool,
) -> Result<String> {
    if content.is_some() && content_file.is_some() {
        bail!("pass either --content or --content-file, not both");
    }
    if let Some(p) = content_file {
        if p.as_os_str() == "-" {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            return Ok(buf);
        }
        return fs::read_to_string(p)
            .with_context(|| format!("failed to read {}", p.display()));
    }
    if let Some(c) = content {
        return Ok(c.to_string());
    }
    if allow_piped_stdin && !std::io::stdin().is_terminal() {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }
    Ok(String::new())
}

fn handle_add_command(store: &mut VaultStore, kind: AddCommands) -> Result<()> {
    let vault_id = store.default_personal_vault_id()?;
    let (payload, json_out) = match kind {
        AddCommands::Login {
            title,
            username,
            login_password,
            generate,
            length,
            no_symbols,
            project,
            urls,
            totp,
            tags,
            notes,
            json,
        } => {
            if generate && login_password.is_some() {
                bail!("pass either --login-password or --generate, not both");
            }
            let pw = if generate {
                generate_cli_password(length, !no_symbols)
            } else if let Some(p) = login_password {
                p
            } else if std::io::stdin().is_terminal() {
                rpassword::prompt_password("Login Password (enter for empty): ")?
            } else {
                String::new()
            };
            let p = make_login_payload(
                title,
                username,
                pw,
                project,
                urls,
                totp.as_deref(),
                tags,
                notes,
            )?;
            (p, json)
        }
        AddCommands::ApiSecret {
            title,
            env_var,
            value,
            hosts,
            project,
            env,
            repo,
            inject_mode,
            header_name,
            header_prefix,
            risk_tier,
            tags,
            json,
        } => {
            let secret_val = match value {
                Some(v) => v,
                None => obtain_password_prompt(None, false, "Secret Value: ", "")?.to_string(),
            };
            let mode = parse_inject_mode(&inject_mode)?;
            let risk = parse_risk_tier(&risk_tier)?;
            let p = make_api_secret_payload(
                title,
                env_var,
                secret_val,
                hosts,
                project,
                env,
                repo.as_deref(),
                mode,
                header_name,
                header_prefix,
                risk,
                tags,
            )?;
            (p, json)
        }
        AddCommands::Note {
            title,
            content,
            content_file,
            project,
            tags,
            json,
        } => {
            let md = read_note_content(content.as_deref(), content_file.as_deref(), true)?;
            let p = make_note_payload(title, md, project, tags)?;
            (p, json)
        }
        AddCommands::EnvBundle {
            title,
            project,
            env,
            repo,
            set_secrets,
            set_public,
            tags,
            json,
        } => {
            let secrets: Vec<(String, String)> = set_secrets
                .iter()
                .map(|s| parse_kv_pair(s))
                .collect::<Result<_>>()?;
            let public_vars: Vec<(String, String)> = set_public
                .iter()
                .map(|s| parse_kv_pair(s))
                .collect::<Result<_>>()?;
            let p = make_env_bundle_payload(
                title,
                project,
                env,
                repo.as_deref(),
                secrets,
                public_vars,
                tags,
            )?;
            (p, json)
        }
        AddCommands::SshKey {
            title,
            private_key_file,
            public_key_file,
            public_key,
            algorithm,
            passphrase,
            project,
            tags,
            json,
        } => {
            let priv_key = fs::read_to_string(&private_key_file)
                .with_context(|| format!("failed to read {}", private_key_file.display()))?;
            let pub_key = read_ssh_public_key(
                &private_key_file,
                public_key_file.as_deref(),
                public_key.as_deref(),
            )?;
            let p = make_ssh_key_payload(
                title,
                priv_key,
                pub_key,
                algorithm.as_deref(),
                passphrase,
                project,
                tags,
            )?;
            (p, json)
        }
    };

    let item_title = payload.title().to_string();
    let item_kind = payload.kind_name().to_string();
    let item_project = payload.effective_project();
    let id = store.put_item(&vault_id, None, payload)?;
    let _ = store.append_audit(
        "cli",
        "item_saved",
        Some(&id),
        None,
        None,
        None,
        Some(200),
        &serde_json::json!({ "title": item_title, "kind": item_kind }).to_string(),
    );

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "item_id": id,
                "title": item_title,
                "kind": item_kind,
                "project": item_project,
            }))?
        );
    } else {
        println!(
            "Added `{}` ({}) [kind={}, project={}].",
            item_title,
            id,
            item_kind,
            item_project.as_deref().unwrap_or("未归类")
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_get_command(
    store: &VaultStore,
    id_or_title: &str,
    project: Option<&str>,
    kind: Option<&str>,
    env: Option<&str>,
    field: Option<&str>,
    reveal: bool,
    json: bool,
) -> Result<()> {
    let resolved = resolve_item(store, id_or_title, project, kind, env)?;
    if let Some(f) = field {
        let val = extract_item_field(&resolved, f, reveal)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "item_id": resolved.item_id,
                    "field": f,
                    "value": val,
                }))?
            );
        } else {
            println!("{val}");
        }
        return Ok(());
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&render_item_json(&resolved, reveal))?
        );
    } else {
        println!("{}", render_item_text(&resolved, reveal));
    }
    Ok(())
}

async fn probe_daemon_unlocked(proxy_url: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1500))
        .build()
    else {
        return false;
    };
    let Ok(resp) = client.get(format!("{proxy_url}/_veyl/health")).send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(v) = resp.json::<serde_json::Value>().await else {
        return false;
    };
    v["unlocked"].as_bool().unwrap_or(false) || v["routes_count"].as_u64().unwrap_or(0) > 0
}

fn handle_projects_command(store: &VaultStore, json_out: bool) -> Result<()> {
    #[derive(Default)]
    struct ProjAgg {
        is_unassigned: bool,
        count: usize,
        envs: std::collections::BTreeSet<String>,
        kinds: BTreeMap<String, usize>,
    }

    let items = store.list_summaries(None, None)?;
    let mut map: BTreeMap<String, ProjAgg> = BTreeMap::new();
    for it in items {
        let (name, unassigned) = match it.project {
            Some(p) => (p, false),
            None => ("未归类".to_string(), true),
        };
        let agg = map.entry(name).or_default();
        agg.is_unassigned = unassigned;
        agg.count += 1;
        if let Some(e) = it.env {
            agg.envs.insert(e);
        }
        *agg.kinds.entry(it.kind).or_insert(0) += 1;
    }

    let mut rows: Vec<serde_json::Value> = map
        .into_iter()
        .map(|(name, agg)| {
            serde_json::json!({
                "project": name,
                "is_unassigned": agg.is_unassigned,
                "item_count": agg.count,
                "envs": agg.envs.into_iter().collect::<Vec<_>>(),
                "kinds": agg.kinds,
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        let ua = a["is_unassigned"].as_bool().unwrap_or(false);
        let ub = b["is_unassigned"].as_bool().unwrap_or(false);
        ua.cmp(&ub)
            .then_with(|| a["project"].as_str().cmp(&b["project"].as_str()))
    });

    print_project_rows(&rows, json_out)?;
    Ok(())
}

fn handle_file_command(store: &mut VaultStore, action: FileCommands) -> Result<()> {
    match action {
        FileCommands::Usage { json } => {
            let usage = store.storage_usage()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&usage)?);
            } else {
                println!(
                    "Used: {} / {} (max {} / file, {} file(s))",
                    format_bytes(usage.used_bytes),
                    format_bytes(usage.max_total_bytes),
                    format_bytes(usage.max_file_bytes),
                    usage.file_count,
                );
            }
        }
        FileCommands::Add {
            path,
            title,
            project,
            env,
            tags,
            notes,
            json,
        } => {
            let vault_id = store.default_personal_vault_id()?;
            let att = store.store_file_blob_from_path(&vault_id, &path, None, None)?;
            let resolved_title = clean_opt_str(title.as_deref())
                .unwrap_or_else(|| att.file_name.clone());
            let payload = ItemPayload::SecureFile(SecureFilePayload {
                title: resolved_title.clone(),
                project: clean_opt_str(project.as_deref()),
                env: clean_opt_str(env.as_deref()),
                tags,
                file: att.clone(),
                notes: clean_opt_str(notes.as_deref()),
                attachments: vec![],
            });
            let item_id = match store.put_item(&vault_id, None, payload) {
                Ok(id) => id,
                Err(e) => {
                    let _ = store.delete_file_blob(&att.blob_id);
                    return Err(e.into());
                }
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "item_id": item_id,
                        "title": resolved_title,
                        "attachment": att,
                    }))?
                );
            } else {
                println!(
                    "Stored encrypted file `{}` ({}) -> item_id={}, blob_id={}",
                    att.file_name,
                    format_bytes(att.size_bytes),
                    item_id,
                    att.blob_id,
                );
            }
        }
        FileCommands::List {
            project,
            query,
            json,
        } => {
            let q_lower = clean_opt_str(query.as_deref()).map(|s| s.to_ascii_lowercase());
            let mut entries = Vec::new();
            for (item_id, _vid, _vt, payload) in store.all_unlocked_items()? {
                let all_atts = payload.all_attachments();
                if !matches!(payload, ItemPayload::SecureFile(_)) && all_atts.is_empty() {
                    continue;
                }
                let eff_proj = payload.effective_project();
                if !matches_project_filter(eff_proj.as_deref(), project.as_deref()) {
                    continue;
                }
                if let Some(ref q) = q_lower {
                    let title_hit = payload.title().to_ascii_lowercase().contains(q);
                    let att_hit = all_atts
                        .iter()
                        .any(|a| a.file_name.to_ascii_lowercase().contains(q));
                    if !title_hit && !att_hit {
                        continue;
                    }
                }
                entries.push(serde_json::json!({
                    "item_id": item_id,
                    "title": payload.title(),
                    "kind": payload.kind_name(),
                    "project": eff_proj,
                    "env": payload.env(),
                    "attachments": all_atts,
                }));
            }
            let usage = serde_json::to_value(store.storage_usage()?)?;
            print_file_entries(&usage, &entries, json)?;
        }
        FileCommands::Export { id, out, json } => {
            let blob_id = match store.get_item(&id) {
                Ok(ItemPayload::SecureFile(sf)) => sf.file.blob_id,
                _ => id.clone(),
            };
            let exported = store.export_file_blob_to_path(&blob_id, &out)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "blob_id": blob_id,
                        "exported_bytes": exported,
                        "out": out,
                    }))?
                );
            } else {
                println!(
                    "Decrypted {} ({}) -> {}",
                    blob_id,
                    format_bytes(exported as u64),
                    out.display()
                );
            }
        }
        FileCommands::Attach {
            item_id,
            path,
            json,
        } => {
            let (att, _) = store.attach_file_to_item_from_path(&item_id, &path, None, None)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "item_id": item_id,
                        "attachment": att,
                    }))?
                );
            } else {
                println!(
                    "Attached `{}` ({}) -> item_id={}, blob_id={}",
                    att.file_name,
                    format_bytes(att.size_bytes),
                    item_id,
                    att.blob_id,
                );
            }
        }
        FileCommands::Detach {
            item_id,
            blob_id,
            json,
        } => {
            store.remove_attachment_from_item(&item_id, &blob_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "detached": true,
                        "item_id": item_id,
                        "blob_id": blob_id,
                    }))?
                );
            } else {
                println!("Detached blob `{blob_id}` from item `{item_id}`.");
            }
        }
        FileCommands::Rm { item_id, json } => {
            store.delete_item(&item_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "deleted": true,
                        "item_id": item_id,
                    }))?
                );
            } else {
                println!("Deleted item `{item_id}` and cleaned up orphaned file blobs.");
            }
        }
    }
    Ok(())
}

fn sync_blobs_with_relay(
    rt: &tokio::runtime::Runtime,
    client: &reqwest::Client,
    relay: &str,
    account_id: &str,
    auth_token_b64: &str,
    store: &VaultStore,
) -> Result<(usize, usize)> {
    let mut blobs_pushed = 0usize;
    let dirty = store.list_dirty_blobs(false)?;
    for rec in dirty {
        if rec.deleted {
            let st = rt.block_on(async {
                client
                    .delete(format!("{relay}/_veyl/sync/blobs/{}", rec.blob_id))
                    .header("X-Veyl-Account", account_id)
                    .header("X-Veyl-Auth", auth_token_b64)
                    .send()
                    .await
                    .map(|r| r.status().as_u16())
            });
            match st {
                Ok(200) => {
                    store.mark_blob_synced(&rec.blob_id)?;
                    blobs_pushed += 1;
                }
                Ok(404) => return Ok((blobs_pushed, 0)),
                _ => {}
            }
        } else {
            let resp = rt.block_on(async {
                client
                    .put(format!("{relay}/_veyl/sync/blobs/{}", rec.blob_id))
                    .header("X-Veyl-Account", account_id)
                    .header("X-Veyl-Auth", auth_token_b64)
                    .json(&serde_json::json!({
                        "vault_id": rec.vault_id,
                        "crypto_version": rec.crypto_version,
                        "nonce_b64": rec.nonce_b64,
                        "ciphertext_b64": rec.ciphertext_b64,
                        "size_bytes": rec.size_bytes,
                        "updated_at": rec.updated_at,
                    }))
                    .send()
                    .await
            });
            match resp {
                Ok(r) if r.status().is_success() => {
                    store.mark_blob_synced(&rec.blob_id)?;
                    blobs_pushed += 1;
                }
                Ok(r) if r.status().as_u16() == 404 => return Ok((blobs_pushed, 0)),
                Ok(r) if r.status().as_u16() == 413 => {
                    bail!("remote relay rejected encrypted file blob (50 MB / 10 MB quota exceeded)")
                }
                _ => {}
            }
        }
    }

    let mut blobs_pulled = 0usize;
    for blob_id in store.missing_local_blob_ids()? {
        let resp = rt.block_on(async {
            client
                .get(format!("{relay}/_veyl/sync/blobs/{blob_id}"))
                .header("X-Veyl-Account", account_id)
                .header("X-Veyl-Auth", auth_token_b64)
                .send()
                .await
        });
        if let Ok(r) = resp {
            if r.status().is_success() {
                if let Ok(v) = rt.block_on(r.json::<serde_json::Value>()) {
                    if let Ok(rec) = serde_json::from_value::<SyncBlobRecord>(v["blob"].clone()) {
                        store.apply_remote_blob(&rec)?;
                        blobs_pulled += 1;
                    }
                }
            }
        }
    }
    Ok((blobs_pushed, blobs_pulled))
}

#[allow(clippy::too_many_arguments)]
fn handle_project_create(
    store: &mut VaultStore,
    name: &str,
    env: &str,
    repo: Option<&str>,
    env_file: Option<&Path>,
    set_secrets: &[String],
    set_public: &[String],
    tags: Vec<String>,
    json_out: bool,
) -> Result<()> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        bail!("project name cannot be empty");
    }
    let vault_id = store.default_personal_vault_id()?;
    let norm_repo = repo
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_repo_str)
        .transpose()?;

    if let Some(path) = env_file {
        if !set_secrets.is_empty() || !set_public.is_empty() {
            bail!("pass either --env-file or --set/--set-public flags, not both");
        }
        let content = Zeroizing::new(
            fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?,
        );
        let result = import_dotenv_for_project(
            store,
            &vault_id,
            &content,
            env,
            norm_repo.as_deref(),
            Some(clean_name),
            "imported",
        )?;
        let secret_count = result.api_secrets.len();
        let bundle_count = result.bundle_entries;
        let _ = store.append_audit(
            "cli",
            "project_create",
            None,
            None,
            None,
            None,
            Some(200),
            &serde_json::json!({
                "project": clean_name,
                "env": env,
                "api_secrets": secret_count,
                "bundle_entries": bundle_count,
            })
            .to_string(),
        );
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "project": clean_name,
                    "env": env,
                    "api_secrets": secret_count,
                    "bundle_entries": bundle_count,
                }))?
            );
        } else {
            println!(
                "Created/updated project `{clean_name}` ({env}) from {} -> {secret_count} api_secret(s), {bundle_count} env var(s).",
                path.display()
            );
        }
        return Ok(());
    }

    let secrets: Vec<(String, String)> = set_secrets
        .iter()
        .map(|s| parse_kv_pair(s))
        .collect::<Result<_>>()?;
    let public_vars: Vec<(String, String)> = set_public
        .iter()
        .map(|s| parse_kv_pair(s))
        .collect::<Result<_>>()?;
    let payload = make_env_bundle_payload(
        None,
        clean_name.to_string(),
        env.to_string(),
        norm_repo.as_deref(),
        secrets,
        public_vars,
        tags,
    )?;
    let var_count = match &payload {
        ItemPayload::EnvBundle(eb) => eb.entries.len(),
        _ => 0,
    };
    let item_id = store.put_item(&vault_id, None, payload)?;
    let _ = store.append_audit(
        "cli",
        "project_create",
        Some(&item_id),
        None,
        None,
        None,
        Some(200),
        &serde_json::json!({
            "project": clean_name,
            "env": env,
            "entries": var_count,
        })
        .to_string(),
    );
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "item_id": item_id,
                "project": clean_name,
                "env": env,
                "entries": var_count,
            }))?
        );
    } else {
        println!(
            "Created project `{clean_name}` ({env}) env_bundle `{item_id}` with {var_count} variable(s)."
        );
    }
    Ok(())
}
