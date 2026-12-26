---
name: kuropass
description: >-
  Default autonomous zero-plaintext secrets, credentials, and environment workflow across ALL
  projects via KuroPass MCP and CLI. Activate automatically whenever a task touches `.env` files,
  API keys, tokens, database URLs, SSH keys, cloud/deploy credentials (OpenAI, DeepSeek, Anthropic,
  Cloudflare, Railway, Supabase, GitHub, Stripe, Creem, etc.), authenticated HTTP API requests,
  encrypted config files (kubeconfig, VPN, certificates), team secret sharing, or any workspace
  containing `.kuropass.toml`.
---

# KuroPass Autonomous Zero-Plaintext Workflow

KuroPass is the source of truth for secrets across every project. Real credentials live only inside the local encrypted vault and unlocked `KuroPass.app` / `kuropassd` RAM — never in LLM context or plaintext `.env` files.

**Core principle: handle all routine secrets plumbing autonomously without asking the user to run CLI commands, edit projects in the App, or invent dev secrets.**

## 1. Non-Negotiable Guardrails

1. **Never read plaintext secrets into context**: Do NOT `read_file`, `cat`, `sed`, or `grep` values from `.env`, `.env.local`, `.env.prod`, private keys, or credential dumps.
2. **Never reveal raw values**: Do NOT run `kuropass get --reveal`, `kuropass get --field password`, `env`, or `printenv` on secret variables.
3. **Never fall back to plaintext when locked**: If KuroPass is locked or offline, stop and ask the user to unlock **KuroPass App** (or run `kuropass unlock`). Do not read `.env` as a workaround.
4. **Never auto-load or auto-generate `prod`**: Only touch `prod` when the user explicitly requests production.

## 2. Autonomous Zero-Friction Loop (Run Automatically in Any Project)

Whenever a project task needs env vars, credentials, SSH hosts, API keys, or encrypted files, execute these steps **yourself without asking the user**:

1. **Inspect context**: Call MCP `kuropass_project_context(cwd="<workspace_root>")`.
2. **Auto-onboard if unbound or `.env` exists**: Call MCP `kuropass_onboard_workspace(cwd="<workspace_root>", project?)`. KuroPass encrypts & imports local `.env`/`.env.local` directly on disk (zero plaintext returned), TOFU-trusts the Git repo, and writes `.kuropass.toml`.
3. **Auto-organize unassigned vault items**: If matching SSH keys, logins, or API secrets sit unassigned (`kuropass_list_items(query)`), call MCP `kuropass_update_metadata(item_ids, project, add_tags?, repo?)` so the project stays clean automatically.
4. **Auto-generate missing internal dev/test secrets**: If `missing_required_env` contains internal secrets (`JWT_SECRET_KEY`, `SESSION_SECRET`, `WEBHOOK_SECRET`, `SIGNING_KEY`, etc.) or safe non-secret local defaults (`PAYMENT_MODE=sandbox`, local sqlite path), call MCP `kuropass_generate_secret(project, env, entries)`. KuroPass generates CSPRNG secrets directly in the encrypted vault (never returned in plaintext, never overwrites existing keys).
5. **Run work directly**: Execute API calls via `kuropass_http_request` or run tests/servers/migrations/deploys via `kuropass run -- <cmd>` (or `kuropass run --raw-inject -- <cmd>` in bound directories).

**Only ask the user for manual input in 2 cases**:
- KuroPass App is locked/offline (`kuropass_status` shows locked/offline).
- An external third-party API key or production password that cannot be generated locally must be entered once by the user.

## 3. Tool Routing Matrix (MCP vs CLI)

| Task | Use | Tool / Command |
| :--- | :--- | :--- |
| Inspect project env keys, handles, logins, SSH, files | **MCP** | `kuropass_project_context(cwd)` |
| Search across all vault item kinds | **MCP** | `kuropass_list_items(project, kind, env, query)` |
| Auto-import `.env`, trust Git repo, write `.kuropass.toml` | **MCP** | `kuropass_onboard_workspace(cwd, project?)` |
| Auto-assign items to a project / add tags / bind repo | **MCP** | `kuropass_update_metadata(item_ids, project, add_tags?, repo?)` |
| Auto-generate CSPRNG internal secrets or store public dev defaults | **MCP** | `kuropass_generate_secret(project, env, entries)` |
| Call an authenticated external HTTPS API | **MCP** | `kuropass_http_request(handle, method, url, headers?, body?, reason)` |
| Get a short-lived placeholder lease + proxy route | **MCP** | `kuropass_request_lease(handle, reason, ttl_sec?)` |
| Run dev server, pytest, migrations, build, deploy scripts | **CLI** | `kuropass run -- <cmd>` (or `--raw-inject` in `.kuropass.toml`/trusted dirs; stdout/stderr auto-redacted) |
| Export an encrypted file (kubeconfig / `.ovpn` / `.pem`) for temporary use | **CLI** | `kuropass file export <item_id> --out <gitignored_path>` |
| Share project/items with teammates or claim inbox shares | **MCP** | `kuropass_share_create_link`, `kuropass_share_send_direct`, `kuropass_share_inbox`, `kuropass_share_accept` |

## 4. Cross-Project Manifest (`.kuropass.toml`)

Every project keeps a zero-plaintext `.kuropass.toml` at its root (safe to commit to Git; works across Git worktrees and AI clients):

```toml
project = "my-project"
default_env = "dev"

[env]
required = ["DATABASE_URL", "JWT_SECRET_KEY", "OPENAI_API_KEY"]

[files]
kubeconfig = "k8s-prod.yaml"
```

## 5. Fast Troubleshooting

- **Check daemon + current directory binding**: `kuropass status`
- **Full environment self-check**: `kuropass doctor`
- **`--raw-inject` blocked by A2 policy**: Call `kuropass_onboard_workspace(cwd)` first to bind `.kuropass.toml` / Git trust, then retry.
