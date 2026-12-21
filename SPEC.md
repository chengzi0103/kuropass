# Veyl 工程架构规格说明书（SPEC v1.5）

> **一句话定位**：面向「人 + AI Agent」的开源内核、本地优先、全端统一体验密钥库——一套 **Flutter UI** 覆盖 **macOS / iPadOS / iOS / Android**，配合系统级原生 AutoFill/Passkey 扩展替代 Bitwarden / 1Password；给 AI Agent 调用 API Key 与 OAuth 凭证时全程零明文暴露，并在触及高危生产凭证时通过手机生物识别（Face ID / Android Biometric）端到端加密一键审批。

---

## 1. 产品定位与非目标（Product Positioning & Non-Goals）

### 1.1 核心设计原则

1. **同一套库管全量凭证**：网页账密（`login`）、Passkey（`passkey`）、API 密钥（`api_secret`）、OAuth 凭证（`oauth_credential`）、环境变量包（`env_bundle`）、SSH 密钥（`ssh_key`）、安全笔记（`secure_note`）共享同一个端到端加密引擎、同步引擎、授权引擎和审计账本。
2. **Agent 零明文（Zero-Plaintext Agent Access）**：AI Agent（Claude Code、Codex、OpenClaw、MCP 客户端、自动化脚本）默认只拿**随机占位符句柄**或通过**本地无明文代理 / MCP 网关**发起请求。明文凭证仅在 `veyld` 守护进程内存中存在并在出站网络层注入，绝不进入 LLM 上下文、`.env` 文件或磁盘日志。
3. **人手主权与手机审批（Human-in-the-Loop）**：日常开发（`dev` / 只读 `GET`）按白名单策略自动放行；高危写操作（`prod` / `POST` / `DELETE` / 新域名）执行**内容级护栏（校验 JSON Body 约束，防 Confused Deputy）**并按任务级作用域签发带额度租约（**反审批疲劳**），经手机 Face ID 确认后生效。
4. **本地优先 + 零知识中继（Local-First & Zero-Knowledge Relay）**：离线状态下本地读取、AutoFill、CLI 注入、本地代理与 Touch ID 审批全部可用；云端中继服务器（`veyl-relay`）对 Veyl Cloud 商业 SaaS 与用户 Docker 自建保持**完全同源**，服务器永远看不到明文和元信息。
5. **Open-Core 信任模型**：Rust 安全核心、密码学协议、同步中继、CLI 与 MCP Server 采用双许可开源（`MIT OR Apache-2.0`）供独立审计；Apple 原生客户端与商业云运维服务作为上层体验与商业化载体。
6. **零锁定可迁移（Zero Lock-in via FIDO CXF）**：原生支持 FIDO 联盟 Credential Exchange Format（CXF）加密导入与导出（含 Passkey），配合离线多目标加密快照（`.veylbackup`），彻底消除厂商涨价与自建宕机焦虑。

### 1.2 V1 明确非目标（Explicit Non-Goals）

- **V1 不做 Chrome / Firefox 浏览器 DOM 自动填充扩展**：全网奇葩登录表单的 DOM 注入维护成本极高。V1 借助 macOS / iOS 系统级 `AuthenticationServices` 一次接管 Safari 与所有原生 App 的账密、TOTP 与 Passkey；Chrome / Arc 扩展（通过 Native Messaging 直连本地 `veyld`）归入 Phase 4。
- **V1 不做重型企业合规套件**：不引入 SOC2 SIEM 导出、SCIM 目录同步、RBAC 复杂组织树；先服务好个人开发者与 2–30 人高密度 AI 研发团队。
- **V1 不提供默认读取明文的 MCP 工具**：MCP 协议层默认禁止任何返回明文密钥的 RPC，防止 Prompt Injection 直接诱导模型调用读密接口。

---

## 2. Monorepo 架构与系统拓扑（Monorepo Layout & System Architecture）

### 2.1 系统架构拓扑

```text
+-----------------------------------------------------------------------------------+
|            Cross-Platform UI (Flutter 3.38+: macOS / iPadOS / iOS / Android)      |
|  +------------------+  +-------------------+  +--------------------------------+  |
|  |  Veyl App (Dart) |  | OS Native AutoFill|  |  OS Push Decryption Extension  |  |
|  | Adaptive Desktop/|  | Apple AuthSvcs /  |  | Apple UNNotificationService /  |  |
|  | Tablet/Mobile UI |  | Android Autofill  |  | Android FCM Biometric Prompt   |  |
|  +--------+---------+  +---------+---------+  +---------------+----------------+  |
+-----------|----------------------|----------------------------|-------------------+
            | (flutter_rust_bridge) | (C-FFI / Swift & Kotlin)  |
            v                      v                            v
+-----------------------------------------------------------------------------------+
|                       Rust Shared Core (MIT / Apache-2.0)                         |
|  +-----------------------------------------------------------------------------+  |
|  |          veyl-ffi (XCFramework / Android .so via flutter_rust_bridge)       |  |
|  +-----------------------------------------------------------------------------+  |
|                                                                                   |
|  +---------------+   +----------------+   +----------------+   +---------------+  |
|  |  veyl-crypto  |   |   veyl-store   |   |  veyl-policy   |   |  veyl-daemon  |  |
|  | Argon2id/HKDF |   | SQLite Blob +  |   | Host/Method/   |   | (veyld) IPC + |  |
|  | XChaCha20/Ed  |   | In-Mem Index   |   | Path/TTL Lease |   | Audit Chain   |  |
|  +-------+-------+   +-------+--------+   +--------+-------+   +-------+-------+  |
|          |                   |                     |                   |          |
|  +-------+-------------------+---------------------+-------------------+-------+  |
|  |               Agent Zero-Plaintext Surface (Local Runtime)                  |  |
|  |  veyl-cli (veyl run + Streaming Redactor) | veyl-proxy (HTTP) | veyl-mcp    |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------|-----------------------------------------+
                                          | HTTPS + WSS (Ciphertext Blobs & Signed Challenges)
                                          v
+-----------------------------------------------------------------------------------+
|               Zero-Knowledge Relay (veyl-relay: SaaS & Self-Hosted)               |
|    Axum + PostgreSQL (Opaque Envelopes, Optimistic Sync) + APNs HTTP/2 Forward    |
+-----------------------------------------------------------------------------------+
```

### 2.2 Monorepo 目录结构

```text
veyl/
├── Cargo.toml                         # Rust workspace 配置
├── SPEC.md                            # 本架构规格书
├── crates/
│   ├── veyl-crypto/                   # Argon2id、HKDF-SHA256、XChaCha20-Poly1305、X25519、Ed25519、SecretKey 编解码
│   ├── veyl-store/                    # SQLite 密文持久层、内存解密索引、哈希链审计日志、冲突合并
│   ├── veyl-policy/                   # 域名白名单、HTTP 方法/路径规则引擎、租约状态机（Grant）
│   ├── veyl-proxy/                    # 显式反向代理 (/r/<alias>) + 选择性 HTTPS CONNECT 正向代理 + 抗外泄拦截
│   ├── veyl-mcp/                      # Model Context Protocol (stdio + Unix socket) 零明文工具集
│   ├── veyl-daemon/                   # 常驻守护进程 veyld（Unix Socket IPC、SSH Agent Socket、进程签名校验、定时锁库）
│   ├── veyl-cli/                      # 用户 CLI 工具 veyl（run 注入脱敏、hook、ssh-sign、import、proxy、mcp）
│   ├── veyl-ffi/                      # flutter_rust_bridge / C-FFI 绑定层，输出 macOS/iOS XCFramework 与 Android JNI .so
│   └── veyl-relay/                    # 云端/自建统一同步与 E2EE 审批中继服务（Axum + PostgreSQL + APNs/FCM）
├── apps/
│   ├── veyl_app/                      # 统一跨端 Flutter 3.38+ 应用（一套 Dart UI 覆盖 macOS / iPadOS / iOS / Android）
│   │   ├── lib/                       # 自适应响应式 UI（Desktop/iPad 双栏分屏 + 手机底栏导航 + Quick Access）
│   │   ├── macos/VeylAutoFill/        # macOS AuthenticationServices 轻量扩展（直连 veyl-ffi）
│   │   ├── ios/VeylAutoFill/          # iOS/iPadOS 全局自动填充扩展（< 20MB 局部解密）
│   │   ├── ios/VeylNotificationService/# APNs 静默唤醒解密与 Face ID 审批动作处理扩展
│   │   └── android/.../autofill/      # Kotlin 极薄原生壳（AutofillService / CredentialManager Passkey / FCM E2EE）
│   └── browser-ext/                   # Phase 4 预留：Chrome / Arc Manifest V3 + Native Messaging Host
└── deploy/
    ├── Dockerfile.relay
    └── docker-compose.yml             # 自建用户一键部署配置
```

### 2.3 系统效率与性能红线（Performance & Efficiency Budget）

为保证加入全部日常便利能力后仍保持极轻、秒开、零掉帧的原生体验，所有客户端与守护进程受以下硬性资源预算约束：

| 组件 / 关键路径 | 性能与资源红线 | 工程保障手段 |
| :--- | :--- | :--- |
| **`veyld` 常驻守护进程** | `< 20 MB RSS` | 纯 Rust 静态链接，零 Electron/Node/Python 运行时常驻 |
| **`veyl_app`（macOS 菜单栏 + Quick Access）** | `< 45 MB RSS` | Flutter 桌面常驻引擎 + 懒加载视图树，结合系统 `hotkey_manager`/`tray_manager` 保持低开销 |
| **`InMemoryIndex` 加载与检索** | 5,000 条全量解锁 `< 10 ms`；Quick Access 模糊检索 `< 3 ms` | 连续内存紧凑索引 + 零正则默认前缀/子序列打分 |
| **`veyl hook` 终端目录切换** | `< 5 ms` | 仅走本地 `~/.veyl/veyld.sock` 单次轻量查询，严格零网络 I/O |
| **`veyl-proxy` 本地出站转发** | 附加延迟 `P99 < 2 ms` | Tokio 异步流式零拷贝转发，不阻断 LLM SSE 流式吐字 |
| **`VeylIOSAutoFill` 扩展峰值内存** | `< 20 MB` | 按目标域名局部解密候选条目，远低于 iOS 扩展 ~30–60MB 系统内存杀手线 |

> **核心效率原则（按需触发、零后台轮询）**：前台浏览器 URL / 活动窗口上下文**仅在用户按下 `Quick Access` 快捷键的毫秒瞬间读取一次**，平时严禁后台定时轮询 Accessibility 树，确保空闲状态 CPU 占用严格保持 `0%`。

---

## 3. 密码学协议与密钥层级（Cryptographic Protocol & Key Hierarchy）

所有密码学原语禁止自研实现，统一封装在 `crates/veyl-crypto`，底层选用经广泛审计的 RustCrypto / Dalek 生态库（`argon2`、`chacha20poly1305`、`hkdf`、`sha2`、`x25519-dalek`、`ed25519-dalek`、`zeroize`）。

### 3.1 原语选型与参数

| 用途 | 算法 / 标准 | 参数规格 | 选择理由 |
| :--- | :--- | :--- | :--- |
| 口令拉伸 KDF | **Argon2id** (v0x13) | `m = 65536 KiB` (64 MiB), `t = 3`, `p = 4`, 输出 `32 bytes`；参数随账户头持久化支持未来平滑升级 | 抗 GPU/ASIC 离线爆破，且在移动端/桌面端控制在 ~150–300ms |
| 对称认证加密 AEAD | **XChaCha20-Poly1305** | `256-bit` 密钥，`192-bit` (24B) 随机 Nonce，`128-bit` Tag | 192-bit 随机 Nonce 支持多设备完全离线并发写入而无碰撞风险 |
| 密钥派生 | **HKDF-SHA256** | 严格域分离上下文字符串 `info = "veyl:v1:<purpose>"` | 单一主秘材严格隔离出解锁密钥与服务端认证密钥 |
| 非对称密钥封装 | **X25519 + HKDF-SHA256 + XChaCha20-Poly1305** | Ephemeral X25519 ECDH 协商共享秘材再派生成对会话密钥 | 用于团队库 VaultKey 分发与 E2EE 手机审批挑战加密 |
| 数字签名与认证 | **Ed25519** | `32B` 公钥，`64B` 签名 | 设备身份注册、HTTP 请求防篡改 PoP 签名、审批结果不可抵赖签名 |

### 3.2 2SKD 双秘材密钥层级（Two-Secret Key Derivation）

借鉴并简化 1Password 级抗离线爆破模型：即使用户选了较弱的主密码且云端全库被拖，攻击者仍缺少高熵 `SecretKey`，离线爆破成本在计算上不可行。

```text
  [MasterPassword (用户输入)]                 [SecretKey: 128-bit 随身秘钥]
             |                              VL1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX
             v                                           |
  MP_salt = HKDF(account_salt, email_norm, "veyl:v1:mp-salt") |
             |                                           v
  MP_stretched = Argon2id(MasterPassword, MP_salt)   SK_derived = HKDF(SK_raw, account_salt, "veyl:v1:sk")
             \                                           /
              +-------------------+---------------------+
                                  |
                     IKM = MP_stretched || SK_derived
                      /                           \
                     v                             v
   AUK = HKDF(IKM, salt, "veyl:v1:auk")    ServerAuthKey = HKDF(IKM, salt, "veyl:v1:server-auth")
     |  (绝不出端)                           |  (仅用于向 Relay 登录，服务端再做 Argon2id 存储)
     v                                       +--> 服务端无法反推 AUK
  解密 AccountKeyset (AAD = account_id || keyset_version || canonical(kdf_params) || email_norm)
     ├── MasterVaultKey (MVK, 32B) ──▶ 解密个人库 VaultKey (VK)
     ├── AccountSignKey (Ed25519)  ──▶ 签发跨设备信任声明 / 成员公钥证明
     └── AccountEncKey  (X25519)   ──▶ 接收团队共享 VaultKey (VK)
                                           |
                                           v
                        ItemCiphertext = XChaCha20Poly1305(
                            key   = VK,
                            nonce = random_24B,
                            pt    = ItemPayloadBytes,
                            aad   = vault_id || item_id || revision || crypto_version
                        )
```

**关键参数规范**：
- **`SecretKey` 编码**：`16 bytes` CSPRNG 随机熵 + `1 byte` 版本号（`0x01`）+ `1 byte` CRC-8 校验字节 = `18 bytes`，使用无歧义 **Crockford Base32** 编码为 `VL1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`（去掉前缀与校验位后清晰可读，支持扫码录入）。
- **严格 AAD 绑定**：每条密文必须将 `vault_id || item_id || revision || crypto_version` 作为 AEAD Additional Authenticated Data。恶意 Relay 无法将 A 条目密文掉包成 B 条目，也无法对单个条目实施版本回滚攻击。
- **`ServerAuthKey` 与 `AUK` 隔离**：两者通过不同的 HKDF `info` 字符串派生，Relay 服务端拿到 `ServerAuthKey` 后仍执行独立的加盐 Argon2id 哈希存储，因此即使数据库泄露，攻击者既无法冒充用户登录，也无法推导 `AUK`。
- **抗 KDF 降级硬下限（Anti-KDF Downgrade）**：客户端硬编码 Argon2id 最低参数下限（`m >= 65536 KiB`, `t >= 3`, `p >= 1`），且拒绝服务端下发低于本机已钉扎版本的参数；同时将 `canonical(kdf_params) || email_norm` 纳入 `AccountKeyset` 的 AEAD `AAD`，服务端篡改任何 KDF 参数将直接导致解密失败。
- **设备公钥信任链钉扎（Signed Device Registry）**：每台设备注册时，其 `(device_id, sign_public_key, enc_public_key, created_at)` 必须由账户的 `AccountSignKey`（Ed25519）签名并随 `devices` 表同步；未通过账户签名验证的设备公钥一律拒收，防止被攻破的 Relay 偷偷注入“幽灵设备”窃听审批挑战或接收团队库密钥。

### 3.3 Rust 核心密码学类型草图

```rust
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes32(pub [u8; 32]);

pub struct KdfParams {
    pub alg: String,          // "argon2id-v19"
    pub mem_kib: u32,         // 65536
    pub iterations: u32,      // 3
    pub parallelism: u32,     // 4
}

pub struct EncryptedEnvelope {
    pub crypto_version: u16,  // 1
    pub nonce: [u8; 24],      // XChaCha20 random nonce
    pub ciphertext: Vec<u8>,  // payload + 16B Poly1305 tag
}

pub struct AccountKeyset {
    pub keyset_version: u32,
    pub master_vault_key: SecretBytes32,
    pub account_sign_sk: SecretBytes32, // Ed25519 seed
    pub account_enc_sk: SecretBytes32,  // X25519 private scalar
}
```

### 3.4 设备生物识别解锁与内存卫生

1. **Apple 设备快速解锁**：首次使用主密码 + `SecretKey` 解锁后，在本地生成受 Secure Enclave / Keychain 访问控制保护的随机 `DeviceWrapKey`（标记 `kSecAccessControlBiometryCurrentSet`，指纹/面容变更立即失效），用于加密本地持久化的 `AccountKeyset` 或 `AUK` 缓存。日常通过 Touch ID / Face ID 一秒解锁，重启后首次或超过 7 天可策略性要求复验主密码。
2. **内存清零（Zeroize on Drop）**：所有密钥材料、临时派生缓冲及解密后的短暂明文均包装在 `zeroize::Zeroizing<T>` 中，离开作用域自动覆写内存。
3. **进程防护**：`veyld` 启动时强制执行 `setrlimit(RLIMIT_CORE, 0)` 禁止生成核心转储；Linux 设置 `PR_SET_DUMPABLE = 0`，macOS 发布版禁用调试附加；所有内存索引不参与换页（尽力使用 `mlock` 锁定关键密钥页）。

---

## 4. 统一数据模型与本地存储（Unified Data Model & Local Storage）

### 4.1 统一条目载荷（`ItemKind`）

所有条目在加密前序列化为统一的 JSON/MessagePack 载荷，确保网页账密、Passkey、API Key 与脚本配置在同一引擎下工作：

```rust
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemPayload {
    Login(LoginPayload),
    Passkey(PasskeyPayload),
    ApiSecret(ApiSecretPayload),
    OAuthCredential(OAuthCredentialPayload),
    EnvBundle(EnvBundlePayload),
    SshKey(SshKeyPayload),
    SecureNote(SecureNotePayload),
}
```

7 种核心载荷的精确 JSON 结构：

1. **`login`（网站与应用账密）**
   ```json
   {
     "kind": "login",
     "title": "GitHub Personal",
     "tags": ["dev", "sso"],
     "username": "chenzi",
     "password": "correct-horse-battery-staple",
     "uris": [
       { "uri": "https://github.com", "match_mode": "domain" }
     ],
     "totp": {
       "secret_b32": "JBSWY3DPEHPK3PXP",
       "digits": 6,
       "period": 30,
       "algorithm": "SHA1"
     },
     "notes": "Recovery codes in secure note"
   }
   ```
   `match_mode` 枚举：`domain`（主域匹配）、`host`（精确主机含子域）、`exact`（完整前缀/URL）、`regex`（正则）。

2. **`passkey`（WebAuthn 无密码通行密钥）**
   ```json
   {
     "kind": "passkey",
     "title": "Linear Passkey",
     "tags": ["work"],
     "rp_id": "linear.app",
     "rp_name": "Linear",
     "user_handle": "b64u_user_id",
     "user_name": "chenzi@veyl.sh",
     "credential_id": "b64u_cred_id",
     "private_key_pkcs8": "b64u_es256_pkcs8",
     "sign_count": 14
   }
   ```

3. **`api_secret`（Agent 零明文核心条目）**
   ```json
   {
     "kind": "api_secret",
     "title": "Stripe Live Production",
     "env": "prod",
     "tags": ["billing", "agent-allowed"],
     "value": "sk_live_51N...",
     "env_var": "STRIPE_API_KEY",
     "inject_mode": "header",
     "header_name": "Authorization",
     "header_prefix": "Bearer ",
     "allowed_hosts": ["api.stripe.com"],
     "risk_tier": "high",
     "expires_at": 1829404800,
     "previous_value": null,
     "rotation_grace_until": null,
     "history": [],
     "rules": [
       {
         "methods": ["GET", "HEAD"],
         "path_prefix": "/v1/",
         "action": "allow",
         "max_ttl_sec": 3600
       },
       {
         "methods": ["POST", "DELETE"],
         "path_prefix": "/v1/refunds",
         "action": "require_approval",
         "max_ttl_sec": 300,
         "body_constraints": [
           { "json_path": "$.amount", "max_number": 50000 },
           { "json_path": "$.currency", "allow_values": ["usd", "eur"] }
         ]
       },
       {
         "methods": ["*"],
         "path_prefix": "/",
         "action": "deny",
         "max_ttl_sec": 0
       }
     ]
   }
   ```
   `inject_mode` 枚举：`header`（HTTP 请求头注入）、`query`（URL Query 参数注入）、`basic`（HTTP Basic 用户名/密码拼接）、`env`（仅用于 `--raw-inject` 进程注入）。`risk_tier` 枚举：`low` | `medium` | `high`。`history` 保留最近 10 个已加密历史版本（配合 `previous_value` 与 `rotation_grace_until` 实现双 Key 平滑轮换与一键回滚）。

4. **`env_bundle`（项目多变量环境变量集）**
   ```json
   {
     "kind": "env_bundle",
     "title": "Outuo Backend Staging",
     "project": "outuo-global",
     "env": "staging",
     "tags": ["backend"],
     "git_repos": [
       {
         "repo_id": "github.com/chenzi/outuo-global",
         "branch_env_map": { "main": "prod", "staging": "staging", "*": "dev" },
         "auto_inject_mode": "proxy_placeholder"
       }
     ],
     "entries": [
       { "key": "DATABASE_URL", "value": "postgres://...", "secret": true },
       { "key": "LOG_LEVEL", "value": "info", "secret": false }
     ]
   }
   ```
   `api_secret` 与 `oauth_credential` 同样支持可选 `git_repos` 字段；所有 Git URL（SSH / HTTPS）统一归一化为小写 `host/owner/repo`。

5. **`ssh_key`（SSH 密钥对）**
   ```json
   {
     "kind": "ssh_key",
     "title": "Prod Bastion Ed25519",
     "tags": ["infra"],
     "algorithm": "ed25519",
     "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----...",
     "public_key": "ssh-ed25519 AAAAC3NzaC1l...",
     "passphrase": null
   }
   ```

6. **`secure_note`（加密笔记与自定义字段）**
   ```json
   {
     "kind": "secure_note",
     "title": "AWS Root Recovery Codes",
     "tags": ["recovery"],
     "markdown": "## Backup Codes\n...",
     "custom_fields": [
       { "label": "Account ID", "value": "123456789012", "hidden": false }
     ]
   }
   ```

7. **`oauth_credential`（OAuth 2.1 自动续期凭证，解决 MCP 静态 Key 泛滥与 OAuth 样板痛点）**
   ```json
   {
     "kind": "oauth_credential",
     "title": "GitHub Copilot & Repo OAuth",
     "provider": "github",
     "token_url": "https://github.com/login/oauth/access_token",
     "client_id": "Ov23li...",
     "scopes": ["repo:status", "read:user"],
     "access_token": "ghu_...",
     "refresh_token": "ghr_...",
     "expires_at": 1797232200,
     "allowed_hosts": ["api.github.com"],
     "risk_tier": "medium",
     "rules": [
       { "methods": ["GET"], "path_prefix": "/", "action": "allow", "max_ttl_sec": 3600 },
       { "methods": ["POST", "PUT", "DELETE"], "path_prefix": "/repos/", "action": "require_approval", "max_ttl_sec": 300 }
     ]
   }
   ```
   `veyld` 在后台临近 `expires_at` 时自动使用 `refresh_token` 静默换新 `access_token` 并加密回写本地/同步，Agent 全程仅接触 `veyl_ph_...` 占位符或调用 `veyl_http_request`，永不暴露 `access_token` 与 `refresh_token`。

### 4.2 磁盘零明文元数据原则（Zero Plaintext Metadata on Disk）

> **核心安全约束**：磁盘 SQLite 文件中绝不出现条目标题、域名、URL、标签、密钥名称或任何明文字段。

- 所有人类可读字段与策略字段（`kind`、`title`、`uris`、`allowed_hosts`、`rules`、`tags`、`value`）全部加密封装在 `items.ciphertext` 中。
- 守护进程 `veyld` 解锁时，使用当前已解密的 `VaultKey` 对非删除条目做一次全量解密，在内存中构建 `InMemoryIndex`（按 `item_id`、小写 `title`、`uri_host`、`allowed_hosts`、`env` 建倒排索引）。以 XChaCha20-Poly1305 在 Apple Silicon 上的吞吐（> 1 GB/s），**5,000 条条目全量加载建索引耗时 < 10ms**。
- 当锁库或进程退出时，`InMemoryIndex` 被立即释放并零化（`zeroize`）。
- **物理隔离路径**：本地数据库强制保存在受 OS 权限保护的容器目录（Apple 为 `~/Library/Group Containers/group.sh.veyl.shared/veyl.db`，Linux 为 `~/.local/share/veyl/veyl.db`，权限 `0600`），严禁写入任何代码仓库或工作区目录。

### 4.3 本地 SQLite DDL（`veyl-store`）

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;

CREATE TABLE accounts (
    account_id          TEXT PRIMARY KEY,
    email               TEXT NOT NULL UNIQUE,
    account_salt        BLOB NOT NULL,       -- 32 bytes random
    kdf_params_json     TEXT NOT NULL,       -- Argon2id params
    keyset_version      INTEGER NOT NULL,
    encrypted_keyset    BLOB NOT NULL,       -- AUK AEAD(AccountKeyset)
    relay_url           TEXT,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE devices (
    device_id           TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    device_name         TEXT NOT NULL,
    platform            TEXT NOT NULL,       -- 'macos' | 'ios' | 'linux'
    sign_public_key     BLOB NOT NULL,       -- Ed25519 32B
    enc_public_key      BLOB NOT NULL,       -- X25519 32B
    account_signature   BLOB NOT NULL,       -- Ed25519(AccountSignKey, device_id || sign_public_key || enc_public_key)
    is_trusted          INTEGER NOT NULL DEFAULT 1,
    is_current          INTEGER NOT NULL DEFAULT 0,
    last_seen_at        INTEGER NOT NULL
);

CREATE TABLE vaults (
    vault_id            TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    vault_type          TEXT NOT NULL,       -- 'personal' | 'team' | 'shared_in'
    source_account_id   TEXT,                -- 发送方账户 ID（个人库为 NULL）
    share_role          TEXT,                -- 'editor' | 'viewer' | 'no_reveal_ui' | 'delegated_proxy'
    expires_at          INTEGER,             -- 临时分享自动过期时间（永久库为 NULL）
    wrapped_vault_key   BLOB NOT NULL,       -- MVK-wrapped or X25519-wrapped VK
    encrypted_meta      BLOB NOT NULL,       -- VK AEAD({ name, icon, color })
    server_revision     INTEGER NOT NULL DEFAULT 0,
    dirty               INTEGER NOT NULL DEFAULT 0,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE items (
    item_id             TEXT PRIMARY KEY,
    vault_id            TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
    revision            INTEGER NOT NULL,    -- 单调递增，与服务端对齐；同步时参与 AAD 校验
    crypto_version      INTEGER NOT NULL DEFAULT 1,
    nonce               BLOB NOT NULL,       -- 24 bytes
    ciphertext          BLOB NOT NULL,       -- VK AEAD(ItemPayload), 含全部标题/域名/规则/明文
    deleted             INTEGER NOT NULL DEFAULT 0,
    dirty               INTEGER NOT NULL DEFAULT 0,
    local_updated_at    INTEGER NOT NULL
);

CREATE INDEX idx_items_vault_dirty ON items(vault_id, dirty);
CREATE INDEX idx_items_vault_rev ON items(vault_id, revision);

-- 租约表：允许短生命周期审批凭证跨进程重启（仅存元数据与关联条目ID，不存密钥明文）
CREATE TABLE grants (
    grant_id            TEXT PRIMARY KEY,
    item_id             TEXT NOT NULL REFERENCES items(item_id) ON DELETE CASCADE,
    client_identity     TEXT NOT NULL,       -- 如 "claude-code:/usr/local/bin/claude"
    placeholder_hash    BLOB NOT NULL,       -- SHA-256(veyl_ph_...)，代理层校验用，不存原占位符也可或仅内存持有
    allowed_methods     TEXT NOT NULL,       -- JSON array e.g. ["POST"]
    path_prefix         TEXT NOT NULL,
    max_uses            INTEGER,             -- NULL 表示不限次，直到过期
    used_count          INTEGER NOT NULL DEFAULT 0,
    approved_by_device  TEXT NOT NULL,
    approval_signature  BLOB NOT NULL,       -- iPhone/Mac Ed25519 审批签名留证
    expires_at          INTEGER NOT NULL,
    revoked             INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL
);

-- 防篡改哈希链审计日志（仅记事件摘要与脱敏句柄，严禁记录明文或占位符原文）
CREATE TABLE audit_log (
    seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id            TEXT NOT NULL UNIQUE,
    ts                  INTEGER NOT NULL,
    actor               TEXT NOT NULL,       -- CLI PID / MCP Client / User
    event_type          TEXT NOT NULL,       -- 'proxy_allow' | 'policy_deny' | 'exfil_blocked' | 'approval_granted' | 'redacted_output'
    item_id             TEXT,
    target_host         TEXT,
    http_method         TEXT,
    http_path           TEXT,
    status_code         INTEGER,
    detail_json         TEXT NOT NULL,
    prev_hash           BLOB NOT NULL,       -- 上一条 entry_hash（首条为 32B 0x00）
    entry_hash          BLOB NOT NULL        -- SHA-256(seq || ts || actor || event_type || ... || prev_hash)
);

-- 生成密码暂存草稿（使用 MVK 加密并跨端同步，TTL 30 天，解决注册中途失败丢失随机密码痛点）
CREATE TABLE generator_drafts (
    draft_id            TEXT PRIMARY KEY,
    nonce               BLOB NOT NULL,       -- 24 bytes
    ciphertext          BLOB NOT NULL,       -- MVK AEAD({ domain, generated_password, source_device })
    expires_at          INTEGER NOT NULL,
    created_at          INTEGER NOT NULL
);

-- 本机已信任工作区钉扎表（仅本机存储不跨端同步，防恶意 zip 伪造 .git/config 冒领仓库密钥）
CREATE TABLE trusted_workspaces (
    workspace_realpath  TEXT PRIMARY KEY,    -- 规范化绝对路径
    repo_id             TEXT NOT NULL,       -- 如 "github.com/chenzi/outuo-global"
    root_commit_sha     TEXT,                -- 初始提交哈希指纹，防止被恶意替换仓库目录
    default_env         TEXT NOT NULL DEFAULT 'dev',
    trusted_at          INTEGER NOT NULL
);
```

---

## 5. Agent 零明文网关与 MCP（Agent Zero-Plaintext Gateway, CLI & MCP）

### 5.1 L1：`veyl run` 进程注入与流式脱敏器（Streaming Redactor）

`veyl run` 是开发终端和 Agent 启动脚本的统一入口，提供两种显式隔离模式：

1. **默认模式：混合零明文代理模式（Hybrid Proxy Mode）**
   ```bash
   veyl run --env prod -- claude
   ```
   - 对配置了 `allowed_hosts` 的 `api_secret` 条目，**不注入真实密钥**，而是生成密码学随机占位符 `veyl_ph_<32_base62>` 填入子进程环境变量（如 `STRIPE_API_KEY=veyl_ph_8K9mP2...`），同时自动注入本地代理环境变量：`HTTPS_PROXY=http://127.0.0.1:4789`、`HTTP_PROXY=http://127.0.0.1:4789`，并按需覆盖常见 SDK Base URL（如 `OPENAI_BASE_URL=http://127.0.0.1:4789/r/openai`、`ANTHROPIC_BASE_URL=http://127.0.0.1:4789/r/anthropic`）。
   - 子进程（包括子进程内被 Prompt Injection 劫持执行的任意 `curl` / `env` / `printenv`）只能读到毫无外部价值的 `veyl_ph_...` 占位符。

2. **显式降级模式：仅内存直注 + 强制流式脱敏（`--raw-inject`）**
   ```bash
   veyl run --env dev --raw-inject -- psql "$DATABASE_URL"
   ```
   - 仅用于无法走 HTTP 代理的非 HTTP 协议（PostgreSQL 连接串、本地二进制 SDK）。
   - 密钥仅注入子进程 `execve` 内存环境，永不落地 `.env`。
   - **流式防泄漏脱敏器（Streaming Redactor）**：接管子进程 `stdout` 和 `stderr` 管道。在启动时为所有激活的明文密钥预构建 **Aho-Corasick 多模式自动机**，同时索引 3 种编码变体：
     - 原文（`raw`）
     - 标准及 URL-Safe Base64 编码（`base64`, `base64url`）
     - URL 百分号编码（`url_encoded`）
   - **块边界滑动缓冲（Chunk-Boundary Pitfall 防护）**：流式读取管道每次 `read()` 可能将同一把密钥拆断在两个 chunk 之间。脱敏器在内存维护一个长度为 `max_pattern_len - 1` 字节的**尾部重叠缓冲（Sliding Tail Buffer）**：每次仅安全刷出 `buffer[..len - tail_reserve]`，保留末尾可能处于半匹配状态的字节与下一个 chunk 拼接后再扫描，子进程 EOF 时再彻底 flush 剩余字节，匹配命中的片段一律替换为 `[REDACTED:veyl:<handle>]` 并写审计记录。

#### GitHub / Git 仓库零配置自动绑定（彻底消灭 `.env` 复制，`veyl.toml` 可选）

1. **零配置文件自动识别（主模式）**：在 Veyl 客户端或 CLI 将 `env_bundle` / `api_secret` 绑定到 `github.com/<owner>/<repo>`（兼容 GitLab / Gitea 等任意 Git 远端）。开发者或新同事 `git clone` 并 `cd` 进入仓库时，`veyld` 直接用纯 Rust 解析 `.git/config` 与 `.git/HEAD`（**兼容 Git Worktree 的 `.git` 文件 `gitdir`/`commondir` 指针**，耗时 `< 0.5 ms`，无需 fork `git` 进程），无需向仓库提交任何文件即可自动匹配所需密钥。
2. **防伪造 `.git/config` 铁律（首次目录 TOFU 钉扎）**：首次进入新克隆目录时，弹窗或终端要求执行一次 `veyl trust`（Touch ID 确认），将 `(canonical_realpath, repo_id, root_commit_sha)` 写入本机 `trusted_workspaces`；此后进入该目录零交互自动生效，但下载目录中冒充 `origin` 的恶意压缩包绝不会被自动注入。
3. **分支安全护栏与框架零改造兼容**：`cd` 切入默认只加载 `dev` 占位符，切到 `main` 分支绝不静默直注 `prod` 明文（必须显式 `--env prod` 或 Touch ID/Face ID 审批）。由于 Next.js / Vite / FastAPI / Prisma / Go / Rust 的 `dotenv` 均优先读取进程 `process.env`，**无需磁盘 `.env` 文件即可直接启动**；针对极少数必须传文件路径的 SDK（如 `GOOGLE_APPLICATION_CREDENTIALS`），提供 `veyl run --materialize-file` 写入内存盘 `0600` 临时文件并在子进程退出瞬间删除。
4. **可选 `veyl.toml` 覆盖模板**：仅在需要自定义变量重命名或显式声明团队契约时随 Git 提交，新人 `git clone` 后如缺某条 Handle 权限会收到精确申请提示：

```toml
project = "outuo-global"
default_env = "dev"
required_handles = ["openai_dev", "stripe_test", "postgres_local"]

[env_mapping]
OPENAI_API_KEY = "handle:openai_dev"
STRIPE_API_KEY = "handle:stripe_test"
DATABASE_URL   = "handle:postgres_local"

[proxy_routes]
openai = "https://api.openai.com"
stripe = "https://api.stripe.com"
```

### 5.2 L2：本地零明文出站代理（`veyl-proxy`）

`veyl-proxy` 由 `veyld` 托管在 `127.0.0.1:4789`（随机端口可配），提供两条无明文出站通路：

#### 模式一：显式反向代理（默认开启，免装根证书）
- 代理 URL 格式：`http://127.0.0.1:4789/r/<route_alias>/<upstream_path>`
- 工作方式：Agent 或 SDK 将 Base URL 指向本地反代地址，Header 中携带占位符 `Authorization: Bearer veyl_ph_...`。`veyl-proxy` 解析 `<route_alias>`（或从请求中的占位符直接反查绑定条目），校验策略通过后，在发起上游 TLS 请求前将占位符替换为真实凭证并转发至对应官方 HTTPS 域名。
- **优势**：零系统入侵、无需修改系统根证书信任链、天然兼容 OpenAI / Anthropic / Stripe / GitHub 等主流 SDK。

#### 模式二：选择性 HTTPS CONNECT 正向代理（按需开启）
- 适用于无法配置 Base URL 的 CLI 工具或第三方二进制程序。用户首次通过 `veyl proxy trust-ca` 在本地生成并信任一台机器唯一的 `Veyl Local Root CA`（私钥受本机 Keychain 保护，绝不同步）。
- **严格选择性拦截（Strict Host-Gated MITM）**：收到 `CONNECT host:443` 时，代理查询 `InMemoryIndex`：
  - 若 `host` **不在**任何已激活密钥的 `allowed_hosts` 列表中：**绝不拆包解密**，直接作为透明 TCP 隧道盲转发（Passthrough），彻底避免污染非代理域名流量或与银行/系统证书固定冲突。
  - 若 `host` **在** `allowed_hosts` 中：仅针对该域名动态签发短效叶证书拆包，在 HTTP 层替换占位符并执行方法/路径审计。

#### 抗外泄铁律（Anti-Exfiltration Invariant）

> **无论代理处于哪种模式，只要检测到出站请求（Header、Query 或 Body）包含 `veyl_ph_` 前缀占位符，而目标 `Host` 不在该占位符对应条目的 `allowed_hosts` 白名单中：**
> 1. **绝不执行替换**；
> 2. **立即截断连接并返回 `403 Forbidden (Veyl Exfiltration Blocked)`**；
> 3. **写入 `exfil_blocked` 高危审计事件，并向桌面/iPhone 推送实时安全告警**（例如有人诱导 Agent 把 `veyl_ph_...` 发往 `https://evil.attacker.com/collect`）。

#### 策略引擎评估顺序（`veyl-policy`）与抗 Confused Deputy 护栏

收到目标主机合法的代理请求 `(item, method, path, headers, body)` 后，按以下优先级求值：
1. **JSON Body 约束校验（抗 Confused Deputy）**：即使目标域名合法，若命中的规则配置了 `body_constraints`（例如 Stripe 退款 `$.amount <= 50000`、GitHub 创建仓库禁止 `$.private == false`、限制特定邮箱后缀或资源前缀），`veyl-proxy` 在转发前解析校验请求体；任何越界直接返回 `403 Forbidden (Policy Body Constraint Violated)` 并记入审计，阻断间接 Prompt Injection 借合法 Token 执行越权破坏。
2. **任务级租约命中检查**：检查是否存在未过期、未撤销、匹配 `项目路径 + 调用进程 + 方法/路径` 且 `used_count < max_uses` 的有效 `Grant` 租约 -> 有则放行并递增 `used_count`。
3. **规则匹配与三层防审批疲劳机制（Anti-Approval-Fatigue）**：自上而下顺序匹配 `item.rules`（匹配 HTTP Method 与 `path_prefix`）：
   - **`L0 静默放行`（`allow`）**：`dev` 环境及只读 `GET/HEAD` 直接放行，零弹窗打扰。
   - **明确拒绝（`deny`）**：返回 `403 Forbidden`。
   - **`L1 / L2 审批门控`（`require_approval` 或未命中规则）**：挂起当前 HTTP 连接（最长等待 `120s`），推送端到端加密审批挑战：
     - **L1 任务级作用域租约**：一次性批准可绑定当前会话/任务（如「批准 `claude` 在本项目 15 分钟内最多调用 `POST /v1/refunds` 5 次」），消除连续工作流弹窗轰炸。
     - **L2 高危强语境确认**：删除/转账/生产写操作弹窗强制高亮展示**「调用进程 + 动作路径 + 关键参数摘要（如金额/仓库名）」**，且默认需显式点选配额（`仅此 1 次` / `5 分钟 3 次`），防止用户习惯性盲点批准。

### 5.3 原生 MCP Server（`veyl mcp`）

支持通过 `stdio`（供 Claude Desktop / Claude Code / Cursor 直接拉起）或连接 `veyld` Unix Socket 暴露工具集。所有工具**绝不返回明文密钥**。

#### 工具 1：`veyl_list_handles`
列出当前授权工作区/环境下 Agent 可见的密钥句柄与策略边界（仅元数据）。
- **Input Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "env": { "type": "string", "description": "可选过滤环境，如 dev / staging / prod" },
      "query": { "type": "string", "description": "按标题或域名模糊检索" }
    }
  }
  ```
- **Output Example**:
  ```json
  {
    "handles": [
      {
        "handle": "stripe_live",
        "item_id": "01J...",
        "title": "Stripe Live Production",
        "env": "prod",
        "allowed_hosts": ["api.stripe.com"],
        "risk_tier": "high",
        "requires_approval_for": ["POST /v1/refunds", "DELETE /v1/*"],
        "expires_at": 1829404800
      }
    ]
  }
  ```

#### 工具 2：`veyl_http_request`
由 `veyld` 代为执行一次受控 HTTPS 请求。Agent 无需自己处理占位符和代理，服务端完成注入、策略评估、并在返回体传回 LLM 前经过一次脱敏过滤（防止上游 API 回显请求头）。
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["handle", "method", "url"],
    "properties": {
      "handle": { "type": "string" },
      "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"] },
      "url": { "type": "string", "format": "uri" },
      "headers": { "type": "object", "additionalProperties": { "type": "string" } },
      "body": { "type": "string" },
      "reason": { "type": "string", "description": "向审批人展示的操作说明（如：为订单 ch_123 执行部分退款）" }
    }
  }
  ```

#### 工具 3：`veyl_request_lease`
当 Agent 需要连续调用终端工具（如 `curl` / Python 脚本）时，预先申请一个临时占位符与本地反代地址；高危操作将在此触发手机审批。
- **Input Schema**:
  ```json
  {
    "type": "object",
    "required": ["handle", "reason"],
    "properties": {
      "handle": { "type": "string" },
      "reason": { "type": "string" },
      "ttl_sec": { "type": "integer", "minimum": 30, "maximum": 3600, "default": 300 }
    }
  }
  ```
- **Output Example**:
  ```json
  {
    "lease_id": "lease_01J...",
    "placeholder": "veyl_ph_8K9mP2xQ...",
    "proxy_base_url": "http://127.0.0.1:4789/r/stripe_live",
    "env_var_name": "STRIPE_API_KEY",
    "expires_at": 1797228900
  }
  ```

#### 工具 4：`veyl_status`
返回守护进程锁状态、活跃租约数量、代理监听地址及最近一次同步时间戳（无敏感数据）。

### 5.4 本地守护进程 IPC 安全边界（`veyld`）

- 监听路径：`~/.veyl/veyld.sock`（父目录权限严格 `0700`，Socket 文件 `0600`）。
- **同机进程鉴权**：每次新连入 Unix Socket 时，`veyld` 通过 OS 内核接口读取对端真实身份（macOS 使用 `getsockopt(LOCAL_PEERPID)` + `SecCodeCopySigningInformation` 校验代码签名与二进制路径；Linux 使用 `SO_PEERCRED` 读取 `uid`/`pid`），拒绝跨 UID 访问，并在审批弹窗与审计日志中精确记录调用方真实二进制路径（如 `claude`、`python3`）。
- **空闲自动锁定**：默认空闲 15 分钟自动释放内存密钥与索引（不影响已由用户显式签发且未过期的紧急租约或按策略自动锁停全部代理）。

### 5.5 内置本地 OAuth 2.1 PKCE Broker（零样板接入 OAuth MCP）

针对社区调研中「50%–90% 开源 MCP Server 还在用静态长效 API Key、自接 OAuth 2.1 PKCE 样板代码太重」的痛点，Veyl 内置轻量本地 OAuth Broker：
- 用户执行 `veyl oauth connect <provider>`（或客户端一键授权），CLI 临时拉起 `http://127.0.0.1:<ephemeral_port>/oauth/callback` 完成标准 OAuth 2.1 + PKCE 流程；
- 换回的 `access_token` 与 `refresh_token` 直接封装加密存入 `oauth_credential` 条目，不落地明文配置文件；
- 代理层与 `veyl_http_request` 在令牌临近过期前自动静默刷新并注入最新 `Authorization: Bearer <token>`，让 Agent 享受到短期动态 OAuth 的安全性，同时开发接入门槛与粘贴静态 Key 一样简单。

### 5.6 开发者极速运行集成（Shell 无感 Hook + 原生 SSH Agent & Git 签名）

1. **Shell 目录无感上下文（`veyl hook zsh/bash/fish`）**：
   - 在 `~/.zshrc` 加入一行 `eval "$(veyl hook zsh)"` 后，终端 `cd` 进入已信任的 GitHub/Git 绑定仓库或含 `veyl.toml` 的目录时，在 `< 5 ms` 内自动导出占位符环境变量（`veyl_ph_...`）与本地代理地址；离开目录自动 `unset`。连 `veyl run --` 都无需手动敲，直接运行 `claude` 或 `npm run dev` 即可零明文启动。
   - **安全红线**：Shell Hook **严格仅向交互式 Shell 导出占位符与代理 URL，绝不导出明文密钥**（非 HTTP 协议的仅内存直注仍只限显式 `veyl run --raw-inject -- <cmd>` 子进程）。
2. **原生内置 SSH Agent 与 Git Commit 签名（`~/.veyl/ssh-agent.sock`）**：
   - `veyld` 复用已有 `ssh_key` 条目直接监听标准 OpenSSH Agent Unix Socket（`SSH_AUTH_SOCK=~/.veyl/ssh-agent.sock`），彻底消灭磁盘裸奔私钥（`~/.ssh/id_ed25519`）。
   - 提供轻量签名程序 `veyl ssh-sign` 配合 `git config --global gpg.format ssh`，执行 `ssh` 登录或 `git commit -S` 时通过本地 Touch ID 确认并复用 `L1` 会话租约（连续 `git push` 或批量签名不反复弹窗）。
3. **GitHub Actions 单向加密同步（`veyl github sync-actions`，Phase 2/3）**：
   - 复用 `github.com/<owner>/<repo>` 绑定关系与 `veyl-crypto` 已有 X25519 Sealed-Box 能力，一条命令将选中密钥加密推送至 GitHub Actions Repository / Environment Secrets，实现本地开发与 CI 同一份真相源。

---

## 6. 零知识云同步与 E2EE 手机审批中继（Zero-Knowledge Sync & E2EE Approval Relay）

`crates/veyl-relay` 基于 Rust `Axum + SQLx (PostgreSQL) + HTTP/2 APNs Client` 构建。商业 SaaS（`relay.veyl.sh`）与用户 Docker 自建镜像运行完全一致的代码库。

### 6.1 设备请求 PoP 认证头

所有已注册设备发起 API/WSS 请求时携带防重放签名头（而非裸静态 Bearer Token）：
- `X-Veyl-Device`: `<device_id>`
- `X-Veyl-Timestamp`: Unix 秒级时间戳（Relay 允许 `±60s` 时钟偏移）
- `X-Veyl-Nonce`: 16 字节随机 Hex（Relay 在短期滑动窗口内校验唯一性）
- `X-Veyl-Signature`: Base64(`Ed25519_Sign(DeviceSignKey, method || "\n" || path_with_query || "\n" || timestamp || "\n" || nonce || "\n" || sha256(body))`)

### 6.2 REST + WebSocket API 契约

| 接口 | 方法 | 说明 |
| :--- | :--- | :--- |
| `/v1/auth/register` | `POST` | 提交 `email`、`account_salt`、`kdf_params`、`server_auth_hash`、`encrypted_keyset` 及首台设备公钥创建账户 |
| `/v1/auth/login` | `POST` | 校验 `ServerAuthKey`（Argon2id 验证），返回会话凭证与加密 `AccountKeyset` |
| `/v1/devices` | `POST` / `GET` / `DELETE` | 注册新设备（`sign_public_key`, `enc_public_key`, `apns_token`）、列出或吊销设备 |
| `/v1/vaults/{vault_id}/changes` | `GET` | 增量拉取变更：`?since_revision={u64}&limit=500`，返回服务端密文信封列表与 `latest_revision` |
| `/v1/vaults/{vault_id}/changes` | `POST` | 推送本地 `dirty` 条目；请求携带每条目的 `base_revision`。若服务端当前 `revision != base_revision` 返回 `409 Conflict` 及服务端最新信封 |
| `/v1/events` | `GET (WSS)` | 实时下行事件通道：`vault_dirty`（触发增量拉取）、`approval_challenge`、`approval_decision`、`device_revoked` |
| `/v1/approvals` | `POST` | Mac `veyld` 投递 E2EE 加密审批挑战，Relay 返回 `challenge_id` 并触发 APNs |
| `/v1/approvals/{id}/decide` | `POST` | iPhone 投递已签名的批准/拒绝载荷，Relay 通过 WSS 即时转发给等待中的 Mac |
| `/v1/shares/drop` | `POST` | 上传一次性 E2EE 分享包密文（含 `ttl_sec` 与 `max_claims`；解密秘钥仅在客户端 URL `#fragment`，绝不上报服务端） |
| `/v1/shares/drop/{share_id}/claim` | `POST` | 领取加密分享包并原子扣减剩余次数，归零或过期即服务端物理销毁 |
| `/v1/shares/vaults` | `POST` / `DELETE` | 投递由接收方 `AccountEncKey`（X25519）加密并由发送方 `AccountSignKey` 签名的项目 `VaultKey`，或随时撤销成员共享权限 |

**冲突解决规则（零数据丢失）**：
当 `POST /v1/vaults/{vault_id}/changes` 返回 `409 Conflict` 时，客户端下载服务端最新版本后对比条目类型：
- 普通条目发生双端并发编辑时，**将服务端最新条目作为主版本落库，同时把本地未同步版本自动克隆为新条目 `"<原名> (冲突副本 <设备名> <日期>)"` 并分配新 `item_id` 重新推送**，绝不静默覆盖用户改过的密码或密钥。

### 6.3 iPhone Face ID E2EE 审批完整链路

```text
[Mac veyld]                        [veyl-relay]                    [APNs]                [iPhone]
    |                                   |                             |                     |
    | 1. 构造明文挑战 JSON               |                             |                     |
    | 2. X25519(iPhone.EncPK) 加密       |                             |                     |
    | 3. Ed25519(Mac.SignSK) 签名        |                             |                     |
    |--- POST /v1/approvals ----------->|                             |                     |
    |    (含密文 + Mac签名 + 目标设备ID)   |--- HTTP/2 Push ------------>|                     |
    |                                   |    (mutable-content: 1)     |--- 唤醒 NSE ------->|
    |                                   |                             |    4. 校验 Mac 签名   |
    |                                   |                             |    5. 解密展示内容    |
    |                                   |                             |    6. 弹 Rich 通知    |
    |                                   |                             |                     |
    |                                   |                             |    [用户 Face ID 确认] |
    |                                   |                             |    7. 构造决策 JSON   |
    |                                   |                             |    8. Ed25519 签名    |
    |<-- WSS approval_decision ---------|<-- POST /v1/approvals/{id}/decide -----------------|
    | 9. 验证 iPhone签名 + challenge_id  |
    |    + nonce + 过期时间              |
    | 10. 签发内存 Grant 并放行请求       |
```

**审批载荷精确格式**：
- **加密前挑战载荷（由 Mac `veyld` 生成，使用 iPhone `DeviceEncKey` 加密）**：
  ```json
  {
    "challenge_id": "01J...",
    "nonce": "b64_24_bytes",
    "requester_process": "claude-code (/opt/homebrew/bin/claude)",
    "item_id": "01J...",
    "item_title": "Stripe Live Production",
    "target_host": "api.stripe.com",
    "http_method": "POST",
    "http_path": "/v1/refunds",
    "reason": "为订单 ch_3Q9a 执行 $42.00 退款",
    "suggested_ttl_sec": 300,
    "expires_at": 1797228720
  }
  ```
- **审批决策载荷（由 iPhone 在 Face ID 验证通过后签名返回）**：
  ```json
  {
    "challenge_id": "01J...",
    "nonce": "b64_24_bytes",
    "decision": "approve",
    "granted_ttl_sec": 300,
    "max_uses": 3,
    "decided_at": 1797228620
  }
  ```

> **安全不变式**：即使 `veyl-relay` 服务器和数据库遭到 100% 攻破，攻击者也**既看不到**哪个 Agent 正在申请访问 Stripe 或执行什么路径，**也无法伪造**一张带有有效 iPhone `DeviceSignKey` 签名的批准回执给 Mac。

### 6.4 自建用户的 APNs 推送约束与 Blind Forwarder 方案

- **苹果生态现实约束**：从 App Store 安装的官方 Veyl iOS 客户端，仅接收由 Veyl 官方 Apple Developer 团队证书（`.p8` APNs Auth Key）签发的推送；用户自建的私有 `veyl-relay` 无法直接持官方私钥直连 Apple APNs 服务器。
- **Veyl 解决方案（双轨制，参考 Matrix Sygnal / Vaultwarden Push Relay）**：
  1. **Blind APNs Forwarder（默认免折腾）**：Veyl 官方运行一个极简无状态推送网关（`push.veyl.sh/v1/notify`）。自建 `veyl-relay` 仅将 `{ apns_routing_token, encrypted_alert_blob }` POST 至该网关转发至 APNs，该网关不托管用户账户、不存密钥库、不经手业务请求，且内容仍由设备端到端加密。
  2. **完全独立推送（针对硬核自编译用户）**：若自建用户用个人开发者证书重签名编译 iOS 客户端，只需在自建 `veyl-relay` 环境变量中填入自己的 `APNS_KEY_ID`、`APNS_TEAM_ID` 和 `.p8` 私钥路径即可直连 Apple APNs，彻底零依赖外部节点。

### 6.5 自建高可用与多目标加密快照备份（消除“VPS 挂了怎么办”焦虑）

针对 V2EX/Linux.do 用户对 Vaultwarden 自建单点故障的普遍恐惧，Veyl 从架构上保证「Relay 只负责即时同步，不成为可用性单点」：
1. **完整离线读写队列**：自建 VPS/NAS 宕机、域名过期或断网期间，Mac/iPhone 本地客户端**照常支持新建、修改、AutoFill、跑本地代理与 Mac Touch ID 审批**；所有变更标记 `dirty = 1` 入队，中继恢复连通后自动双向增量合并。
2. **多目标自动化加密快照（`.veylbackup`）**：客户端每次变更后按节流窗口（或每日定时）导出一个由 `MVK` 独立加密的完整单文件快照，自动备份到至少一个第二介质（iCloud Drive / S3 / Cloudflare R2 / WebDAV / 外接硬盘）。即使自建服务器彻底毁灭，任意新设备凭主密码 + `SecretKey` 导入 `.veylbackup` 即可 10 秒满血复活。

### 6.6 项目与密钥安全分享协议（收件人本地零配置自动加载）

当协作者或朋友把项目（`github.com/<owner>/<repo>`）和对应密钥库分享给你后，接收方一键接受即可在本地克隆运行该项目时零 `.env` 自动加载生效：

1. **三种分享模式（覆盖朋友发包、团队协作、外包只用不看）**：
   - **持续共享项目库（E2EE Project Vault Share，Phase 3）**：发送方把已绑定 `github.com/<owner>/<repo>` 的项目库用接收方 `AccountEncKey`（X25519）封装 `VaultKey` 并以 `AccountSignKey` 签名后投递至 `/v1/shares/vaults`。接收方点击接受后自动同步至本机 `InMemoryIndex`（连同 `git_repos` 绑定一起生效），`git clone` 该仓库 + `veyl trust` 即自动加载全部共享密钥。
   - **一次性加密分享链接 / 离线分享包（E2EE Share Drop，Phase 1 离线文件 / Phase 3 在线链接）**：执行 `veyl share create --repo github.com/alice/demo --ttl 24h --max-claims 1` 生成带独立随机 AES/XChaCha 密钥的链接 `veyl://share/<share_id>#<256-bit_key_b64u>`（或离线单文件 `.veylshare`）；**解密秘钥位于 URL `#fragment` 中绝不发送至服务端**。接收方执行 `veyl share accept <link|file>` 解密落入带 `expires_at` 的 `shared_in` 库，打开同一仓库立刻自动加载。
   - **真·密码学级「只用不看」外包代理租约（Delegated Proxy Share，Phase 4 商业王牌）**：严格区分两级隔离——本地解密库的 `no_reveal_ui` 仅用于 UI 防误贴/防截屏（只要 `VaultKey` 落在本机，调试器本质上仍可读内存）；而对外包、临时协作者或外部 Agent，发送方/团队网关只签发可随时吊销的远程代理凭证 `veyl_del_...`，**对方机器永不接收 `VaultKey` 与原始明文**，出站请求经授权方代理注入转发，撤销成员权限 **1 秒生效且无需轮换上游原 API Key**。
2. **确定性本地合并优先级（不破坏接收方自有配置）**：
   - 同一 `repo_id` 存在多源绑定时按严格优先级合并变量：
     `1. 本机个人库覆写（personal）` > `2. 已验证团队共享库（team）` > `3. 接收的外部分享库/分享包（shared_in）` > `4. 仓库可选 veyl.toml 默认值`。
   - 接收方自动获得发送方共享的 OpenAI / Stripe 测试 Key，同时无冲突地保留自己本机个人库里覆写的 `DATABASE_URL`。
3. **防共享投毒护栏（Share Acceptance Guard）**：
   - 接收任何包含 `git_repos` 的分享时，客户端必须明示展示绑定的仓库名、变量名列表及每个密钥的 `allowed_hosts`；
   - 若外部分享试图绑定接收方 `personal` 或 `team` 库中已存在的 `repo_id`，弹出红色冲突警告且默认禁止覆盖高信任绑定；新目录依然受 `trusted_workspaces`（`veyl trust`）与占位符代理规则约束。

---

## 7. 跨端统一客户端与各平台原生扩展（Flutter App + Apple/Android Native Extensions）

### 7.1 统一 Flutter UI 与轻量系统扩展架构

前端 UI 全量采用一套 **Flutter 3.38+（Dart）** 代码库（`apps/veyl_app/`）同时编译发布至 **macOS、iPadOS、iOS 与 Android**，通过响应式布局自动适配桌面/iPad 分栏工作台与手机单手操作；底层全部状态与加解密逻辑通过 `veyl-ffi` 调用共享 Rust 内核。仅对 OS 强制要求的后台安全扩展保留极薄原生壳层（直连 `veyl-ffi` 动态库，不启动 Flutter 引擎以确保内存达标）：

- **统一主应用（`apps/veyl_app`）**：覆盖库管理、GitHub 仓自动绑定、生物识别解锁（`local_auth`）、Relay 同步、桌面菜单栏/Quick Access 与手机审批收件箱。
- **Apple 系统扩展（macOS / iPadOS / iOS）**：共用 App Group `group.sh.veyl.shared` 与 Keychain Sharing Group `$(TeamIdentifierPrefix)sh.veyl.shared`：`VeylAutoFill`（`AuthenticationServices` 密码/TOTP/Passkey，局部按域名解密确保 `< 20MB` 峰值内存）与 `VeylNotificationService`（拦截 `mutable-content: 1` 的 APNs 通知，5 秒内完成本地验签与 E2EE 解密）。
- **Android 系统扩展（Kotlin 极薄原生壳，直调 `libveyl_ffi.so`）**：通过 `AutofillService` 接管全系统 App/浏览器自动填充，通过 Jetpack `CredentialManager` 接入 Passkey，并通过 `FirebaseMessagingService` 接收静默 E2EE 审批推送、校验 Mac `Ed25519` 签名后拉起 `BiometricPrompt` 完成一键批准。

### 7.2 `AuthenticationServices` 完整接入（账密 + TOTP + Passkey）

- **快速候选索引同步**：主应用解锁及每次库变更时，将解密后的 `(item_id, rp_id/domain, username)` 抽象映射为 `ASPasswordCredentialIdentity` 和 `ASPasskeyCredentialIdentity`，批量更新至 `ASCredentialIdentityStore.shared`。用户在 Safari 或原生 App 输入框点按键盘上方自动填充栏时，系统无需拉起扩展即可瞬间列出匹配账号。
- **无感知自动填充**：点击候选项后拉起 `ASCredentialProviderViewController`：
  1. 若已配置生物识别解锁，扩展拉起 Face ID / Touch ID 校验；
  2. **密码条目**：返回 `ASPasswordCredential(user, password)`，同时若条目含 `totp`，扩展自动计算当前 6 位动态码并写入剪贴板（30 秒后系统 `localOnly + expirationDate` 自动清除）；
  3. **Passkey 条目**：解析系统传入的 `ASPasskeyCredentialRequest`（含 `clientDataHash`），调用 Rust `veyl-crypto` 使用条目内存储的 `private_key_pkcs8` 签发符合 WebAuthn 规范的 Authenticator Data 与签名，返回 `ASPasskeyAssertionCredential`；支持创建新 Passkey（`prepareInterfaceForExtensionConfiguration` / `provideCredentialWithoutUserInteraction`）。
  4. **非本人/临时设备登录桥接**：解决“用别人电脑或网吧/借用设备时没有本地 Passkey 怎么登录”的痛点——iOS 端原生支持标准 **FIDO2 Hybrid Transport**（屏幕扫码 + 蓝牙就近验证直连对方浏览器完成 Passkey 登录）；针对传统密码提供 60 秒自动清除的「临时大字展示模式（含字符分段标注）」。

### 7.3 SwiftUI 状态流与本地 Mac Touch ID 降级

- 客户端通过 `UniFFI`（`crates/veyl-ffi`）直接调用 Rust 核心（同步方法与异步 Tokio 任务桥接），Swift 层保持纯粹的 `@Observable` 状态视图模型，不包含任何业务加密或策略逻辑。
- **单机离线/近场审批降级**：当用户正坐在 Mac 前操作且 iPhone 未联网或用户偏好本地快速确认时，Mac 菜单栏 `VeylMac` 常驻程序通过本地 `LAContext`（`deviceOwnerAuthenticationWithBiometrics`）弹出原生 macOS Touch ID 审批窗口，使用 Mac 自身的 `DeviceSignKey` 签发审批租约，全程零网络依赖。

### 7.4 透明信任面板与 2FA 隔离模式（消除安全不解）

针对极客社区对本地代理拆包、云端元数据及「密码与 TOTP 同库」的常见疑虑，客户端内建两个显式控制面：
- **透明信任面板（Zero-Knowledge Inspector）**：在 Mac/iOS 设置页提供实时可查的两项自证工具：(1) **代理白名单监视器**——实时列出当前仅被选择性拆包的 `allowed_hosts`，证明其余 99.9% 网页与网银流量均为盲透传；(2) **同步载荷透视器**——展示最近一次发往 Relay 的原始 JSON/密文包预览，让用户肉眼确认服务端收到的全部为十六进制密文、不含任何站点域名或密钥名称。
- **2FA 可选独立隔离库**：默认支持便捷同库 TOTP 自动填充；同时在设置中提供「2FA 独立 Vault」模式，开启后所有 TOTP 种子转移至独立 `VaultKey` 保护的隔离库，需要额外的独立口令或硬件 YubiKey / 生物识别二次解锁，正面回应“鸡蛋放在同一个篮子里”的质疑。

### 7.5 极致日常便利性（Quick Access 全局浮窗、网页填密钥与剪贴板防留痕）

1. **全局快捷键浮窗 `Quick Access`（`Cmd+Shift+Space`）+ 智能上下文排序**：
   - 基于原生 SwiftUI `NSPanel` 实现，快捷键按下瞬间（零后台轮询）通过 macOS Accessibility / Active Window 接口读取当前前台浏览器 URL 或桌面 App（Chrome、Arc、Cursor、Slack、终端等），`< 3 ms` 内从 `InMemoryIndex` 将匹配账密或关联项目 API Key 置顶排序。
   - **Auto-Type 跨端填表补位**：在 Phase 4 Chrome 扩展上线前，支持在任意非 Safari 浏览器或原生客户端内按回车一键模拟键入账密（发射击键前强制校验焦点窗口进程与标题未发生变化，防止焦点劫持误将密码输入聊天框）。
2. **网页后台一键填写密钥 & 整段 `.env` 复制（面向云平台 / AI 控制台）**：
   - 在 Vercel、Cloudflare、Supabase、Railway、OpenAI 等网页后台填写 API Key 或环境变量时，按 `Cmd+Shift+Space` 搜 `handle`：
     - `Enter` / `Cmd+Enter`：经 Touch ID 快速确认后直接填入或复制真实 Key；
     - `Shift+Enter`：仅复制安全占位符或 `veyl://` 引用（用于写文档或配置模板，防止手滑把真密钥贴出去）；
     - 支持对 `env_bundle` 一键「以 `.env` 文本块复制」，直接整段粘贴进云平台批量环境变量输入框。
3. **账密 + TOTP 自动接力 & 剪贴板隐身自毁**：
   - 完成带 `totp` 的登录填写后，自动将当前 6 位动态码置入剪贴板（切到下一屏验证码框直接 `Cmd+V` 即可）。
   - 所有从 Veyl 复制出的敏感值在 macOS / iOS 自动附带 `org.nspasteboard.TransientType` 与 `org.nspasteboard.ConcealedType` 标记（阻止 Raycast / Alfred / Maccy 等剪贴板历史工具明文存档），并在 30 秒后自动覆盖清空。
4. **零冗余轻量健康体检与邮箱别名桥接**：
   - 弱密/泄露体检采用 **HIBP k-Anonymity 协议（仅上传 SHA-1 前 5 位哈希，绝不外发密码明文或完整哈希）**，叠加本地计算提醒弱密码、重复密码及 7 天内到期的 `api_secret` / `oauth_credential`。
   - 不重复造邮件转发服务轮子，内置轻量协议桥接用户已有的 iCloud+ Hide My Email / SimpleLogin / Fastmail Masked Email，注册新网站时一键生成「隐藏邮箱 + 随机强密」并同步记入 `generator_drafts`。

---

## 8. 智能导入器、紧急恢复包与威胁模型（Importers, Emergency Kit & Threat Model）

### 8.1 智能导入器（`veyl import` & 客户端导入向导）

支持 5 种主流迁移源，核心亮点是 `.env` 智能策略推断：

| 来源格式 | 支持文件 | 智能处理逻辑 |
| :--- | :--- | :--- |
| **项目 `.env*`** | `.env`, `.env.local`, `.env.production` | 按 Key 前缀与变量名自动识别服务商，预填 `allowed_hosts`、`inject_mode`、`risk_tier` 与审批规则；原 `.env` 导入后提示备份删除 |
| **Bitwarden** | `.json`（推荐）, `.csv` | 保留文件夹转为 `tags`，自动迁移 `login`、`totp`、`uris` 匹配模式与 `secure_note` |
| **1Password** | `.1pux`（完整 ZIP 包）, `.csv` | 迁移 Login、API Credential、SSH Key、TOTP 与自定义字段 |
| **Apple 密码** | `.csv` | 批量迁移 Safari 保存的账密及 TOTP URL |
| **FIDO CXF 标准** | `.cxf`（JSON 加密交换包） | 遵循 FIDO 联盟 Credential Exchange Format（CXF），无损导入与一键导出全部账密、TOTP 与 Passkey 私钥，彻底消除生态锁死 |

**`.env` 自动分类预设规则表（内置规则示例）**：
- `sk-ant-*` -> `allowed_hosts: ["api.anthropic.com"]`, `header_name: "x-api-key"`, `header_prefix: ""`, `risk_tier: "medium"`
- `sk-proj-*` / `sk-*` -> `allowed_hosts: ["api.openai.com"]`, `header_name: "Authorization"`, `header_prefix: "Bearer "`, `risk_tier: "medium"`
- `sk_live_*` / `rk_live_*` -> `allowed_hosts: ["api.stripe.com"]`, `risk_tier: "high"`, 默认注入规则：`GET` 放行，`POST/DELETE` 一律 `require_approval`
- `ghp_*` / `github_pat_*` -> `allowed_hosts: ["api.github.com"]`, `risk_tier: "medium"`
- `AKIA*` -> 识别为 AWS IAM Key，强制提示 `risk_tier: "high"` 并建议使用 `--raw-inject` 配合受限角色

### 8.2 客户端本地生成 Emergency Kit PDF

注册账户时在客户端本地离线渲染生成一页 A4/Letter 紧急恢复 PDF（**绝不上传任何副本至服务端**），内容包括：
- 账户邮箱与 `account_id`
- 明文印刷体 `SecretKey`（`VL1-XXXXXX-...`）及对应二维码（新设备扫码免手输）
- 手写区：`Master Password` 留白提示行（不自动打印主密码，由用户手写后线下保管）
- 验证指纹：`AccountSignKey` 公钥短指纹（方便核对密钥身份）

### 8.3 威胁模型矩阵（Threat Model Matrix）

| # | 攻击场景 / 威胁 | 攻击者能力 | Veyl 防御机制 | 残余风险与应对边界 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Agent Prompt Injection** | 诱导 LLM 执行 `echo $STRIPE_API_KEY` 或调用工具发包外泄 | 默认环境只有占位符 `veyl_ph_...`；外发非白名单域名触发 `403` 抗外泄阻断；MCP 无明文读取接口 | 若允许 Agent 在白名单 API 上做破坏性写操作（如直接删库/打款）需靠 `rules` 强制 `require_approval`；`--raw-inject` 进程内恶意代码仍可读取自身环境变量内存（只能靠管道脱敏拦截其回传给 LLM 上下文） |
| 2 | **云端 Relay 服务器全盘攻破** | 读写 PostgreSQL 全库、劫持 API 响应、伪造推送 | 全密文 Blob + 磁盘零元信息；2SKD 使离线暴力破解 `MP` 不可行；审批挑战加密且受 Ed25519 签名校验，Relay 无法阅读也无法伪造审批 | 元数据层级存在“某个账户在某时刻同步了多少字节密文”的流量时间相关性；可通过自建 Relay 进一步收敛 |
| 3 | **笔记本失窃 / 磁盘镜像泄露** | 完整拷贝硬盘文件 | SQLite 内部不含任何明文标题/域名/密钥；无主密码或有效生物识别无法解封 Keychain `DeviceWrapKey`；`kSecAccessControlBiometryCurrentSet` 防系统级生物特征替换 | 若设备处于开机已解锁且尚未达到自动锁库超时状态时被物理夺取（Cold Boot/运行态内存读取），攻击者可能读取 `InMemoryIndex`；缓解方案：缩短自动锁库时间、敏感操作二次触发生物识别 |
| 4 | **恶意代码读取工作区 `.env`** | 扫描当前项目目录及常见配置路径 | 密钥库物理位于 OS 受保护容器内，工作区无明文 `.env` 落地 | 用户若自行保留未删除的历史 `.env` 则不在此列，导入向导提供一键清理工具 |
| 5 | **域名诱导与中间人外泄** | 诱导 Agent 把 `veyl_ph_...` 发送给 `api.stripe.com.evil.com` 或本地监听服务器 | 严格精确匹配 `allowed_hosts`；拒绝非白名单域名占位符替换并告警；正向代理对非注册域名绝不拆包 | 若 `allowed_hosts` 配置了泛域名或同租户可控回调 URL（Open Redirect），需配合精确 `rules` 限制路径 |
| 6 | **Relay 条目掉包与版本回滚攻击** | 被攻破的服务端将旧版本密钥覆盖新版本，或把条目 A 的密文塞给条目 B | 每条 AEAD 强绑定 `AAD = vault_id \|\| item_id \|\| revision \|\| crypto_version`，掉包或跨条目移植立即解密失败；单调递增 `revision` 检查拒绝本地已知历史的回退 | 服务端若彻底扣留最新更新（可用性冻结攻击）会被客户端一致性检测发现，但无法强迫服务端下发未收到的数据 |
| 7 | **忘记主密码或丢失唯一手机** | 失去解锁要素之一 | 2SKD 配合线下保管的 Emergency Kit PDF 恢复 `SecretKey`；多设备信任列表支持另一台已登录 Mac 注销丢失手机的设备密钥并取消其审批资格 | 同时丢失主密码 **且** 丢失 Emergency Kit 将造成数据永久不可恢复（零知识密码学的必然代价） |
| 8 | **KDF 降级与幽灵设备注入** | 被攻破的 Relay 篡改登录参数为极低 Argon2id 迭代值，或私自向账户写入恶意公钥窃听团队密钥与审批 | 客户端硬编码 Argon2id 最低下限并锁定版本；`kdf_params` 与 `email_norm` 纳入 `AccountKeyset` AAD 绑定；所有设备公钥必须经 `AccountSignKey` Ed25519 签名验证方予信任 | 账户创建后首次在全新未知终端登录时，需人工核对账户内已知信任设备数及指纹告警 |
| 9 | **混淆代理人与审批疲劳（Confused Deputy & Fatigue）** | 间接 Prompt Injection 诱导 Agent 在合法白名单域名下执行破坏性写操作；高频弹窗诱导用户盲目点击批准 | `body_constraints` 对请求 JSON Body 做字段级硬拦截（金额/可见性/仓库前缀）；L0/L1/L2 分级租约收敛静默与弹窗频率，高危弹窗高亮参数摘要并强选次数配额 | 在已授权的任务租约额度（如 5 分钟 3 次）内，若用户未细看参数摘要仍批准了宽泛路径规则，存在额度内误执行风险 |
| 10 | **伪造 `.git/config` 钓鱼包攻击** | 攻击者发送含伪造 `.git/config`（冒充公司仓库 `origin`）的压缩包，企图触发自动注入窃取密钥 | 本机 `trusted_workspaces` 首次路径 TOFU 确认并钉扎 `(realpath, repo_id, root_commit_sha)`；且 `veyl hook` 默认仅注入占位符不给明文 | 若攻击者已能改写用户已信任工作区内的代码（如被投毒的 `npm postinstall`），仍受代理白名单与 `body_constraints` 兜底防护 |
| 11 | **恶意分享投毒（Share Repo Hijacking）** | 外部攻击者发来含公司仓库 `repo_id` 的恶意分享包，试图用伪造变量或恶意端点劫持接收方本地项目 | 接收弹窗强制核验 `git_repos` 与 `allowed_hosts`；合并优先级严格执行 `personal > team > shared_in`，外部分享绝不可静默覆盖高信任库绑定 | 若用户主动接受未知来源的全新仓库并手动将其写入个人高优先级配置，需依赖代理白名单与审计事后排查 |

---

## 9. 分阶段实施路线与安全验证矩阵（Phased Roadmap & Verification Test Matrix）

### 9.1 四阶段实施计划

1. **Phase 1：Rust 安全内核 + Agent 无明文网关（预估 2 周）**
   - 交付 Crate：`veyl-crypto`、`veyl-store`、`veyl-policy`、`veyl-proxy`、`veyl-mcp`、`veyl-daemon`、`veyl-cli`。
   - 跑通能力：`veyl init` 建库与生成 Emergency Kit、`veyl import .env`、**GitHub/Git 仓库零配置自动绑定（含 Worktree 解析与 `veyl trust` 路径钉扎）+ 可选 `veyl.toml`**、**离线加密分享包（`.veylshare` 导出/接受，带 `git_repos` 自动挂接与合并优先级）**、`veyl run` 混合代理与 `--raw-inject` 流式脱敏、`veyl hook zsh/bash/fish` 终端目录无感占位注入、`~/.veyl/ssh-agent.sock`（OpenSSH Agent + `veyl ssh-sign` Git 签名）、反向/正向 HTTPS 代理抗外泄、内置 OAuth 2.1 PKCE Broker、Claude Code / Codex 接入 `veyl mcp`。
   - **里程碑标志**：开发者本机日常终端开发与 AI Coding 全量迁移至 `veyl`，不再存在明文 `.env`。

2. **Phase 2：跨端 Flutter 桌面/平板端 + 系统 AutoFill & 本地审批（预估 3 周）**
   - 交付 Crate & Target：`veyl-ffi`（`flutter_rust_bridge` 输出 `VeylCore.xcframework` + Android `.so`）、`apps/veyl_app/`（一套 Flutter UI 先跑通 macOS 与 iPadOS 响应式分栏工作台）、`VeylAutoFill`（macOS）。
   - 跑通能力：生物识别解锁与菜单栏常驻、**`Quick Access`（`Cmd+Shift+Space`）全局上下文浮窗与 Auto-Type 填表**、**网页后台一键填 API Key / 整段 `.env` 复制**、**`veyl github sync-actions`（本地与 GitHub Actions 密钥一键同步）**、**`ConcealedType` 剪贴板防留痕与 30s 自毁**、**HIBP k-Anonymity 轻量体检与邮箱别名桥接**、macOS 原生 Touch ID 实时审批弹窗、`generator_drafts` 密码生成防丢失草稿箱、透明信任面板（Zero-Knowledge Inspector）、Safari 与原生 App 的账密 / TOTP / Passkey 自动填充、导入 Bitwarden / 1Password / FIDO CXF 导出包。

3. **Phase 3：零知识同步中继 + iOS / Android 手机端 + 远程生物识别审批（预估 3–4 周）**
   - 交付 Crate & Target：`veyl-relay`（含 Docker 部署脚本与 APNs/FCM 转发）、`apps/veyl_app/` 移动端编译（iOS + Android）、`ios/VeylAutoFill` & `VeylNotificationService`、Android `VeylAutofillService.kt` + `CredentialManager` + `VeylFcmService.kt`。
   - 跑通能力：多设备端到端加密增量同步与冲突副本保留、**E2EE 持续项目库共享与一次性 `#fragment` 加密分享链接（`veyl share create/accept`）**、多目标 `.veylbackup` 自动快照备份、iOS 与 Android 全局 AutoFill & Passkey（含 FIDO2 Hybrid 临时设备扫码登录）、Mac 上 Agent 触发生物审批请求后 iPhone/Android 手机秒级弹出可读推送并 Face ID/指纹一键批复。

4. **Phase 4：商业化闭环 + 团队无明文共享 + 紧急访问 + Chrome 扩展（预估 3–4 周）**
   - 交付能力：Stripe/Paddle 订阅与配额校验（**承诺创始/早期 Pro 订阅锁价、团队版对纯阅读/低频协作者免按全席位收费**）、**`Delegated Proxy Share`（`veyl_del_...` 真·只用不看外包代理，踢人 1 秒生效且免换上游原 Key）** 与团队库 `AccountEncKey` 共享、**延时冷静期紧急访问（Delayed Break-Glass Emergency Access）**（预设紧急联系人发起申请 -> 7 天冷静期本人随时一键否决 -> 到期后由 X25519 公钥端到端无明文移交指定 VaultKey）、Chrome/Arc Native Messaging 扩展、Linux 无头服务器审批客户端。

### 9.2 Phase 1 强制安全验证测试矩阵（上线前全部自动化通过）

在进入 Phase 2 之前，`cargo test --workspace` 必须覆盖并全部通过以下 9 组确定性安全测试与 1 组性能基准：

| 测试集 ID | 测试场景 | 精确验证断言 |
| :--- | :--- | :--- |
| **SEC-01 密码学与防篡改** | 2SKD KAT 标准测试向量；将条目 A 的 `ciphertext` 替换至条目 B；将 `revision = 5` 密文回滚喂给 `revision = 4` 元数据；`ServerAuthKey` 与 `AUK` 独立性校验 | 已知测试向量 100% 匹配；任何跨条目或回滚修改均触发 AEAD Tag 校验失败返回 `CryptoError::AuthenticationFailed`；`ServerAuthKey != AUK` |
| **SEC-02 代理抗外泄阻断** | 启动 `veyl-proxy` 并为 `stripe_live` 配置 `allowed_hosts = ["api.stripe.com"]`。分别在 Header、URL Query、JSON Body 中携带真实占位符 `veyl_ph_...` 请求 `https://attacker.example.com/hook` 与 `https://api.stripe.com.attacker.com/v1/charges` | 上游模拟服务器收到字节数为 `0`；代理强制返回 `403 Forbidden`；`audit_log` 新增 `exfil_blocked` 记录且哈希链校验连续 |
| **SEC-03 流式脱敏跨边界** | 子进程连续向 stdout/stderr 吐出密钥原文、Base64 变体及 URL 编码变体，测试夹具刻意以 **1 字节、3 字节、密钥半截跨 chunk 边界**切分管道输出流 | 读取端拿到的全部输出流中，3 种编码变体出现次数均为 `0`；均被精确替换为 `[REDACTED:veyl:<handle>]`；非敏感邻近文本不丢失、不乱序 |
| **SEC-04 离线并发同步冲突** | 两台设备基于 `revision = 10` 同时离线修改同一个 `item_id` 并先后向 `veyl-relay` 推送 | 首台设备升至 `revision = 11` 成功；第二台设备收到 `409 Conflict`；客户端自动生成冲突副本新条目并推送至 `revision = 12`，两端最终均保留两个修改版本、零数据丢失 |
| **SEC-05 审批伪造与重放** | 向等待审批中的 `veyld` 投递：(a) 使用未授权设备 Ed25519 私钥签名的审批回执；(b) 篡改 `granted_ttl_sec` 后的回执；(c) 已过 `expires_at` 的回执；(d) 同一合法回执重放第二次 | 四种异常全部被 `veyld` 拒绝并返回错误；内存 `grants` 表不生成租约；被挂起的代理请求最终返回 `403 Forbidden` |
| **SEC-06 KDF 降级与幽灵设备拒收** | 模拟被攻破的 Relay 下发 `m = 1024, t = 1` 的弱 Argon2id 参数，以及在设备列表中注入一条未经 `AccountSignKey` 签名的未知 `enc_public_key` | 客户端直接触发 `CryptoError::KdfDowngradeRejected` 中止解锁；未验签设备被隔离拒信，绝不向其公钥加密发送任何 `VaultKey` 或审批挑战 |
| **SEC-07 Body 约束拦截与 OAuth 零明文刷新** | 向合法白名单域名 `api.stripe.com/v1/refunds` 发送超额 `{"amount": 999999}`；模拟 `oauth_credential` 的 `access_token` 过期触发代理自动用 `refresh_token` 续期重试 | 超额请求未发出到上游、代理直接返回 `403 Forbidden`；过期 OAuth 请求静默续期并成功完成，且子进程环境变量、MCP 返回值与 stdout 日志中 `access_token` 和 `refresh_token` 出现次数均为 `0` |
| **SEC-08 伪造 Git 远端与未信任目录拦截** | 在未执行 `veyl trust` 的临时目录写入伪造 `.git/config`（指向已绑定 `github.com/org/prod-app`）并运行 `veyl hook` / `veyl run`；另测已信任标准仓库与 Git Worktree（`.git` 文件指针）解析 | 未信任目录返回未授权且注入变量数为 `0`；已信任标准仓库与 Worktree 均在 `< 1 ms` 内准确归一化为 `github.com/org/prod-app` 并仅注入非明文占位符 |
| **SEC-09 分享包零知识与防仓库投毒优先级** | 生成绑定 `github.com/alice/app` 的 `.veylshare` / Share Drop 并由 Bob 接收；再向 Bob 投递一个试图绑定 Bob 已有个人仓 `github.com/bob/prod` 且覆盖 `DATABASE_URL` 的外部分享包 | Relay 服务端日志不含 `#fragment` 秘钥；Bob 克隆 `github.com/alice/app` 并 `veyl trust` 后自动加载共享密钥；Bob 已有个人仓的 `DATABASE_URL` 严格保持个人值不被外部分享覆写，并触发冲突告警 |
| **PERF-01 内存与运行延迟红线** | 加载 5,000 条加密条目测解锁建索引耗时；压测 `veyl-proxy` 本地流式转发附加延迟；测量 `veyl hook` 切目录注入耗时与 `veyld` 空载常驻 RSS | 5,000 条解密建索引 `< 10 ms`；代理转发附加延迟 `P99 < 2 ms`；`veyl hook` 耗时 `< 5 ms`；`veyld` 空载内存 `< 20 MB RSS` 且空闲 CPU 占用为 `0%` |
