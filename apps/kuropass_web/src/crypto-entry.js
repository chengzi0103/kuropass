import { argon2id } from "hash-wasm";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import zxcvbn from "zxcvbn";

const CURRENT_CRYPTO_VERSION = 1;
const MIN_ARGON2_MEM_KIB = 65536;
const MIN_ARGON2_ITERATIONS = 3;
const MIN_ARGON2_PARALLELISM = 1;
const KDF_ALG_V1 = "argon2id-v19";
const KDF_ALG_PASSWORD_ONLY_V1 = "argon2id-v19-pw";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function utf8(str) {
  return textEncoder.encode(str);
}

function randomBytes(len) {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function randomUuid() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(String(b64).trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function base64UrlToBytes(b64u) {
  const clean = String(b64u || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!clean) {
    throw new Error("Fragment 密钥不能为空");
  }
  const padLen = (4 - (clean.length % 4)) % 4;
  return base64ToBytes(clean + "=".repeat(padLen));
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

function u32be(n) {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}

function pushLp(chunks, data) {
  chunks.push(u32be(data.length), data);
}

export function validateEmail(raw) {
  const norm = String(raw || "").trim().toLowerCase();
  const ok =
    norm.length > 0 &&
    norm.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(norm);
  if (!ok) {
    throw new Error("请输入有效的邮箱地址");
  }
  const [, domain] = norm.split("@");
  if (!domain || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) {
    throw new Error("请输入有效的邮箱域名");
  }
  return norm;
}

export function evaluatePasswordStrength(password, email = "") {
  const pw = String(password || "");
  const charCount = Array.from(pw).length;
  const inputs = ["kuropass", "veyl"];
  const em = String(email || "").trim().toLowerCase();
  if (em) {
    inputs.push(em);
    const [local, domain] = em.split("@");
    if (local) inputs.push(local);
    if (domain) inputs.push(domain);
  }
  const res = zxcvbn(pw, inputs);
  const score = Number(res.score || 0);
  const labels = ["极弱", "较弱", "一般", "强", "极强"];
  const crackTimeDisplay =
    charCount === 0
      ? "less than a second"
      : res.crack_times_display?.offline_slow_hashing_1e4_per_second || "less than a second";

  return {
    score,
    label: labels[Math.min(4, Math.max(0, score))],
    guessesLog10: Number.isFinite(res.guesses_log10) ? res.guesses_log10 : 0,
    crackTimeDisplay,
    warning: res.feedback?.warning || null,
    suggestions: Array.isArray(res.feedback?.suggestions) ? res.feedback.suggestions : [],
    charCount,
    meetsMasterPolicy: charCount >= 8 && score >= 2,
  };
}

export function generateStrongPassword(length = 20, symbols = true) {
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const digits = "23456789";
  const sym = "!@#$%^&*-_=+";
  const pool = lower + upper + digits + (symbols ? sym : "");

  const pick = (alphabet) => {
    const r = randomBytes(4);
    const num = ((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0;
    return alphabet[num % alphabet.length];
  };

  const chars = [pick(lower), pick(upper), pick(digits)];
  if (symbols) chars.push(pick(sym));
  while (chars.length < length) {
    chars.push(pick(pool));
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const r = randomBytes(4);
    const num = ((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0;
    const j = num % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function defaultKdfParams() {
  return {
    alg: KDF_ALG_V1,
    mem_kib: MIN_ARGON2_MEM_KIB,
    iterations: MIN_ARGON2_ITERATIONS,
    parallelism: 4,
  };
}

function validateKdfFloor(kdf, pinned = null) {
  const validAlg = kdf && (kdf.alg === KDF_ALG_V1 || kdf.alg === KDF_ALG_PASSWORD_ONLY_V1);
  if (
    !validAlg ||
    kdf.mem_kib < MIN_ARGON2_MEM_KIB ||
    kdf.iterations < MIN_ARGON2_ITERATIONS ||
    kdf.parallelism < MIN_ARGON2_PARALLELISM
  ) {
    throw new Error("服务端返回的 KDF 参数低于安全下限，已拒绝");
  }
  if (
    pinned &&
    (kdf.mem_kib < pinned.mem_kib ||
      kdf.iterations < pinned.iterations ||
      kdf.parallelism < pinned.parallelism)
  ) {
    throw new Error("KDF 参数降级被拒绝");
  }
}

function canonicalKdfString(kdfParams) {
  if (kdfParams.alg === KDF_ALG_PASSWORD_ONLY_V1) {
    return `${kdfParams.alg}|${kdfParams.mem_kib}|${kdfParams.iterations}|${kdfParams.parallelism}`;
  }
  return `${kdfParams.alg}|${kdfParams.mem_kib}|${kdfParams.iterations}|${kdfParams.parallelism}|mp`;
}

function keysetAad(accountId, keysetVersion, kdfParams, emailNorm) {
  const canonicalKdf = canonicalKdfString(kdfParams);
  const chunks = [utf8("veyl:v1:keyset")];
  pushLp(chunks, utf8(accountId));
  chunks.push(u32be(keysetVersion));
  pushLp(chunks, utf8(canonicalKdf));
  pushLp(chunks, utf8(emailNorm.trim().toLowerCase()));
  return concatBytes(...chunks);
}

function vaultKeyAad(vaultId) {
  return utf8(`veyl:v1:vk:${vaultId}`);
}

function encryptEnvelope(key32, plaintextBytes, aadBytes) {
  const nonce = randomBytes(24);
  const cipher = xchacha20poly1305(key32, nonce, aadBytes);
  const ciphertext = cipher.encrypt(plaintextBytes);
  return {
    crypto_version: CURRENT_CRYPTO_VERSION,
    nonce: Array.from(nonce),
    ciphertext: Array.from(ciphertext),
  };
}

function decryptEnvelope(key32, envelope, aadBytes) {
  if (!envelope || envelope.crypto_version !== CURRENT_CRYPTO_VERSION) {
    throw new Error("不支持的密文版本");
  }
  const nonce = Uint8Array.from(envelope.nonce || []);
  const ciphertext = Uint8Array.from(envelope.ciphertext || []);
  if (nonce.length !== 24) {
    throw new Error("Nonce 长度无效");
  }
  const cipher = xchacha20poly1305(key32, nonce, aadBytes);
  return cipher.decrypt(ciphertext);
}

export async function deriveAccountKeys({
  masterPassword,
  email,
  accountSaltBytes,
  kdfParams,
  pinnedKdf = null,
}) {
  validateKdfFloor(kdfParams, pinnedKdf);
  const emailNorm = validateEmail(email);
  const mpSalt = hkdf(sha256, accountSaltBytes, utf8(emailNorm), utf8("veyl:v1:mp-salt"), 32);

  const mpStretched = await argon2id({
    password: String(masterPassword),
    salt: mpSalt,
    parallelism: kdfParams.parallelism,
    iterations: kdfParams.iterations,
    memorySize: kdfParams.mem_kib,
    hashLength: 32,
    outputType: "binary",
  });

  const isLegacyPw = kdfParams.alg === KDF_ALG_PASSWORD_ONLY_V1;
  const auk = hkdf(
    sha256,
    mpStretched,
    accountSaltBytes,
    utf8(isLegacyPw ? "veyl:v2-pw:auk" : "veyl:v1:auk-mp"),
    32,
  );
  const serverAuthKey = hkdf(
    sha256,
    mpStretched,
    accountSaltBytes,
    utf8(isLegacyPw ? "veyl:v2-pw:server-auth" : "veyl:v1:server-auth-mp"),
    32,
  );

  return { auk, serverAuthKey };
}

export async function buildRegistrationPayload({
  email,
  masterPassword,
}) {
  const emailNorm = validateEmail(email);
  const strength = evaluatePasswordStrength(masterPassword, emailNorm);
  if (!strength.meetsMasterPolicy) {
    throw new Error("主密码至少需要 8 位字符且强度达到「一般」及以上");
  }

  const accountId = randomUuid();
  const accountSalt = randomBytes(32);
  const kdfParams = defaultKdfParams();

  const { auk, serverAuthKey } = await deriveAccountKeys({
    masterPassword,
    email: emailNorm,
    accountSaltBytes: accountSalt,
    kdfParams,
  });

  const keyset = {
    keyset_version: 1,
    master_vault_key: Array.from(randomBytes(32)),
    account_sign_sk: Array.from(randomBytes(32)),
    account_enc_sk: Array.from(randomBytes(32)),
  };

  const ksAad = keysetAad(accountId, keyset.keyset_version, kdfParams, emailNorm);
  const wrappedKs = encryptEnvelope(auk, utf8(JSON.stringify(keyset)), ksAad);
  const wrappedKsBytes = utf8(JSON.stringify(wrappedKs));

  // Create default Personal vault record matching Rust VaultStore::create_vault
  const nowSec = Math.floor(Date.now() / 1000);
  const vaultId = randomUuid();
  const vk = randomBytes(32);
  const mvk = Uint8Array.from(keyset.master_vault_key);
  const wrappedVkEnv = encryptEnvelope(mvk, vk, vaultKeyAad(vaultId));
  const vaultMeta = utf8(JSON.stringify({ name: "Personal", icon: null, color: null }));
  const encryptedMetaEnv = encryptEnvelope(vk, vaultMeta, utf8(vaultId));

  const vaults = [
    {
      vault_id: vaultId,
      account_id: accountId,
      vault_type: "personal",
      source_account_id: null,
      share_role: null,
      expires_at: null,
      wrapped_vault_key_b64: bytesToBase64(utf8(JSON.stringify(wrappedVkEnv))),
      encrypted_meta_b64: bytesToBase64(utf8(JSON.stringify(encryptedMetaEnv))),
      server_revision: 0,
      updated_at: nowSec,
    },
  ];

  return {
    accountId,
    authTokenB64: bytesToBase64(serverAuthKey),
    bundle: {
      account_id: accountId,
      email: emailNorm,
      account_salt_b64: bytesToBase64(accountSalt),
      kdf_params_json: JSON.stringify(kdfParams),
      keyset_version: keyset.keyset_version,
      encrypted_keyset_b64: bytesToBase64(wrappedKsBytes),
    },
    vaults,
  };
}

export async function rotatePasswordPayload({
  email,
  currentPassword,
  newPassword,
  remoteBundle,
}) {
  const emailNorm = validateEmail(email);
  if (!newPassword || newPassword === currentPassword) {
    throw new Error("新主密码不能为空且不能与当前主密码相同");
  }
  const strength = evaluatePasswordStrength(newPassword, emailNorm);
  if (!strength.meetsMasterPolicy) {
    throw new Error("新主密码至少需要 8 位字符且强度达到「一般」及以上");
  }

  const oldSalt = base64ToBytes(remoteBundle.account_salt_b64);
  if (oldSalt.length !== 32) {
    throw new Error("账户盐值长度无效");
  }
  const oldKdf = JSON.parse(remoteBundle.kdf_params_json);
  const oldDerived = await deriveAccountKeys({
    masterPassword: currentPassword,
    email: emailNorm,
    accountSaltBytes: oldSalt,
    kdfParams: oldKdf,
  });

  const encKsJson = textDecoder.decode(base64ToBytes(remoteBundle.encrypted_keyset_b64));
  const oldEnv = JSON.parse(encKsJson);
  const oldAad = keysetAad(
    remoteBundle.account_id,
    remoteBundle.keyset_version,
    oldKdf,
    emailNorm,
  );
  let keysetBytes;
  try {
    keysetBytes = decryptEnvelope(oldDerived.auk, oldEnv, oldAad);
  } catch {
    throw new Error("当前主密码不匹配，无法解密 AccountKeyset");
  }
  const keyset = JSON.parse(textDecoder.decode(keysetBytes));

  const newSalt = randomBytes(32);
  const def = defaultKdfParams();
  const newKdf = {
    alg: oldKdf.alg,
    mem_kib: Math.max(oldKdf.mem_kib, def.mem_kib),
    iterations: Math.max(oldKdf.iterations, def.iterations),
    parallelism: Math.max(oldKdf.parallelism, def.parallelism),
  };

  const newDerived = await deriveAccountKeys({
    masterPassword: newPassword,
    email: emailNorm,
    accountSaltBytes: newSalt,
    kdfParams: newKdf,
    pinnedKdf: oldKdf,
  });

  keyset.keyset_version = Number(remoteBundle.keyset_version) + 1;
  const newAad = keysetAad(
    remoteBundle.account_id,
    keyset.keyset_version,
    newKdf,
    emailNorm,
  );
  const newEnv = encryptEnvelope(newDerived.auk, utf8(JSON.stringify(keyset)), newAad);
  const newEnvBytes = utf8(JSON.stringify(newEnv));

  return {
    accountId: remoteBundle.account_id,
    keysetVersion: keyset.keyset_version,
    oldAuthTokenB64: bytesToBase64(oldDerived.serverAuthKey),
    newAuthTokenB64: bytesToBase64(newDerived.serverAuthKey),
    bundle: {
      account_id: remoteBundle.account_id,
      email: emailNorm,
      account_salt_b64: bytesToBase64(newSalt),
      kdf_params_json: JSON.stringify(newKdf),
      keyset_version: keyset.keyset_version,
      encrypted_keyset_b64: bytesToBase64(newEnvBytes),
    },
  };
}

export function normalizeShareKey(raw) {
  const trimmed = String(raw || "").trim();
  if (Array.from(trimmed).length < 4) {
    throw new Error("提取密钥至少需要 4 个字符");
  }
  if (/^kp-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(trimmed)) {
    return trimmed.toUpperCase();
  }
  return trimmed;
}

function asUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (Array.isArray(data)) return Uint8Array.from(data);
  if (typeof data === "string") return base64ToBytes(data);
  throw new Error("无效的密文数据格式");
}

export function inspectShareEnvelope(sealedBytes) {
  const bytes = asUint8Array(sealedBytes);
  const env = JSON.parse(textDecoder.decode(bytes));
  const version = Number(env?.crypto_version || 0);
  if (version !== 1 && version !== 2) {
    throw new Error("不支持的分享密文版本");
  }
  return {
    cryptoVersion: version,
    kdf: env.kdf || null,
  };
}

export async function openShareDrop({ sealedBytes, fragmentKey, shareKey = "" }) {
  const bytes = asUint8Array(sealedBytes);
  const env = JSON.parse(textDecoder.decode(bytes));
  const version = Number(env?.crypto_version || 0);
  const dropKey = base64UrlToBytes(fragmentKey);
  if (dropKey.length !== 32) {
    throw new Error("URL Fragment 解密片段长度无效");
  }

  let plaintext;
  if (version === 1) {
    plaintext = decryptEnvelope(dropKey, env, utf8("veyl:v1:veylshare"));
  } else if (version === 2) {
    const normKey = normalizeShareKey(shareKey);
    const kdf = env.kdf;
    if (
      !kdf ||
      kdf.alg !== "argon2id-v19" ||
      kdf.mem_kib < MIN_ARGON2_MEM_KIB ||
      kdf.mem_kib > 262144 ||
      kdf.iterations < MIN_ARGON2_ITERATIONS ||
      kdf.iterations > 10 ||
      kdf.parallelism < MIN_ARGON2_PARALLELISM ||
      kdf.parallelism > 8
    ) {
      throw new Error("分享密文 KDF 参数超出安全范围");
    }
    const kdfSalt = Uint8Array.from(env.kdf_salt || []);
    if (kdfSalt.length !== 32) {
      throw new Error("分享密文盐值长度无效");
    }
    const passHash = await argon2id({
      password: utf8(normKey),
      salt: kdfSalt,
      parallelism: kdf.parallelism,
      iterations: kdf.iterations,
      memorySize: kdf.mem_kib,
      hashLength: 32,
      outputType: "binary",
    });
    const ikm = concatBytes(dropKey, passHash);
    const aeadKey = hkdf(sha256, ikm, kdfSalt, utf8("veyl:v2:share-drop"), 32);
    const aad = concatBytes(utf8("veyl:v2:veylshare|"), kdfSalt);
    plaintext = decryptEnvelope(
      aeadKey,
      {
        crypto_version: 1,
        nonce: env.nonce,
        ciphertext: env.ciphertext,
      },
      aad,
    );
  } else {
    throw new Error("不支持的分享密文版本");
  }

  const bundle = JSON.parse(textDecoder.decode(plaintext));
  const nowSec = Math.floor(Date.now() / 1000);
  if (bundle?.expires_at && Number(bundle.expires_at) <= nowSec) {
    throw new Error("该分享已过期，无法查看");
  }
  return bundle;
}
