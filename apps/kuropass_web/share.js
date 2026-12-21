(() => {
  const KC = window.KuroCrypto;
  const el = (id) => document.getElementById(id);

  const toastEl = el("toast");
  let toastTimer = null;
  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 2800);
  }

  function showErr(msg) {
    const box = el("shareError");
    if (!box) return;
    if (!msg) {
      box.textContent = "";
      box.classList.add("hidden");
    } else {
      box.textContent = msg;
      box.classList.remove("hidden");
    }
  }

  function defaultRelayOrigin() {
    if (window.location.protocol === "http:" || window.location.protocol === "https:") {
      const host = window.location.hostname.toLowerCase();
      if (host === "kuropass.com" || host === "www.kuropass.com") {
        return "https://sync.kuropass.com";
      }
      return window.location.origin;
    }
    return "https://sync.kuropass.com";
  }

  function parseShareTarget(rawText) {
    const text = String(rawText || "").trim();
    let urlCandidate = text;
    let extractedKey = "";

    const urlMatch = text.match(/https?:\/\/[^\s"'<>]+|kuropass:\/\/[^\s"'<>]+|kuroshare:\/\/[^\s"'<>]+/);
    if (urlMatch) {
      urlCandidate = urlMatch[0];
    }

    const kpMatch = text.match(/\bKP-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}\b/i);
    if (kpMatch) {
      extractedKey = kpMatch[0].toUpperCase();
    } else {
      const labeledKey = text.match(/(?:提取密钥|分享密钥|密钥|Access\s*Key|Share\s*Key)\s*[：:]\s*([^\s\n]+)/i);
      if (labeledKey) {
        extractedKey = labeledKey[1].trim();
      }
    }

    let shareId = "";
    let fragment = "";
    let relay = "";
    let inlineSealedB64 = "";

    if (urlCandidate) {
      const hashIdx = urlCandidate.indexOf("#");
      const left = hashIdx >= 0 ? urlCandidate.slice(0, hashIdx) : urlCandidate;
      const hashPart = hashIdx >= 0 ? urlCandidate.slice(hashIdx + 1).trim() : "";

      if (left.startsWith("kuropass://share-inline") || left.startsWith("kuroshare://v2")) {
        try {
          const parsed = new URL(left.replace(/^kuroshare:\/\//, "https://kuroshare/").replace(/^kuropass:\/\//, "https://kuropass/"));
          const kParam = parsed.searchParams.get("k") || parsed.searchParams.get("share_key");
          if (kParam && !extractedKey) extractedKey = kParam;
        } catch {}
        const dotIdx = hashPart.indexOf(".");
        if (dotIdx > 0) {
          inlineSealedB64 = hashPart.slice(0, dotIdx);
          fragment = hashPart.slice(dotIdx + 1);
        }
      } else if (left.startsWith("kuropass://share/")) {
        try {
          const parsed = new URL(left.replace(/^kuropass:\/\//, "https://kuropass/"));
          shareId = parsed.pathname.replace(/^\/share\//, "").replace(/^\/+/, "").replace(/\/+$/, "");
          relay = parsed.searchParams.get("relay") || "";
          const kParam = parsed.searchParams.get("k") || parsed.searchParams.get("share_key");
          if (kParam && !extractedKey) extractedKey = kParam;
        } catch {}
        fragment = hashPart;
      } else if (left.startsWith("http://") || left.startsWith("https://")) {
        try {
          const parsed = new URL(left);
          shareId = parsed.searchParams.get("id") || "";
          relay = parsed.searchParams.get("relay") || "";
          if (!relay) {
            const h = parsed.hostname.toLowerCase();
            relay = (h === "kuropass.com" || h === "www.kuropass.com")
              ? "https://sync.kuropass.com"
              : parsed.origin;
          }
          const kParam = parsed.searchParams.get("k") || parsed.searchParams.get("share_key");
          if (kParam && !extractedKey) extractedKey = kParam;
        } catch {}
        fragment = hashPart;
      } else if (hashIdx > 0 && left.length > 16) {
        inlineSealedB64 = left;
        fragment = hashPart;
      }
    }

    return {
      shareId: shareId.trim(),
      fragment: fragment.trim(),
      relay: relay.trim().replace(/\/+$/, ""),
      shareKey: extractedKey.trim(),
      inlineSealedB64: inlineSealedB64.trim(),
    };
  }

  const params = new URLSearchParams(window.location.search);
  const initialShareId = (params.get("id") || "").trim();
  const initialRelay = (params.get("relay") || "").trim().replace(/\/+$/, "");
  const initialFragment = window.location.hash.replace(/^#/, "").trim();

  const relayInput = el("relayUrlInput");
  if (relayInput) {
    relayInput.value = initialRelay || defaultRelayOrigin();
  }

  let currentState = {
    shareId: initialShareId,
    fragment: initialFragment,
    relay: initialRelay || defaultRelayOrigin(),
    inlineSealedBytes: null,
  };

  // Cache claimed ciphertext per shareId so wrong-key retries never consume extra claims
  let cachedClaim = null;
  let lastDecrypted = null;

  const manualBox = el("manualInputBox");
  const toggleManualRow = el("toggleManualRow");
  if (!initialShareId || !initialFragment) {
    manualBox?.classList.remove("hidden");
  } else {
    toggleManualRow?.classList.remove("hidden");
  }

  el("toggleManualBtn")?.addEventListener("click", () => {
    manualBox?.classList.toggle("hidden");
  });

  const keyInput = el("shareKeyInput");
  const toggleVisBtn = el("toggleKeyVisBtn");
  toggleVisBtn?.addEventListener("click", () => {
    if (!keyInput) return;
    const isHidden = keyInput.type === "password";
    keyInput.type = isHidden ? "text" : "password";
    toggleVisBtn.textContent = isHidden ? "隐藏" : "显示";
  });

  function applyParsedManualInput(parsed) {
    if (parsed.relay && relayInput) {
      relayInput.value = parsed.relay;
      currentState.relay = parsed.relay;
    }
    if (parsed.shareKey && keyInput && !keyInput.value.trim()) {
      keyInput.value = parsed.shareKey;
    }
    if (parsed.fragment) currentState.fragment = parsed.fragment;
    if (parsed.inlineSealedB64) {
      try {
        currentState.inlineSealedBytes = parsed.inlineSealedB64.includes("-") || parsed.inlineSealedB64.includes("_")
          ? KC.base64UrlToBytes(parsed.inlineSealedB64)
          : KC.base64ToBytes(parsed.inlineSealedB64);
      } catch {
        currentState.inlineSealedBytes = null;
      }
      currentState.shareId = "";
    } else if (parsed.shareId) {
      currentState.shareId = parsed.shareId;
      currentState.inlineSealedBytes = null;
    }
  }

  el("manualShareInput")?.addEventListener("input", () => {
    const parsed = parseShareTarget(el("manualShareInput")?.value || "");
    applyParsedManualInput(parsed);
  });

  function formatRemainingTime(expiresAtSec) {
    const diff = Number(expiresAtSec) - Math.floor(Date.now() / 1000);
    if (diff <= 0) return "已过期";
    if (diff < 3600) return `${Math.max(1, Math.floor(diff / 60))} 分钟后过期`;
    if (diff < 86400) return `${Math.floor(diff / 3600)} 小时后过期`;
    return `${Math.floor(diff / 86400)} 天后过期`;
  }

  function updateMetaPills({ remainingClaims, expiresAt, relayOnline }) {
    const dot = el("relayDot");
    const pillText = el("relayPillText");
    const metaRelay = el("metaRelayPill");
    const metaClaims = el("metaClaimsPill");
    const metaExpire = el("metaExpirePill");

    if (relayOnline === true) {
      if (dot) dot.className = "dot dot-ok";
      if (pillText) pillText.textContent = "零知识密文就绪";
      if (metaRelay) {
        metaRelay.textContent = `节点在线 · ${currentState.relay}`;
        metaRelay.classList.add("ok");
      }
    } else if (relayOnline === false) {
      if (dot) dot.className = "dot dot-err";
      if (pillText) pillText.textContent = "分享失效或不可达";
      if (metaRelay) {
        metaRelay.textContent = `中继节点: ${currentState.relay}`;
        metaRelay.classList.remove("ok");
      }
    }

    if (metaClaims && typeof remainingClaims === "number") {
      metaClaims.textContent =
        remainingClaims === 1
          ? "阅后即焚（剩余 1 次提取）"
          : `剩余可提取 ${remainingClaims} 次`;
      metaClaims.classList.remove("hidden");
    }
    if (metaExpire && expiresAt) {
      metaExpire.textContent = formatRemainingTime(expiresAt);
      metaExpire.classList.remove("hidden");
    }
  }

  async function loadShareMeta() {
    if (!currentState.shareId) {
      if (el("metaRelayPill")) {
        el("metaRelayPill").textContent = "请粘贴分享链接或离线密文包";
      }
      if (el("relayPillText")) el("relayPillText").textContent = "等待输入分享内容";
      return;
    }
    const relayBase = (relayInput?.value || currentState.relay || defaultRelayOrigin())
      .trim()
      .replace(/\/+$/, "");
    currentState.relay = relayBase;
    try {
      const resp = await fetch(
        `${relayBase}/_veyl/shares/drop/${encodeURIComponent(currentState.shareId)}/meta`,
        { cache: "no-store" },
      );
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        updateMetaPills({ relayOnline: false });
        showErr(
          resp.status === 404 || resp.status === 410
            ? "该分享链接已过期、被领取完或不存在。"
            : data?.error || `查询分享状态失败 (HTTP ${resp.status})`,
        );
        return;
      }
      updateMetaPills({
        relayOnline: true,
        remainingClaims: Number(data.remaining_claims),
        expiresAt: Number(data.expires_at),
      });
    } catch {
      updateMetaPills({ relayOnline: false });
      showErr("无法连接到同步中继节点，请检查网络或切换中继地址。");
    }
  }

  async function copyText(val, label) {
    try {
      await navigator.clipboard.writeText(String(val || ""));
      showToast(`${label}已复制`);
    } catch {
      showToast("浏览器未授权剪贴板，请手动选中复制");
    }
  }

  function makeFieldRow(label, value, { secret = false, copyValue = null } = {}) {
    const row = document.createElement("div");
    row.className = "share-field-row";

    const meta = document.createElement("div");
    meta.className = "share-field-meta";

    const kEl = document.createElement("div");
    kEl.className = "share-field-k";
    kEl.textContent = label;

    const vEl = document.createElement("div");
    vEl.className = "share-field-v input-mono";
    let revealed = !secret;
    const rawStr = String(value ?? "");
    vEl.textContent = revealed ? rawStr : "••••••••••••••••";

    meta.appendChild(kEl);
    meta.appendChild(vEl);
    row.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "share-field-actions";

    if (secret) {
      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-ghost btn-sm";
      revBtn.textContent = "显示";
      revBtn.addEventListener("click", () => {
        revealed = !revealed;
        vEl.textContent = revealed ? rawStr : "••••••••••••••••";
        revBtn.textContent = revealed ? "隐藏" : "显示";
      });
      actions.appendChild(revBtn);
    }

    const cpBtn = document.createElement("button");
    cpBtn.type = "button";
    cpBtn.className = "btn btn-ghost btn-sm";
    cpBtn.textContent = "复制";
    cpBtn.addEventListener("click", () => copyText(copyValue ?? rawStr, label));
    actions.appendChild(cpBtn);

    row.appendChild(actions);
    return row;
  }

  function renderDecryptedItem(item) {
    const card = document.createElement("div");
    card.className = "share-item-card";

    const head = document.createElement("div");
    head.className = "share-item-head";

    const title = document.createElement("div");
    title.className = "share-item-title";
    title.textContent = item.title || "未命名凭证";

    const badge = document.createElement("span");
    badge.className = "share-chip";
    const kindLabels = {
      login: "网页账密",
      api_secret: "API 密钥",
      env_bundle: ".env 环境变量集",
      ssh_key: "SSH 密钥",
      oauth_credential: "OAuth 凭证",
      secure_note: "安全笔记",
      passkey: "Passkey",
    };
    badge.textContent = kindLabels[item.kind] || item.kind || "凭证";

    head.appendChild(title);
    head.appendChild(badge);
    card.appendChild(head);

    if (item.kind === "login") {
      if (item.username) card.appendChild(makeFieldRow("用户名", item.username));
      if (item.password) card.appendChild(makeFieldRow("登录密码", item.password, { secret: true }));
      if (item.totp?.secret_b32) {
        card.appendChild(makeFieldRow("2FA (TOTP) 密钥", item.totp.secret_b32, { secret: true }));
      }
      if (Array.isArray(item.uris) && item.uris.length > 0) {
        card.appendChild(
          makeFieldRow("关联网址", item.uris.map((u) => u.uri).filter(Boolean).join("\n")),
        );
      }
      if (item.notes) card.appendChild(makeFieldRow("备注", item.notes));
    } else if (item.kind === "api_secret") {
      card.appendChild(
        makeFieldRow("环境变量 / 环境", `${item.env_var || ""} (${item.env || "dev"})`, {
          copyValue: item.env_var || "",
        }),
      );
      card.appendChild(makeFieldRow("密钥值", item.value || "", { secret: true }));
      if (Array.isArray(item.allowed_hosts) && item.allowed_hosts.length > 0) {
        card.appendChild(makeFieldRow("允许出口域名", item.allowed_hosts.join(", ")));
      }
    } else if (item.kind === "env_bundle") {
      const entries = Array.isArray(item.entries) ? item.entries : [];
      const fullDotenv = entries.map((e) => `${e.key}=${e.value}`).join("\n");
      if (fullDotenv) {
        const topRow = document.createElement("div");
        topRow.style.marginBottom = "6px";
        const copyAllBtn = document.createElement("button");
        copyAllBtn.type = "button";
        copyAllBtn.className = "btn btn-ghost btn-sm";
        copyAllBtn.textContent = "复制整份 .env 内容";
        copyAllBtn.addEventListener("click", () => copyText(fullDotenv, ".env 内容"));
        topRow.appendChild(copyAllBtn);
        card.appendChild(topRow);
      }
      for (const entry of entries) {
        card.appendChild(
          makeFieldRow(entry.key || "VAR", entry.value || "", {
            secret: Boolean(entry.secret),
            copyValue: `${entry.key}=${entry.value}`,
          }),
        );
      }
    } else if (item.kind === "ssh_key") {
      if (item.algorithm || item.public_key) {
        card.appendChild(
          makeFieldRow("SSH 公钥", `${item.algorithm || "ed25519"}\n${item.public_key || ""}`, {
            copyValue: item.public_key || "",
          }),
        );
      }
      if (item.private_key) {
        card.appendChild(makeFieldRow("SSH 私钥", item.private_key, { secret: true }));
      }
      if (item.passphrase) {
        card.appendChild(makeFieldRow("私钥密码", item.passphrase, { secret: true }));
      }
      if (item.notes) card.appendChild(makeFieldRow("备注", item.notes));
    } else if (item.kind === "oauth_credential") {
      card.appendChild(makeFieldRow("Provider / Client ID", `${item.provider || ""} · ${item.client_id || ""}`));
      if (item.access_token) {
        card.appendChild(makeFieldRow("Access Token", item.access_token, { secret: true }));
      }
      if (item.refresh_token) {
        card.appendChild(makeFieldRow("Refresh Token", item.refresh_token, { secret: true }));
      }
    } else if (item.kind === "passkey") {
      card.appendChild(makeFieldRow("RP ID / 用户名", `${item.rp_id || ""} · ${item.user_name || ""}`));
      if (item.credential_id) card.appendChild(makeFieldRow("Credential ID", item.credential_id));
    } else {
      card.appendChild(makeFieldRow("安全笔记内容", item.markdown || "", { secret: true }));
      if (Array.isArray(item.custom_fields)) {
        for (const cf of item.custom_fields) {
          card.appendChild(makeFieldRow(cf.label || "字段", cf.value || "", { secret: Boolean(cf.hidden) }));
        }
      }
    }

    if (Array.isArray(item.git_repos) && item.git_repos.length > 0) {
      const chips = document.createElement("div");
      chips.className = "share-chip-list";
      for (const r of item.git_repos) {
        if (!r?.repo_id) continue;
        const c = document.createElement("span");
        c.className = "share-chip";
        c.textContent = `Git: ${r.repo_id}`;
        chips.appendChild(c);
      }
      card.appendChild(chips);
    }

    return card;
  }

  function buildQuickImportPayload() {
    if (!lastDecrypted || !cachedClaim) return null;
    const normKey = lastDecrypted.shareKey || "";
    const keyQuery = normKey ? `k=${encodeURIComponent(normKey)}` : "";
    const hasCloudRemaining =
      Boolean(currentState.shareId) &&
      typeof cachedClaim.remainingClaims === "number" &&
      cachedClaim.remainingClaims > 0;

    if (hasCloudRemaining) {
      const qs = [`relay=${encodeURIComponent(currentState.relay)}`, keyQuery].filter(Boolean).join("&");
      return {
        deepLink: `kuropass://share/${encodeURIComponent(currentState.shareId)}?${qs}#${currentState.fragment}`,
        copyText: [
          `KuroPass 分享导入：${lastDecrypted.bundle.title || "凭证快照"}`,
          `链接：kuropass://share/${encodeURIComponent(currentState.shareId)}?relay=${encodeURIComponent(currentState.relay)}#${currentState.fragment}`,
          normKey ? `提取密钥：${normKey}` : "",
        ]
          .filter(Boolean)
          .join("\n"),
      };
    }

    const sealedB64u = KC.bytesToBase64Url(cachedClaim.sealedBytes);
    const inlineUri = `kuropass://share-inline${keyQuery ? `?${keyQuery}` : ""}#${sealedB64u}.${currentState.fragment}`;
    return {
      deepLink: inlineUri.length <= 24000 ? inlineUri : null,
      copyText: [
        `KuroPass 离线快捷导入码：${lastDecrypted.bundle.title || "凭证快照"}`,
        `kuropass://share-inline#${sealedB64u}.${currentState.fragment}`,
        normKey ? `提取密钥：${normKey}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    };
  }

  el("addToAppBtn")?.addEventListener("click", async () => {
    const built = buildQuickImportPayload();
    if (!built) return;
    const hint = el("appLaunchHint");
    if (built.deepLink) {
      window.location.href = built.deepLink;
      if (hint) {
        hint.textContent =
          "正在唤起本地 KuroPass 客户端（将自动打开确认框并导入 SharedIn 隔离层）。如果浏览器未弹出确认框，请点击「复制 KuroPass 快捷导入码」并在客户端「接收分享」中粘贴。";
        hint.classList.remove("hidden");
      }
    } else {
      await copyText(built.copyText, "快捷导入码");
      if (hint) {
        hint.textContent = "分享内容较大，已为您复制快捷导入码，请打开 KuroPass 客户端点击「接收分享」粘贴导入。";
        hint.classList.remove("hidden");
      }
    }
  });

  el("copyImportCodeBtn")?.addEventListener("click", async () => {
    const built = buildQuickImportPayload();
    if (!built) return;
    await copyText(built.copyText, "KuroPass 快捷导入码");
  });

  el("unlockShareBtn")?.addEventListener("click", async () => {
    showErr("");
    const btn = el("unlockShareBtn");

    if (el("manualShareInput")?.value.trim()) {
      const parsed = parseShareTarget(el("manualShareInput").value);
      applyParsedManualInput(parsed);
    }

    const relayBase = (relayInput?.value || currentState.relay || defaultRelayOrigin())
      .trim()
      .replace(/\/+$/, "");
    currentState.relay = relayBase;

    if (!currentState.fragment) {
      showErr("缺少 URL #fragment 解密片段，请使用发送方提供的完整分享链接。");
      return;
    }
    if (!currentState.shareId && !currentState.inlineSealedBytes) {
      showErr("缺少分享 ID 或密文包，请粘贴完整分享链接或导入码。");
      return;
    }

    btn.disabled = true;
    btn.textContent = "正在零知识解密…";
    try {
      let sealedBytes = currentState.inlineSealedBytes;
      if (!sealedBytes) {
        if (!cachedClaim || cachedClaim.shareId !== currentState.shareId) {
          const resp = await fetch(
            `${relayBase}/_veyl/shares/drop/${encodeURIComponent(currentState.shareId)}/claim`,
            { method: "POST" },
          );
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            throw new Error(
              resp.status === 404 || resp.status === 410
                ? "该分享链接已过期或已被领取完。"
                : data?.error || `提取密文失败 (HTTP ${resp.status})`,
            );
          }
          sealedBytes = KC.base64ToBytes(data.sealed_b64);
          cachedClaim = {
            shareId: currentState.shareId,
            sealedBytes,
            remainingClaims: Number(data.remaining_claims ?? 0),
            expiresAt: Number(data.expires_at ?? 0),
          };
          updateMetaPills({
            relayOnline: true,
            remainingClaims: cachedClaim.remainingClaims,
            expiresAt: cachedClaim.expiresAt,
          });
        } else {
          sealedBytes = cachedClaim.sealedBytes;
        }
      } else {
        cachedClaim = {
          shareId: "",
          sealedBytes,
          remainingClaims: 0,
          expiresAt: 0,
        };
      }

      const envInfo = KC.inspectShareEnvelope(sealedBytes);
      const rawKey = (keyInput?.value || "").trim();
      if (envInfo.cryptoVersion === 2 && !rawKey) {
        throw new Error("请输入发送方单独提供的提取密钥（如 KP-XXXX-XXXX）。");
      }

      let bundle;
      try {
        bundle = await KC.openShareDrop({
          sealedBytes,
          fragmentKey: currentState.fragment,
          shareKey: rawKey,
        });
      } catch (decErr) {
        if (String(decErr?.message || "").includes("过期")) {
          throw decErr;
        }
        throw new Error(
          envInfo.cryptoVersion === 2
            ? "提取密钥错误或链接不完整，请核对后重试（本次重试不会再次消耗领取次数）。"
            : "解密失败，请检查分享链接中的 #fragment 是否完整。",
        );
      }

      const normKey = envInfo.cryptoVersion === 2 ? KC.normalizeShareKey(rawKey) : "";
      lastDecrypted = { bundle, shareKey: normKey };

      el("bundleTitle").textContent = bundle.title || "KuroPass 加密分享";
      const senderStr = bundle.sender_email ? `来自 ${bundle.sender_email} · ` : "";
      const scopeStr = bundle.share_scope === "repo" && bundle.repo_id ? `仓库 ${bundle.repo_id} · ` : "";
      el("bundleSubtitle").textContent =
        `${senderStr}${scopeStr}共 ${(bundle.items || []).length} 项凭证 · 将以独立快照写入您的 SharedIn 隔离层`;

      const container = el("itemsContainer");
      if (container) {
        container.replaceChildren();
        for (const item of bundle.items || []) {
          container.appendChild(renderDecryptedItem(item));
        }
      }

      el("decryptedSection")?.classList.remove("hidden");
      el("decryptedSection")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      showToast("本地零知识解密成功");
    } catch (e) {
      showErr(e?.message || "解密失败");
    } finally {
      btn.disabled = false;
      btn.textContent = "零知识解密查看";
    }
  });

  loadShareMeta();
})();
