const $ = (id) => document.getElementById(id);

let currentTabUrl = "";
let totpTimer = null;
let lastGenerated = "";

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 2500);
}

function sendMsg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      if (!resp || !resp.ok) {
        reject(new Error(resp?.error || "操作失败"));
        return;
      }
      resolve(resp);
    });
  });
}

async function rpc(cmd, args = {}) {
  const res = await sendMsg({ type: "VE_RPC", cmd, args });
  return res.data;
}

async function copySensitiveText(text, label) {
  await navigator.clipboard.writeText(text);
  showToast(`${label}已复制`);
}

function showView(name) {
  for (const id of ["hostErrorView", "unlockView", "mainView"]) {
    $(id).classList.toggle("hidden", id !== name);
  }
  $("lockBtn").classList.toggle("hidden", name !== "mainView");
}

async function bootstrap() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTabUrl = tab?.url || "";
  } catch {
    currentTabUrl = "";
  }

  try {
    const st = await rpc("status");
    if (!st.initialized) {
      $("statusPill").textContent = "未初始化";
      $("statusPill").className = "pill pill-soft";
      showView("hostErrorView");
      $("hostErrorText").textContent = "本地保险库尚未初始化，请先在 Mac / 手机 KuroPass App 中创建账户。";
      return;
    }

    if (!st.unlocked) {
      $("statusPill").textContent = "已锁定";
      $("statusPill").className = "pill pill-soft";
      $("unlockSub").textContent = `${st.email || "本地保险库"} · 共享同一零明文库`;
      $("dbCaption").textContent = "端到端零知识加密 · 仅通过本机 Native Messaging 通信";
      $("unlockErr").classList.add("hidden");
      showView("unlockView");
      $("masterPwInput").focus();
      return;
    }

    $("statusPill").textContent = "已解锁";
    $("statusPill").className = "pill pill-ok";
    showView("mainView");
    await Promise.all([loadPendingSave(), refreshSiteTab(), refreshTotpTab()]);
  } catch (e) {
    $("statusPill").textContent = "未连接";
    $("statusPill").className = "pill pill-soft";
    $("hostErrorText").textContent = e.message || String(e);
    showView("hostErrorView");
  }
}

async function doUnlock() {
  const pw = $("masterPwInput").value;
  $("unlockErr").classList.add("hidden");
  if (!pw) {
    $("unlockErr").textContent = "请输入主密码";
    $("unlockErr").classList.remove("hidden");
    return;
  }
  $("unlockBtn").disabled = true;
  $("unlockBtn").textContent = "派生解锁中...";
  try {
    await rpc("unlock", {
      master_password: pw,
    });
    $("masterPwInput").value = "";
    await bootstrap();
  } catch (e) {
    $("unlockErr").textContent = e.message || "解锁失败";
    $("unlockErr").classList.remove("hidden");
  } finally {
    $("unlockBtn").disabled = false;
    $("unlockBtn").textContent = "解锁保险库";
  }
}

async function loadPendingSave() {
  try {
    const res = await sendMsg({ type: "VE_GET_PENDING_SAVE" });
    const p = res.pending;
    if (!p) {
      $("pendingSaveCard").classList.add("hidden");
      return;
    }
    $("pendingSub").textContent = `${p.username || "当前账号"} · ${p.url}`;
    $("pendingSaveCard").classList.remove("hidden");
    $("savePendingBtn").onclick = async () => {
      await rpc("save_login", {
        title: p.title,
        url: p.url,
        username: p.username,
        password: p.password,
      });
      await sendMsg({ type: "VE_DISMISS_PENDING_SAVE" });
      $("pendingSaveCard").classList.add("hidden");
      showToast("已加密保存到 KuroPass");
      await refreshSiteTab();
    };
    $("dismissPendingBtn").onclick = async () => {
      await sendMsg({ type: "VE_DISMISS_PENDING_SAVE" });
      $("pendingSaveCard").classList.add("hidden");
    };
  } catch {
    $("pendingSaveCard").classList.add("hidden");
  }
}

function createLoginEntryNode(item, isMatched) {
  const div = document.createElement("div");
  div.className = "entry";

  const top = document.createElement("div");
  top.className = "entry-top";
  const left = document.createElement("div");
  left.style.minWidth = "0";
  const t = document.createElement("div");
  t.className = "entry-title";
  t.textContent = item.title || "未命名";
  const sub = document.createElement("div");
  sub.className = "entry-sub";
  sub.textContent = item.username || "无用户名";
  left.append(t, sub);
  top.appendChild(left);

  if (item.totp_code) {
    const b = document.createElement("span");
    b.className = "pill pill-soft";
    b.style.fontFamily = "ui-monospace, monospace";
    b.textContent = `${item.totp_code} · ${item.totp_remaining}s`;
    top.appendChild(b);
  }
  div.appendChild(top);

  const actions = document.createElement("div");
  actions.className = "entry-actions";

  if (isMatched || currentTabUrl.startsWith("http")) {
    const fillBtn = document.createElement("button");
    fillBtn.className = "btn btn-primary btn-sm";
    fillBtn.textContent = "自动填充";
    fillBtn.onclick = async () => {
      await sendMsg({ type: "VE_FILL_ACTIVE_ITEM", itemId: item.item_id });
      showToast(`已填充 ${item.title}`);
    };
    actions.appendChild(fillBtn);
  }

  const copyUser = document.createElement("button");
  copyUser.className = "btn btn-outline btn-sm";
  copyUser.textContent = "复制账号";
  copyUser.onclick = async () => {
    const res = await rpc("get_item_secret", { item_id: item.item_id, field: "username" });
    await copySensitiveText(res.value || "", "账号");
  };
  actions.appendChild(copyUser);

  const copyPw = document.createElement("button");
  copyPw.className = "btn btn-outline btn-sm";
  copyPw.textContent = "复制密码";
  copyPw.onclick = async () => {
    const res = await rpc("get_item_secret", { item_id: item.item_id, field: "password" });
    await copySensitiveText(res.value || "", "密码");
  };
  actions.appendChild(copyPw);

  if (item.has_totp) {
    const copyTotp = document.createElement("button");
    copyTotp.className = "btn btn-outline btn-sm";
    copyTotp.textContent = "复制 2FA";
    copyTotp.onclick = async () => {
      const res = await rpc("get_item_secret", { item_id: item.item_id, field: "totp" });
      await copySensitiveText(res.value || "", "2FA 验证码");
    };
    actions.appendChild(copyTotp);
  }

  div.appendChild(actions);
  return div;
}

async function refreshSiteTab() {
  const q = $("siteSearchInput").value.trim().toLowerCase();
  const matchesList = $("matchesList");
  const allList = $("allLoginsList");
  matchesList.innerHTML = "";
  allList.innerHTML = "";

  let matchedIds = new Set();
  if (currentTabUrl.startsWith("http")) {
    const mData = await rpc("match_url", { url: currentTabUrl });
    const matches = (mData.matches || []).filter(
      (it) => !q || (it.title || "").toLowerCase().includes(q) || (it.username || "").toLowerCase().includes(q)
    );
    $("matchLabel").textContent = `当前网站匹配 (${matches.length})`;
    if (matches.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "当前站点暂无直接匹配的登录项";
      matchesList.appendChild(empty);
    } else {
      for (const m of matches) {
        matchedIds.add(m.item_id);
        matchesList.appendChild(createLoginEntryNode(m, true));
      }
    }
  } else {
    $("matchLabel").textContent = "当前页面不可注入";
  }

  const allData = await rpc("list_items", { kind: "login", query: q || undefined });
  const others = (allData.items || []).filter((it) => !matchedIds.has(it.item_id));
  $("otherLabel").classList.toggle("hidden", others.length === 0);
  for (const it of others.slice(0, 30)) {
    allList.appendChild(createLoginEntryNode(it, false));
  }
}

function formatCode(code) {
  const s = String(code || "");
  if (s.length === 6) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length === 8) return `${s.slice(0, 4)} ${s.slice(4)}`;
  return s;
}

function buildRingSvg(remaining, period) {
  const pct = Math.max(0, Math.min(1, remaining / Math.max(1, period)));
  const r = 13;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - pct);
  const stroke = remaining <= 5 ? "var(--warn-fg)" : "var(--cobalt)";
  return `
    <svg class="ring" viewBox="0 0 34 34">
      <circle cx="17" cy="17" r="${r}" fill="none" stroke="var(--border)" stroke-width="3" />
      <circle cx="17" cy="17" r="${r}" fill="none" stroke="${stroke}" stroke-width="3"
        stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"
        transform="rotate(-90 17 17)" />
      <text x="17" y="21" text-anchor="middle" font-size="10.5" font-weight="700" fill="${stroke}">${remaining}</text>
    </svg>
  `;
}

async function refreshTotpTab() {
  if ($("mainView").classList.contains("hidden")) return;
  const q = $("totpSearchInput").value.trim().toLowerCase();
  const data = await rpc("list_totp");
  const list = (data.items || []).filter(
    (it) =>
      !q ||
      (it.title || "").toLowerCase().includes(q) ||
      (it.username || "").toLowerCase().includes(q) ||
      (it.issuer || "").toLowerCase().includes(q)
  );
  const box = $("totpList");
  box.innerHTML = "";
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "暂无 2FA 验证器，可点击「+ 添加」粘贴 otpauth:// 链接";
    box.appendChild(empty);
    return;
  }
  for (const it of list) {
    const card = document.createElement("div");
    card.className = "entry";
    const row = document.createElement("div");
    row.className = "totp-row";
    row.innerHTML = buildRingSvg(it.remaining_sec, it.period);

    const mid = document.createElement("div");
    mid.style.flex = "1";
    mid.style.minWidth = "0";
    mid.innerHTML = `<div class="entry-title"></div><div class="entry-sub"></div>`;
    mid.querySelector(".entry-title").textContent = it.title;
    mid.querySelector(".entry-sub").textContent = it.account || it.username || it.algorithm;
    row.appendChild(mid);

    const codeSpan = document.createElement("span");
    codeSpan.className = "totp-code";
    codeSpan.textContent = formatCode(it.code);
    codeSpan.title = "点击复制验证码";
    codeSpan.onclick = () => copySensitiveText(it.code, `${it.title} 2FA`);
    row.appendChild(codeSpan);
    card.appendChild(row);

    const acts = document.createElement("div");
    acts.className = "entry-actions";
    const fillOtpBtn = document.createElement("button");
    fillOtpBtn.className = "btn btn-outline btn-sm";
    fillOtpBtn.textContent = "填入网页";
    fillOtpBtn.onclick = async () => {
      await sendMsg({ type: "VE_FILL_ACTIVE_OTP", code: it.code });
      showToast(`已填入 ${it.title} 验证码`);
    };
    const copyOtpBtn = document.createElement("button");
    copyOtpBtn.className = "btn btn-outline btn-sm";
    copyOtpBtn.textContent = "复制";
    copyOtpBtn.onclick = () => copySensitiveText(it.code, `${it.title} 2FA`);
    acts.append(fillOtpBtn, copyOtpBtn);
    card.appendChild(acts);
    box.appendChild(card);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("retryConnectBtn").onclick = bootstrap;
  $("unlockBtn").onclick = doUnlock;
  $("masterPwInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") doUnlock();
  });
  $("lockBtn").onclick = async () => {
    await rpc("lock");
    if (totpTimer) {
      clearInterval(totpTimer);
      totpTimer = null;
    }
    await bootstrap();
  };

  for (const tabBtn of document.querySelectorAll(".tab")) {
    tabBtn.onclick = () => {
      for (const b of document.querySelectorAll(".tab")) b.classList.remove("active");
      tabBtn.classList.add("active");
      const name = tabBtn.dataset.tab;
      for (const sec of document.querySelectorAll(".tab-body")) {
        sec.classList.toggle("hidden", sec.id !== `tab-${name}`);
      }
      if (name === "totp") refreshTotpTab();
    };
  }

  $("siteSearchInput").addEventListener("input", () => refreshSiteTab());
  $("totpSearchInput").addEventListener("input", () => refreshTotpTab());

  $("quickAddLoginBtn").onclick = () => {
    $("quickAddForm").classList.toggle("hidden");
    try {
      const u = new URL(currentTabUrl);
      if (!$("newTitle").value) $("newTitle").value = u.host;
    } catch {}
  };
  $("cancelNewLoginBtn").onclick = () => $("quickAddForm").classList.add("hidden");
  $("saveNewLoginBtn").onclick = async () => {
    await rpc("save_login", {
      title: $("newTitle").value.trim(),
      url: currentTabUrl,
      username: $("newUser").value.trim(),
      password: $("newPass").value,
      totp_uri: $("newTotp").value.trim() || undefined,
    });
    $("newTitle").value = "";
    $("newUser").value = "";
    $("newPass").value = "";
    $("newTotp").value = "";
    $("quickAddForm").classList.add("hidden");
    showToast("已加密保存并同步");
    await Promise.all([refreshSiteTab(), refreshTotpTab()]);
  };

  $("toggleAddTotpBtn").onclick = () => $("addTotpForm").classList.toggle("hidden");
  $("cancelTotpBtn").onclick = () => $("addTotpForm").classList.add("hidden");
  $("saveTotpBtn").onclick = async () => {
    const uri = $("addTotpUri").value.trim();
    if (!uri) {
      showToast("请粘贴 otpauth:// 链接或 Base32 密钥");
      return;
    }
    try {
      const res = await rpc("add_totp", {
        uri,
        title: $("addTotpTitle").value.trim() || undefined,
      });
      $("addTotpUri").value = "";
      $("addTotpTitle").value = "";
      $("addTotpForm").classList.add("hidden");
      showToast(`已导入 ${res.added_count} 条 2FA`);
      await refreshTotpTab();
    } catch (e) {
      showToast(e.message || "2FA 添加失败");
    }
  };

  $("genLenSlider").addEventListener("input", () => {
    $("genLenLabel").textContent = `${$("genLenSlider").value} 位`;
  });
  $("genRunBtn").onclick = async () => {
    let domain = "chrome";
    try {
      domain = new URL(currentTabUrl).host || "chrome";
    } catch {}
    const res = await rpc("generate_password", {
      length: Number($("genLenSlider").value),
      symbols: $("genSymbols").checked,
      domain,
    });
    lastGenerated = res.password;
    $("genOutput").textContent = lastGenerated;
  };
  $("genCopyBtn").onclick = async () => {
    if (!lastGenerated) return;
    await copySensitiveText(lastGenerated, "随机密码");
  };
  $("genFillBtn").onclick = async () => {
    if (!lastGenerated) return;
    await sendMsg({ type: "VE_FILL_ACTIVE_PASSWORD", password: lastGenerated });
    showToast("已填入网页密码框");
  };

  totpTimer = setInterval(() => {
    if (!$("tab-totp").classList.contains("hidden") && !$("mainView").classList.contains("hidden")) {
      refreshTotpTab().catch(() => {});
    }
  }, 1000);

  bootstrap();
});
