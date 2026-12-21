(() => {
  if (window.__veylContentInjected) return;
  window.__veylContentInjected = true;

  const nativeValueSetter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype,
    "value"
  )?.set;

  function setInputValue(input, val) {
    if (!input || val == null) return false;
    input.focus({ preventScroll: true });
    if (nativeValueSetter) {
      nativeValueSetter.call(input, val);
    } else {
      input.value = val;
    }
    input.dispatchEvent(new Event("input", { bubbles: true, cancelable: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, cancelable: true }));
    return true;
  }

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 20 && r.height > 14;
  }

  function fieldHints(el) {
    return [
      el.type,
      el.name,
      el.id,
      el.autocomplete,
      el.placeholder,
      el.getAttribute("aria-label"),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
  }

  function detectFields() {
    const inputs = Array.from(document.querySelectorAll("input")).filter(isVisible);
    const passwords = inputs.filter((el) => el.type === "password");
    const usernames = inputs.filter((el) => {
      if (el.type === "password" || el.type === "hidden" || el.type === "checkbox" || el.type === "radio") {
        return false;
      }
      if (el.type === "email" || el.autocomplete === "username" || el.autocomplete === "email") {
        return true;
      }
      if (el.type === "text" || el.type === "tel") {
        const h = fieldHints(el);
        return /(user|email|mail|account|login|phone|mobile|手机|邮箱|账号|用户名)/.test(h);
      }
      return false;
    });

    const singleOtps = inputs.filter((el) => {
      if (el.type === "password") return false;
      if (el.autocomplete === "one-time-code") return true;
      const h = fieldHints(el);
      if (el.maxLength === 1) return false;
      return /(otp|totp|2fa|mfa|passcode|auth.?code|verify.?code|验证码|动态码|口令)/.test(h);
    });

    const splitOtpGroups = [];
    const oneChar = inputs.filter(
      (el) => el.maxLength === 1 && (el.type === "text" || el.type === "tel" || el.type === "number")
    );
    if (oneChar.length >= 6) {
      splitOtpGroups.push(oneChar.slice(0, 8));
    }

    return { passwords, usernames, singleOtps, splitOtpGroups };
  }

  function pickBestUsernameFor(pwEl, usernames) {
    if (!pwEl && usernames.length > 0) return usernames[0];
    const form = pwEl?.form;
    if (form) {
      const inForm = usernames.find((u) => u.form === form);
      if (inForm) return inForm;
    }
    const allInputs = Array.from(document.querySelectorAll("input"));
    const pwIdx = pwEl ? allInputs.indexOf(pwEl) : -1;
    let best = null;
    for (const u of usernames) {
      const idx = allInputs.indexOf(u);
      if (pwIdx < 0 || idx < pwIdx) best = u;
    }
    return best || usernames[0] || null;
  }

  function fillCredentials(payload) {
    const { passwords, usernames, singleOtps, splitOtpGroups } = detectFields();
    let userFilled = false;
    let passFilled = false;
    let otpFilled = false;

    const targetPw = passwords[0] || null;
    const targetUser = pickBestUsernameFor(targetPw, usernames);

    if (targetUser && payload.username) {
      userFilled = setInputValue(targetUser, payload.username);
    }
    if (targetPw && payload.password) {
      passFilled = setInputValue(targetPw, payload.password);
    }
    if (payload.totp_code) {
      otpFilled = fillOtpCode(payload.totp_code, singleOtps, splitOtpGroups);
    }
    return { userFilled, passFilled, otpFilled };
  }

  function fillOtpCode(code, singleOtps, splitOtpGroups) {
    const clean = String(code || "").replace(/\s+/g, "");
    if (!clean) return false;
    if (singleOtps && singleOtps.length > 0) {
      return setInputValue(singleOtps[0], clean);
    }
    if (splitOtpGroups && splitOtpGroups.length > 0) {
      const boxes = splitOtpGroups[0];
      for (let i = 0; i < Math.min(boxes.length, clean.length); i++) {
        setInputValue(boxes[i], clean[i]);
      }
      return true;
    }
    const active = document.activeElement;
    if (active && active.tagName === "INPUT" && isVisible(active)) {
      return setInputValue(active, clean);
    }
    return false;
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "VE_FILL_CREDS") {
      sendResponse(fillCredentials(msg.payload || {}));
      return false;
    }
    if (msg?.type === "VE_FILL_OTP") {
      const { singleOtps, splitOtpGroups } = detectFields();
      sendResponse({ otpFilled: fillOtpCode(msg.code, singleOtps, splitOtpGroups) });
      return false;
    }
    if (msg?.type === "VE_FILL_PASSWORD_ONLY") {
      const { passwords } = detectFields();
      let filled = false;
      for (const pw of passwords) {
        if (setInputValue(pw, msg.password)) filled = true;
      }
      sendResponse({ passwordFilled: filled });
      return false;
    }
    return false;
  });

  // ---- Shadow DOM UI (Inline Badge Popover & Save Login Prompt) ----
  const attachedInputs = new WeakSet();
  let activePopoverHost = null;
  let saveBannerHost = null;

  function closePopover() {
    if (activePopoverHost) {
      activePopoverHost.remove();
      activePopoverHost = null;
    }
  }

  function positionButton(input, host) {
    const r = input.getBoundingClientRect();
    if (r.width < 20 || r.height < 14) {
      host.style.display = "none";
      return;
    }
    host.style.display = "block";
    host.style.position = "fixed";
    host.style.top = `${Math.round(r.top + (r.height - 22) / 2)}px`;
    host.style.left = `${Math.round(r.right - 28)}px`;
    host.style.zIndex = "2147483645";
  }

  function attachInlineShield(input) {
    if (attachedInputs.has(input)) return;
    attachedInputs.add(input);

    const host = document.createElement("div");
    host.setAttribute("data-veyl-inline", "1");
    const shadow = host.attachShadow({ mode: "closed" });
    const btn = document.createElement("button");
    btn.type = "button";
    btn.title = "用 KuroPass 填充凭证或 2FA";
    btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#1D4ED8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`;
    Object.assign(btn.style, {
      width: "22px",
      height: "22px",
      padding: "0",
      borderRadius: "6px",
      border: "1px solid #D0D5DD",
      background: "#FFFFFF",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      cursor: "pointer",
      boxShadow: "0 1px 3px rgba(16,24,40,0.12)",
    });
    shadow.appendChild(btn);
    document.documentElement.appendChild(host);
    positionButton(input, host);

    const syncPos = () => positionButton(input, host);
    window.addEventListener("scroll", syncPos, { passive: true });
    window.addEventListener("resize", syncPos, { passive: true });

    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      openInlinePopover(input);
    });
  }

  async function openInlinePopover(anchorInput) {
    closePopover();
    const r = anchorInput.getBoundingClientRect();
    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.top = `${Math.round(r.bottom + 6)}px`;
    host.style.left = `${Math.max(8, Math.round(Math.min(r.left, window.innerWidth - 310)))}px`;
    host.style.zIndex = "2147483647";
    const shadow = host.attachShadow({ mode: "closed" });

    shadow.innerHTML = `
      <style>
        .card { width: 296px; background: #fff; color: #101828; border: 1px solid #E4E7EC; border-radius: 12px; box-shadow: 0 12px 32px rgba(16,24,40,.16); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; padding: 10px; }
        .hdr { display: flex; justify-content: space-between; align-items: center; padding-bottom: 8px; border-bottom: 1px solid #E4E7EC; font-size: 12.5px; font-weight: 700; }
        .muted { color: #667085; font-size: 12px; padding: 10px 2px; }
        .item { width: 100%; text-align: left; background: #F9FAFB; border: 1px solid #E4E7EC; border-radius: 8px; padding: 8px 10px; margin-top: 8px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; }
        .item:hover { background: #EFF4FF; border-color: #1D4ED8; }
        .t { font-size: 13px; font-weight: 600; color: #101828; }
        .u { font-size: 11.5px; color: #667085; }
        .badge { font-size: 11px; font-family: monospace; background: #EFF4FF; color: #1D4ED8; padding: 2px 6px; border-radius: 6px; font-weight: 700; }
      </style>
      <div class="card">
        <div class="hdr"><span>KuroPass 零明文自动填充</span><span style="color:#667085;cursor:pointer" id="x">✕</span></div>
        <div id="body" class="muted">正在匹配当前站点...</div>
      </div>
    `;
    document.documentElement.appendChild(host);
    activePopoverHost = host;
    shadow.getElementById("x").addEventListener("click", closePopover);

    const body = shadow.getElementById("body");
    try {
      const resp = await chrome.runtime.sendMessage({
        type: "VE_INLINE_MATCH",
        url: window.location.href,
      });
      if (!resp?.ok) {
        body.textContent = resp?.error || "连接 KuroPass 失败";
        return;
      }
      if (!resp.unlocked) {
        body.textContent = "保险库已锁定，请点击浏览器右上角 KuroPass 图标输入主密码解锁。";
        return;
      }
      const matches = resp.matches || [];
      if (matches.length === 0) {
        body.textContent = "当前域名暂无保存的账号，可点右上角 KuroPass 搜索全部条目。";
        return;
      }
      body.className = "";
      body.textContent = "";
      for (const m of matches) {
        const row = document.createElement("button");
        row.className = "item";
        row.innerHTML = `<div><div class="t"></div><div class="u"></div></div>${
          m.totp_code ? `<span class="badge">${m.totp_code}</span>` : ""
        }`;
        row.querySelector(".t").textContent = m.title;
        row.querySelector(".u").textContent = m.username || "无用户名";
        row.addEventListener("click", async () => {
          const res = await chrome.runtime.sendMessage({
            type: "VE_INLINE_FILL",
            itemId: m.item_id,
          });
          if (res?.ok && res.payload) {
            fillCredentials(res.payload);
          }
          closePopover();
        });
        body.appendChild(row);
      }
    } catch (err) {
      body.textContent = err?.message || "读取失败";
    }
  }

  document.addEventListener("click", (e) => {
    if (activePopoverHost && !activePopoverHost.contains(e.target)) {
      closePopover();
    }
  });

  function showSavePrompt(info) {
    if (saveBannerHost) saveBannerHost.remove();
    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.top = "14px";
    host.style.right = "14px";
    host.style.zIndex = "2147483647";
    const shadow = host.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .bar { width: 320px; background: #fff; color: #101828; border: 1px solid #E4E7EC; border-radius: 14px; padding: 14px; box-shadow: 0 14px 36px rgba(16,24,40,.18); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
        .title { font-weight: 700; font-size: 13.5px; margin-bottom: 4px; }
        .sub { font-size: 12px; color: #667085; margin-bottom: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .actions { display: flex; gap: 8px; }
        button { flex: 1; padding: 8px 10px; border-radius: 9px; font-size: 12.5px; font-weight: 600; cursor: pointer; }
        .sec { background: #fff; border: 1px solid #D0D5DD; color: #344054; }
        .pri { background: #1D4ED8; border: 1px solid #1D4ED8; color: #fff; }
      </style>
      <div class="bar">
        <div class="title">保存此登录凭证到 KuroPass？</div>
        <div class="sub"></div>
        <div class="actions">
          <button class="sec" id="dismiss">暂不保存</button>
          <button class="pri" id="save">加密保存</button>
        </div>
      </div>
    `;
    shadow.querySelector(".sub").textContent = `${info.username || "当前账号"} · ${window.location.host}`;
    shadow.getElementById("dismiss").addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "VE_DISMISS_PENDING_SAVE" }).catch(() => {});
      host.remove();
    });
    shadow.getElementById("save").addEventListener("click", async () => {
      const btn = shadow.getElementById("save");
      btn.textContent = "保存中...";
      btn.disabled = true;
      await chrome.runtime.sendMessage({
        type: "VE_RPC",
        cmd: "save_login",
        args: {
          title: info.title || window.location.host,
          url: info.url,
          username: info.username,
          password: info.password,
        },
      });
      await chrome.runtime.sendMessage({ type: "VE_DISMISS_PENDING_SAVE" }).catch(() => {});
      host.remove();
    });
    document.documentElement.appendChild(host);
    saveBannerHost = host;
  }

  let lastCapturedSig = "";
  async function captureCredentialsFromPage(pwEl) {
    if (!pwEl || !pwEl.value) return;
    const { usernames } = detectFields();
    const userEl = pickBestUsernameFor(pwEl, usernames);
    const info = {
      url: window.location.href,
      title: window.location.host,
      username: userEl?.value?.trim() || "",
      password: pwEl.value,
    };
    const sig = `${info.url}|${info.username}|${info.password.length}`;
    if (sig === lastCapturedSig) return;
    lastCapturedSig = sig;
    try {
      const res = await chrome.runtime.sendMessage({ type: "VE_CAPTURE_SUBMIT", ...info });
      if (res?.ok && res.suggestBanner) {
        showSavePrompt(info);
      }
    } catch {}
  }

  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const pw = form.querySelector('input[type="password"]');
    if (pw) captureCredentialsFromPage(pw);
  }, true);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "password") {
      captureCredentialsFromPage(e.target);
    }
  }, true);

  function scanAndDecorate() {
    const { passwords, singleOtps } = detectFields();
    for (const pw of passwords) attachInlineShield(pw);
    for (const otp of singleOtps) attachInlineShield(otp);
  }

  scanAndDecorate();
  let scanTimer = null;
  const observer = new MutationObserver(() => {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(scanAndDecorate, 350);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
})();
