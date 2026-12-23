(() => {
  const KC = window.KuroCrypto;
  const el = (id) => document.getElementById(id);

  const toastEl = el("toast");
  const menuToggleBtn = el("menuToggleBtn");
  const mobileDrawer = el("mobileDrawer");
  if (menuToggleBtn && mobileDrawer) {
    menuToggleBtn.addEventListener("click", () => {
      const open = mobileDrawer.classList.toggle("hidden") === false;
      menuToggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    mobileDrawer.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        mobileDrawer.classList.add("hidden");
        menuToggleBtn.setAttribute("aria-expanded", "false");
      });
    });
  }

  let toastTimer = null;
  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 2600);
  }

  function showMsg(node, text) {
    if (!node) return;
    if (!text) {
      node.textContent = "";
      node.classList.add("hidden");
    } else {
      node.textContent = text;
      node.classList.remove("hidden");
    }
  }

  // Relay URL setup
  const relayInput = el("relayUrlInput");
  if (relayInput) {
    if (window.location.protocol === "http:" || window.location.protocol === "https:") {
      relayInput.value = window.location.origin;
    } else {
      relayInput.value = "https://sync.kuropass.com";
    }
  }

  function getRelayBase() {
    return (relayInput?.value || "https://sync.kuropass.com")
      .trim()
      .replace(/\/+$/, "");
  }

  let relayHealth = {
    online: false,
    emailVerificationRequired: true,
    supportsAccountReset: false,
    cloudEdition: false,
    founderSeatsRemaining: null,
    checkoutProviders: [],
  };

  async function probeRelay() {
    const dot = el("relayDot");
    const pillText = el("relayPillText");
    const capStatus = el("capStatusPill");
    const capOtp = el("capOtpPill");
    const capReset = el("capResetPill");
    const capCloud = el("capCloudPill");
    const regOtpSection = el("regOtpSection");
    const regNoOtpNotice = el("regNoOtpNotice");

    try {
      const resp = await fetch(`${getRelayBase()}/_veyl/sync/health`, {
        cache: "no-store",
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      relayHealth = {
        online: Boolean(data?.ok),
        emailVerificationRequired: Boolean(data?.email_verification_required),
        supportsAccountReset: Boolean(data?.supports_account_reset),
        cloudEdition: Boolean(data?.cloud_edition),
        founderSeatsRemaining:
          typeof data?.founder_seats_remaining === "number" ? data.founder_seats_remaining : null,
        checkoutProviders: [],
      };

      if (dot) dot.className = "dot dot-ok";
      if (pillText) pillText.textContent = "同步节点在线";
      if (capStatus) {
        capStatus.textContent = `节点在线 (${data.service || "kuropass-relay"})`;
        capStatus.classList.remove("warn");
        capStatus.classList.add("ok");
      }
      if (capOtp) {
        capOtp.textContent = relayHealth.emailVerificationRequired
          ? "邮箱验证码注册已开启"
          : "免邮箱验证码直连模式";
        capOtp.classList.remove("hidden");
      }
      if (capReset) {
        capReset.textContent = relayHealth.supportsAccountReset
          ? "支持密码轮换与邮箱重置"
          : "支持密码轮换（未开启邮件重置）";
        capReset.classList.remove("hidden");
      }
      if (capCloud) {
        if (relayHealth.cloudEdition) {
          const seatsText =
            relayHealth.founderSeatsRemaining !== null
              ? `创始余 ${relayHealth.founderSeatsRemaining}/500 席`
              : "托管计费已启用";
          capCloud.textContent = `云端商业节点 (${seatsText})`;
        } else {
          capCloud.textContent = "开源自建模式（无设备/容量限制）";
        }
        capCloud.classList.remove("hidden");
      }
      if (regOtpSection && regNoOtpNotice) {
        const reqOtp = relayHealth.emailVerificationRequired;
        regOtpSection.classList.toggle("hidden", !reqOtp);
        regNoOtpNotice.classList.toggle("hidden", reqOtp);
      }
      if (relayHealth.cloudEdition) {
        try {
          const fsResp = await fetch(`${getRelayBase()}/_cloud/v1/billing/founder-status`, {
            cache: "no-store",
          });
          if (fsResp.ok) {
            const fsData = await fsResp.json();
            if (Array.isArray(fsData?.checkout_providers)) {
              relayHealth.checkoutProviders = fsData.checkout_providers;
            }
          }
        } catch {}
      }
      updateCheckoutAvailabilityHint();
    } catch {
      if (dot) dot.className = "dot dot-warn";
      if (pillText) pillText.textContent = "中继离线";
      if (capStatus) {
        capStatus.textContent = "无法连接当前同步节点";
        capStatus.classList.remove("ok");
        capStatus.classList.add("warn");
      }
      if (capOtp) capOtp.classList.add("hidden");
      if (capReset) capReset.classList.add("hidden");
      if (capCloud) capCloud.classList.add("hidden");
      updateCheckoutAvailabilityHint();
    }
  }

  el("probeRelayBtn")?.addEventListener("click", probeRelay);

  // Tab switching
  const tabs = [
    { btn: el("tabRegister"), panel: el("panelRegister"), name: "register" },
    { btn: el("tabRotate"), panel: el("panelRotate"), name: "rotate" },
    { btn: el("tabReset"), panel: el("panelReset"), name: "reset" },
    { btn: el("tabBilling"), panel: el("panelBilling"), name: "billing" },
  ];

  function activateTab(name) {
    for (const t of tabs) {
      const active = t.name === name;
      t.btn?.classList.toggle("active", active);
      t.btn?.setAttribute("aria-selected", active ? "true" : "false");
      t.panel?.classList.toggle("hidden", !active);
    }
  }

  function resolveTabFromUrl() {
    const hash = window.location.hash.replace(/^#/, "").trim().toLowerCase();
    const param = new URLSearchParams(window.location.search).get("tab")?.trim().toLowerCase() || "";
    const target = tabs.find((t) => t.name === hash || t.name === param);
    if (target) activateTab(target.name);
  }

  for (const t of tabs) {
    t.btn?.addEventListener("click", () => activateTab(t.name));
  }
  window.addEventListener("hashchange", resolveTabFromUrl);
  resolveTabFromUrl();

  // 6-box OTP helper
  function wireOtpGroup(prefix) {
    const boxes = Array.from({ length: 6 }, (_, i) => el(`${prefix}Otp${i}`));
    const getCode = () => boxes.map((b) => (b?.value || "").trim()).join("");
    const setCode = (digits) => {
      const clean = String(digits || "").replace(/\D/g, "").slice(0, 6);
      boxes.forEach((b, idx) => {
        if (b) b.value = clean[idx] || "";
      });
    };

    boxes.forEach((box, idx) => {
      if (!box) return;
      box.addEventListener("input", () => {
        const digits = box.value.replace(/\D/g, "");
        if (digits.length > 1) {
          setCode(digits);
          const next = boxes[Math.min(5, digits.length - 1)];
          next?.focus();
          return;
        }
        box.value = digits;
        if (digits && idx < 5) {
          boxes[idx + 1]?.focus();
        }
      });
      box.addEventListener("keydown", (ev) => {
        if (ev.key === "Backspace" && !box.value && idx > 0) {
          boxes[idx - 1]?.focus();
        }
      });
      box.addEventListener("paste", (ev) => {
        const text = ev.clipboardData?.getData("text") || "";
        const digits = text.replace(/\D/g, "");
        if (digits) {
          ev.preventDefault();
          setCode(digits);
          boxes[Math.min(5, digits.length - 1)]?.focus();
        }
      });
    });

    return { boxes, getCode, setCode };
  }

  const regOtp = wireOtpGroup("reg");
  const rstOtp = wireOtpGroup("rst");

  // Cooldown button helper
  function startCooldown(btn, defaultLabel, sec) {
    if (!btn) return;
    let rem = sec;
    btn.disabled = true;
    btn.textContent = `${rem}s 后重发`;
    const timer = setInterval(() => {
      rem -= 1;
      if (rem <= 0) {
        clearInterval(timer);
        btn.disabled = false;
        btn.textContent = defaultLabel;
      } else {
        btn.textContent = `${rem}s 后重发`;
      }
    }, 1000);
  }

  // Strength meter updater
  function updateStrength(pwInput, emailInput, boxId, labelId, crackId, hintId) {
    const pw = pwInput?.value || "";
    const email = emailInput?.value || "";
    const box = el(boxId);
    if (!box) return null;
    if (!pw) {
      box.classList.add("hidden");
      return null;
    }
    const info = KC.evaluatePasswordStrength(pw, email);
    box.classList.remove("hidden");
    box.setAttribute("data-score", String(info.score));
    el(labelId).textContent = `密码强度：${info.label} (${info.score}/4 · ${info.charCount} 位)`;
    el(crackId).textContent = `离线破解耗时：${info.crackTimeDisplay}`;
    const hint = el(hintId);
    if (!info.meetsMasterPolicy) {
      hint.textContent = "主密码至少需要 8 位字符且强度达到「一般」及以上（建议混合随机词组与符号）";
      hint.classList.add("is-weak");
      hint.classList.remove("is-ok");
    } else {
      hint.textContent = info.warning || info.suggestions?.[0] || "已达到主密码安全策略要求";
      hint.classList.remove("is-weak");
      hint.classList.add("is-ok");
    }
    return info;
  }

  // Wire password toggle + generator
  function wirePasswordTools({ pwId, confirmId, toggleId, genId, emailId, meter }) {
    const pwEl = el(pwId);
    const confirmEl = el(confirmId);
    const toggleBtn = el(toggleId);
    const genBtn = el(genId);
    const emailEl = el(emailId);

    const refresh = () => updateStrength(pwEl, emailEl, ...meter);
    pwEl?.addEventListener("input", refresh);
    emailEl?.addEventListener("input", refresh);

    toggleBtn?.addEventListener("click", () => {
      const nextType = pwEl.type === "password" ? "text" : "password";
      pwEl.type = nextType;
      if (confirmEl) confirmEl.type = nextType;
      toggleBtn.textContent = nextType === "text" ? "隐藏" : "显示";
    });

    genBtn?.addEventListener("click", () => {
      const strong = KC.generateStrongPassword(20, true);
      pwEl.value = strong;
      pwEl.type = "text";
      if (confirmEl) {
        confirmEl.value = strong;
        confirmEl.type = "text";
      }
      if (toggleBtn) toggleBtn.textContent = "隐藏";
      refresh();
      showToast("已生成 20 位高熵随机主密码");
    });
  }

  wirePasswordTools({
    pwId: "regPassword",
    confirmId: "regConfirm",
    toggleId: "regTogglePwBtn",
    genId: "regGenPwBtn",
    emailId: "regEmail",
    meter: ["regStrengthBox", "regStrengthLabel", "regCrackTime", "regStrengthHint"],
  });

  wirePasswordTools({
    pwId: "rotNewPassword",
    confirmId: "rotConfirm",
    toggleId: "rotTogglePwBtn",
    genId: "rotGenPwBtn",
    emailId: "rotEmail",
    meter: ["rotStrengthBox", "rotStrengthLabel", "rotCrackTime", "rotStrengthHint"],
  });

  async function authenticateCredentials({ email, masterPassword }) {
    const pre = await apiJson(`${getRelayBase()}/_veyl/sync/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });

    const saltB64 = pre.account_salt_b64;
    const bin = atob(saltB64.trim());
    const saltBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) saltBytes[i] = bin.charCodeAt(i);
    const kdfParams = JSON.parse(pre.kdf_params_json);

    const derived = await KC.deriveAccountKeys({
      masterPassword,
      email,
      accountSaltBytes: saltBytes,
      kdfParams,
    });

    let rawToken = "";
    for (let i = 0; i < derived.serverAuthKey.length; i++) {
      rawToken += String.fromCharCode(derived.serverAuthKey[i]);
    }
    const authTokenB64 = btoa(rawToken);

    const loginData = await apiJson(`${getRelayBase()}/_veyl/sync/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, auth_token_b64: authTokenB64 }),
    });

    return {
      accountId: loginData?.account?.account_id,
      authTokenB64,
      loginData,
    };
  }

  async function apiJson(url, options) {
    const resp = await fetch(url, options);
    let data = {};
    try {
      data = await resp.json();
    } catch {}
    if (!resp.ok) {
      const msg = data?.error || `请求失败 (HTTP ${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  // Send registration code
  let lastKitText = "";
  el("regSendCodeBtn")?.addEventListener("click", async () => {
    const errEl = el("regError");
    const hintEl = el("regCodeHint");
    const btn = el("regSendCodeBtn");
    showMsg(errEl, "");
    showMsg(hintEl, "");

    let email;
    try {
      email = KC.validateEmail(el("regEmail")?.value);
    } catch (e) {
      showMsg(errEl, e.message);
      return;
    }

    btn.disabled = true;
    btn.textContent = "发送中…";
    try {
      const res = await apiJson(`${getRelayBase()}/_veyl/auth/send-code`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, purpose: "register" }),
      });
      showMsg(hintEl, `6 位验证码已发送至 ${email}，10 分钟内有效。`);
      startCooldown(btn, "获取验证码", Number(res.cooldown_sec || 60));
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "获取验证码";
      showMsg(errEl, e.message);
    }
  });

  // Register account
  el("regSubmitBtn")?.addEventListener("click", async () => {
    const errEl = el("regError");
    const btn = el("regSubmitBtn");
    const successCard = el("regSuccessCard");
    showMsg(errEl, "");
    successCard?.classList.add("hidden");

    let email;
    try {
      email = KC.validateEmail(el("regEmail")?.value);
    } catch (e) {
      showMsg(errEl, e.message);
      return;
    }

    const pw = el("regPassword")?.value || "";
    const confirm = el("regConfirm")?.value || "";
    const strength = KC.evaluatePasswordStrength(pw, email);
    if (!strength.meetsMasterPolicy) {
      showMsg(errEl, `主密码强度不足（当前 ${strength.label}），至少需要 8 位且达到「一般」及以上`);
      return;
    }
    if (pw !== confirm) {
      showMsg(errEl, "两次输入的主密码不一致");
      return;
    }

    const code = regOtp.getCode();
    if (relayHealth.emailVerificationRequired && code.length !== 6) {
      showMsg(errEl, "请输入 6 位邮箱验证码");
      return;
    }

    btn.disabled = true;
    btn.textContent = "正在派生 Argon2id 密钥并注册…";
    try {
      const payload = await KC.buildRegistrationPayload({
        email,
        masterPassword: pw,
      });

      await apiJson(`${getRelayBase()}/_veyl/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          bundle: payload.bundle,
          auth_token_b64: payload.authTokenB64,
          verification_code: relayHealth.emailVerificationRequired ? code : null,
          vaults: payload.vaults,
          items: [],
        }),
      });

      el("kitEmail").textContent = email;
      el("kitAccountId").textContent = payload.accountId;
      const heading = el("kitHeading");
      const subtitle = el("kitSubtitle");
      if (heading) heading.textContent = "注册成功 · 零知识账号已就绪";
      if (subtitle) {
        subtitle.textContent = "已启用仅主密码登录：打开 Mac / iPhone / Android 客户端填入邮箱与主密码即可同步解密，还可在设置中开启 Face ID / Touch ID。";
      }
      lastKitText =
        `KuroPass Account Info\nEmail: ${email}\nAccount ID: ${payload.accountId}\nSync Relay: ${getRelayBase()}`;
      successCard?.classList.remove("hidden");

      // Prefill rotate, reset & billing email for convenient follow-up testing
      if (el("rotEmail")) el("rotEmail").value = email;
      if (el("rstEmail")) el("rstEmail").value = email;
      if (el("billEmail")) el("billEmail").value = email;
      successCard?.scrollIntoView({ behavior: "instant", block: "nearest" });
      showToast("零知识账号注册成功，可用主密码直接登录");
    } catch (e) {
      showMsg(errEl, e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "生成零知识密钥并完成注册";
    }
  });

  el("copyKitBtn")?.addEventListener("click", async () => {
    if (!lastKitText) return;
    try {
      await navigator.clipboard.writeText(lastKitText);
      showToast("账户恢复信息已复制到剪贴板");
    } catch {
      showToast("请手动复制下方账户恢复信息");
    }
  });

  el("gotoBillingBtn")?.addEventListener("click", () => {
    activateTab("billing");
  });

  el("gotoRotateBtn")?.addEventListener("click", () => {
    activateTab("rotate");
  });

  // Change master password
  el("rotSubmitBtn")?.addEventListener("click", async () => {
    const errEl = el("rotError");
    const okEl = el("rotSuccess");
    const btn = el("rotSubmitBtn");
    showMsg(errEl, "");
    showMsg(okEl, "");

    let email;
    try {
      email = KC.validateEmail(el("rotEmail")?.value);
    } catch (e) {
      showMsg(errEl, e.message);
      return;
    }

    const oldPw = el("rotOldPassword")?.value || "";
    const newPw = el("rotNewPassword")?.value || "";
    const confirm = el("rotConfirm")?.value || "";

    if (!oldPw) {
      showMsg(errEl, "请输入当前主密码");
      return;
    }
    const strength = KC.evaluatePasswordStrength(newPw, email);
    if (!strength.meetsMasterPolicy) {
      showMsg(errEl, `新主密码强度不足（当前 ${strength.label}），至少需要 8 位且达到「一般」及以上`);
      return;
    }
    if (newPw === oldPw) {
      showMsg(errEl, "新主密码不能与当前主密码相同");
      return;
    }
    if (newPw !== confirm) {
      showMsg(errEl, "两次输入的新主密码不一致");
      return;
    }

    btn.disabled = true;
    btn.textContent = "正在验证旧密钥并重加密 AccountKeyset…";
    try {
      const { loginData } = await authenticateCredentials({
        email,
        masterPassword: oldPw,
      });

      const rotated = await KC.rotatePasswordPayload({
        email,
        currentPassword: oldPw,
        newPassword: newPw,
        remoteBundle: loginData.account,
      });

      const chgResp = await apiJson(`${getRelayBase()}/_veyl/sync/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Veyl-Account": rotated.accountId,
          "X-Veyl-Auth": rotated.oldAuthTokenB64,
        },
        body: JSON.stringify({
          new_auth_token_b64: rotated.newAuthTokenB64,
          bundle: rotated.bundle,
        }),
      });

      showMsg(
        okEl,
        `主密码轮换成功！AccountKeyset 已使用新盐值重新封装（Keyset v${chgResp.keyset_version}），所有旧密文保持完好且旧凭据已失效。`,
      );
      okEl?.scrollIntoView({ behavior: "instant", block: "nearest" });
      showToast(`主密码已更新至 Keyset v${chgResp.keyset_version}`);
    } catch (e) {
      showMsg(errEl, e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "验证并零知识轮换主密码";
    }
  });

  // Reset account
  const rstConfirmCheck = el("rstConfirmCheck");
  const rstSubmitBtn = el("rstSubmitBtn");
  function syncResetBtn() {
    if (!rstSubmitBtn) return;
    rstSubmitBtn.disabled = !(rstConfirmCheck?.checked && rstOtp.getCode().length === 6);
  }
  rstConfirmCheck?.addEventListener("change", syncResetBtn);
  rstOtp.boxes.forEach((b) => {
    b?.addEventListener("input", syncResetBtn);
    b?.addEventListener("paste", () => setTimeout(syncResetBtn, 0));
  });

  el("rstSendCodeBtn")?.addEventListener("click", async () => {
    const errEl = el("rstError");
    const hintEl = el("rstCodeHint");
    const btn = el("rstSendCodeBtn");
    showMsg(errEl, "");
    showMsg(hintEl, "");

    let email;
    try {
      email = KC.validateEmail(el("rstEmail")?.value);
    } catch (e) {
      showMsg(errEl, e.message);
      return;
    }

    btn.disabled = true;
    btn.textContent = "发送中…";
    try {
      const res = await apiJson(`${getRelayBase()}/_veyl/auth/send-code`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, purpose: "reset_account" }),
      });
      showMsg(hintEl, `重置验证码已发送至 ${email}，10 分钟内有效。`);
      startCooldown(btn, "获取重置验证码", Number(res.cooldown_sec || 60));
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "获取重置验证码";
      showMsg(errEl, e.message);
    }
  });

  rstSubmitBtn?.addEventListener("click", async () => {
    const errEl = el("rstError");
    const okEl = el("rstSuccess");
    const okTextEl = el("rstSuccessText");
    showMsg(errEl, "");
    okEl?.classList.add("hidden");

    let email;
    try {
      email = KC.validateEmail(el("rstEmail")?.value);
    } catch (e) {
      showMsg(errEl, e.message);
      return;
    }

    const code = rstOtp.getCode();
    if (code.length !== 6) {
      showMsg(errEl, "请输入 6 位邮箱重置验证码");
      return;
    }
    if (!rstConfirmCheck?.checked) {
      showMsg(errEl, "请先勾选确认永久清空原加密数据");
      return;
    }

    rstSubmitBtn.disabled = true;
    rstSubmitBtn.textContent = "正在清空云端账号…";
    try {
      await apiJson(`${getRelayBase()}/_veyl/auth/reset-account`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          verification_code: code,
          confirm_erase: true,
        }),
      });
      if (okTextEl) {
        okTextEl.textContent = `账号 ${email} 的云端加密库已清空释放，现在可以使用该邮箱重新注册。`;
      }
      okEl?.classList.remove("hidden");
      rstSubmitBtn.classList.add("hidden");
      if (el("regEmail")) el("regEmail").value = email;
      okEl?.scrollIntoView({ behavior: "instant", block: "nearest" });
      showToast("云端账号已重置清空");
    } catch (e) {
      showMsg(errEl, e.message);
      syncResetBtn();
    } finally {
      rstSubmitBtn.textContent = "确认永久清空并重置账号";
      syncResetBtn();
    }
  });

  el("gotoRegisterBtn")?.addEventListener("click", () => {
    rstSubmitBtn?.classList.remove("hidden");
    el("rstSuccess")?.classList.add("hidden");
    activateTab("register");
  });

  // Tab 4: Billing, Entitlements, Device Revocation, Redeem & Checkout
  let billingSession = null; // In-memory only; cleared on tab logout or relay change

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function formatUnixDate(sec) {
    if (!sec) return "-";
    try {
      return new Date(Number(sec) * 1000).toISOString().slice(0, 10);
    } catch {
      return String(sec);
    }
  }

  function formatTierLabel(tier, founderSeatNo) {
    switch (tier) {
      case "founder":
        return founderSeatNo ? `Founder 创始锁价 #${founderSeatNo}` : "Founder 创始锁价";
      case "pro":
        return "Pro 专业版";
      case "team":
        return "Team 团队版";
      case "enterprise":
        return "Enterprise 企业版";
      case "self_hosted":
        return "开源自建模式 (无限制)";
      default:
        return "Free 免费版";
    }
  }

  function updateCheckoutAvailabilityHint() {
    const hint = el("billCheckoutHint");
    const providerSelect = el("billCheckoutProvider");
    if (!hint) return;
    if (!relayHealth.online) {
      hint.textContent = "请先确认上方同步节点在线；也可连接官方 sync.kuropass.com 查看套餐并核销 M0 兑换码。";
      return;
    }
    if (!relayHealth.cloudEdition) {
      hint.textContent = "当前连接为开源自建 veyl-relay 节点（无设备与容量限制），无需付费即可使用全部本地及同步能力。";
      return;
    }
    const providers = relayHealth.checkoutProviders || [];
    const providerLabels = {
      creem: "Creem (Card / Apple Pay)",
      paddle: "Paddle (Card / PayPal)",
    };
    if (providerSelect && providers.length > 0) {
      const prevValue = providerSelect.value;
      providerSelect.replaceChildren();
      for (const p of providers) {
        const key = String(p).toLowerCase();
        const opt = document.createElement("option");
        opt.value = key;
        opt.textContent = providerLabels[key] || key.toUpperCase();
        providerSelect.appendChild(opt);
      }
      if (providers.map((p) => String(p).toLowerCase()).includes(prevValue)) {
        providerSelect.value = prevValue;
      }
    }
    if (providers.length === 0) {
      hint.textContent = "当前云节点未启用在线 MoR 卡通道；个人冷启动请使用上方「M0 兑换码核销」即时激活。";
    } else {
      const methods = providers.map((p) => String(p).toLowerCase()).includes("paddle")
        ? "信用卡 / Apple Pay / PayPal"
        : "信用卡 / Apple Pay";
      hint.textContent = `当前节点已就绪 MoR 收款通道：${providers.map((p) => String(p).toUpperCase()).join(" / ")} · 支持 ${methods} 与 14 天全额退款。`;
    }
  }

  function clearBillingSession() {
    billingSession = null;
    el("billSessionBanner")?.classList.add("hidden");
    el("billAuthForm")?.classList.remove("hidden");
    el("billStatusCard")?.classList.add("hidden");
    el("billDevicesCard")?.classList.add("hidden");
  }

  function billingAuthHeaders() {
    return {
      "Content-Type": "application/json",
      "X-Veyl-Account": billingSession.accountId,
      "X-Veyl-Auth": billingSession.authTokenB64,
    };
  }

  async function ensureBillingSession() {
    const relayBase = getRelayBase();
    const emailRaw = el("billEmail")?.value;
    const email = KC.validateEmail(emailRaw);
    if (
      billingSession &&
      billingSession.relayBase === relayBase &&
      billingSession.email === email
    ) {
      return billingSession;
    }

    const password = el("billPassword")?.value || "";
    if (!password) {
      throw new Error("请先输入账户主密码以在本地派生验证凭据");
    }
    const auth = await authenticateCredentials({ email, masterPassword: password });
    if (!auth.accountId) {
      throw new Error("同步节点未返回 account_id");
    }

    billingSession = {
      relayBase,
      email,
      accountId: auth.accountId,
      authTokenB64: auth.authTokenB64,
    };
    if (el("billPassword")) el("billPassword").value = "";
    const banner = el("billSessionBanner");
    const sessText = el("billSessionText");
    if (sessText) {
      sessText.textContent = `已本地验证：${email} (${auth.accountId.slice(0, 12)}…)`;
    }
    banner?.classList.remove("hidden");
    el("billAuthForm")?.classList.add("hidden");
    return billingSession;
  }

  function renderDeviceRows(devices) {
    const listEl = el("billDevicesList");
    const cardEl = el("billDevicesCard");
    if (!listEl || !cardEl) return;
    listEl.replaceChildren();
    cardEl.classList.remove("hidden");

    if (!devices || devices.length === 0) {
      const empty = document.createElement("p");
      empty.className = "bill-meta bill-meta-flush";
      empty.textContent = "暂无已登记设备（客户端首次同步时会自动注册设备公钥）。";
      listEl.appendChild(empty);
      return;
    }

    for (const dev of devices) {
      const row = document.createElement("div");
      row.className = "device-row";

      const info = document.createElement("div");
      const title = document.createElement("div");
      title.className = "device-title";
      title.textContent = `${dev.device_name || "Unnamed Device"} · ${dev.platform || "unknown"}`;
      const meta = document.createElement("div");
      meta.className = "device-meta";
      meta.textContent = `ID: ${dev.device_id} · 最近同步: ${formatUnixDate(dev.last_seen_at)}`;
      info.appendChild(title);
      info.appendChild(meta);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-ghost btn-sm";
      btn.textContent = "解绑设备";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "解绑中…";
        try {
          await apiJson(
            `${getRelayBase()}/_veyl/devices/${encodeURIComponent(dev.device_id)}/revoke`,
            {
              method: "POST",
              headers: billingAuthHeaders(),
              body: "{}",
            },
          );
          showToast(`已解绑设备 ${dev.device_name || dev.device_id}`);
          await loadBillingOverview();
        } catch (e) {
          showToast(e.message || "解绑失败");
          btn.disabled = false;
          btn.textContent = "解绑设备";
        }
      });

      row.appendChild(info);
      row.appendChild(btn);
      listEl.appendChild(row);
    }
  }

  async function loadBillingOverview() {
    const devData = await apiJson(`${getRelayBase()}/_veyl/devices`, {
      method: "GET",
      headers: billingAuthHeaders(),
    });

    let entData = null;
    try {
      const resp = await fetch(`${getRelayBase()}/_cloud/v1/entitlement`, {
        method: "GET",
        headers: billingAuthHeaders(),
      });
      if (resp.ok) entData = await resp.json();
    } catch {}

    const payload = entData?.passport?.payload || null;
    const tier = payload?.tier || devData?.tier || "self_hosted";
    el("billStatusCard")?.classList.remove("hidden");
    el("billTierVal").textContent = formatTierLabel(tier, payload?.founder_seat_no);

    if (payload?.expires_at) {
      el("billExpiryVal").textContent = `${formatUnixDate(payload.expires_at)} (宽限至 ${formatUnixDate(payload.grace_until)})`;
    } else if (tier === "self_hosted") {
      el("billExpiryVal").textContent = "开源自建 · 无期限";
    } else {
      el("billExpiryVal").textContent = "Free 永久免费基础层";
    }

    const devices = Array.isArray(devData?.devices) ? devData.devices : [];
    const maxDev = devData?.max_devices;
    el("billDevicesVal").textContent = `${devices.length} / ${maxDev ?? "无限"} 台`;

    const usedBytes = Number(entData?.usage?.storage_bytes ?? devData?.storage_bytes ?? 0);
    const maxBytes = devData?.max_storage_bytes;
    el("billStorageVal").textContent = `${formatBytes(usedBytes)} / ${maxBytes != null ? formatBytes(maxBytes) : "无限"}`;

    const metaEl = el("billPassportMeta");
    if (metaEl) {
      if (payload) {
        metaEl.textContent = `离线护照 Ed25519 key_id: ${payload.key_id} · 币种: ${payload.billing_currency || "N/A"} · Fail-Open 承诺：到期后本地解密与导出永不锁定`;
      } else {
        metaEl.textContent = "当前节点运行于开源自建模式（UnlimitedSelfHostPolicy），不设任何商业配额上限。";
      }
    }

    renderDeviceRows(devices);
  }

  el("billLogoutBtn")?.addEventListener("click", () => {
    clearBillingSession();
    showToast("已清除本地验证会话");
  });

  relayInput?.addEventListener("change", () => {
    clearBillingSession();
    probeRelay();
  });

  el("billAuthBtn")?.addEventListener("click", async () => {
    const errEl = el("billError");
    const btn = el("billAuthBtn");
    showMsg(errEl, "");
    btn.disabled = true;
    btn.textContent = "正在本地派生 Argon2id 验证…";
    try {
      await ensureBillingSession();
      await loadBillingOverview();
      showToast("已加载当前套餐与设备状态");
    } catch (e) {
      showMsg(errEl, e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "验证身份并加载套餐与设备";
    }
  });

  el("billRefreshBtn")?.addEventListener("click", async () => {
    try {
      await ensureBillingSession();
      await loadBillingOverview();
      await probeRelay();
      showToast("套餐与设备状态已刷新");
    } catch (e) {
      showToast(e.message);
    }
  });

  el("billRedeemBtn")?.addEventListener("click", async () => {
    const errEl = el("billRedeemError");
    const okEl = el("billRedeemSuccess");
    const authErr = el("billError");
    const btn = el("billRedeemBtn");
    showMsg(errEl, "");
    showMsg(okEl, "");
    showMsg(authErr, "");

    const code = (el("billRedeemCode")?.value || "").trim().toUpperCase();
    if (!code) {
      showMsg(errEl, "请输入 KP-M0-XXXX-XXXX-XXXX 格式兑换码");
      return;
    }

    btn.disabled = true;
    btn.textContent = "核销中…";
    try {
      await ensureBillingSession();
      const res = await apiJson(`${getRelayBase()}/_cloud/v1/redeem`, {
        method: "POST",
        headers: billingAuthHeaders(),
        body: JSON.stringify({ code }),
      });
      const r = res?.redeemed || {};
      const seatNote = r.founder_seat_no ? ` · 锁定创始席位 #${r.founder_seat_no}` : "";
      showMsg(
        okEl,
        `兑换码核销成功！方案：${r.plan_code || "pro"}${seatNote} · 有效期至 ${formatUnixDate(r.expires_at)}`,
      );
      if (el("billRedeemCode")) el("billRedeemCode").value = "";
      await loadBillingOverview();
      await probeRelay();
      showToast("兑换码已激活，Ed25519 权益护照已更新");
    } catch (e) {
      const msg = e.status === 404
        ? "当前同步节点未开启 cloud-m0 计费模块（开源自建节点无需兑换码）"
        : e.message;
      showMsg(errEl, msg);
    } finally {
      btn.disabled = false;
      btn.textContent = "核销兑换码";
    }
  });

  el("billCheckoutBtn")?.addEventListener("click", async () => {
    const errEl = el("billCheckoutError");
    const authErr = el("billError");
    const btn = el("billCheckoutBtn");
    showMsg(errEl, "");
    showMsg(authErr, "");

    const planCode = el("billCheckoutPlan")?.value || "founder_annual";
    const provider = el("billCheckoutProvider")?.value || "creem";
    btn.disabled = true;
    btn.textContent = "正在创建安全结账会话…";
    try {
      await ensureBillingSession();
      const originUrl = window.location.href.split("#")[0];
      const res = await apiJson(`${getRelayBase()}/_cloud/v1/billing/checkout`, {
        method: "POST",
        headers: billingAuthHeaders(),
        body: JSON.stringify({
          plan_code: planCode,
          provider,
          currency: "USD",
          seat_quantity: 1,
          success_url: `${originUrl}#billing`,
          cancel_url: `${originUrl}#billing`,
        }),
      });
      const checkoutUrl = res?.checkout?.checkout_url;
      if (!checkoutUrl) {
        throw new Error("未收到有效结账跳转地址");
      }
      window.location.assign(checkoutUrl);
    } catch (e) {
      const msg = e.status === 404 || e.status === 503
        ? `当前节点尚未配置 ${provider.toUpperCase()} 在线收款环境变量，请先用上方 M0 兑换码激活或查看 pricing.html。`
        : e.message;
      showMsg(errEl, msg);
    } finally {
      btn.disabled = false;
      btn.textContent = "前往海外官方结账 (USD)";
    }
  });

  probeRelay();
})();
