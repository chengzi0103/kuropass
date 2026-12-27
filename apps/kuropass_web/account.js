(() => {
  const KC = window.KuroCrypto;
  const el = (id) => document.getElementById(id);

  const toastEl = el("toast");
  const urlParams = new URLSearchParams(window.location.search);

  function resolveInitialLang() {
    const q = (urlParams.get("lang") || "").trim().toLowerCase();
    if (q === "en" || q === "zh") return q;
    const saved = (() => {
      try {
        return localStorage.getItem("kuropass_portal_lang") || "";
      } catch {
        return "";
      }
    })();
    if (saved === "en" || saved === "zh") return saved;
    return (navigator.language || "zh").toLowerCase().startsWith("zh") ? "zh" : "en";
  }

  let portalLang = resolveInitialLang();
  const isEn = () => portalLang === "en";

  function applyPortalLanguage() {
    const en = isEn();
    document.documentElement.lang = en ? "en" : "zh-CN";
    document.title = en
      ? "KuroPass — Zero-Knowledge Account & Billing Portal"
      : "KuroPass — 零知识账号注册与主密码管理";

    const setText = (id, zhText, enText) => {
      const node = el(id);
      if (node) node.textContent = en ? enText : zhText;
    };
    const setAttr = (id, attr, zhVal, enVal) => {
      const node = el(id);
      if (node) node.setAttribute(attr, en ? enVal : zhVal);
    };

    setText("portalLangBtn", "EN", "中文");
    setText("portalHomeBtn", "返回首页", "Home");
    setAttr("portalHomeBtn", "href", "/zh/", "/");
    setText("navPricingLink", "定价与方案", "Pricing");
    setAttr("navPricingLink", "href", "/zh/pricing.html", "/pricing.html");
    setText("navDownloadsLink", "客户端下载", "Downloads");
    setText("navSyncLink", "云端同步", "Sync");
    setText("navAccountLink", "账号与密码", "Account & Billing");
    setText("portalTitle", "零知识账号注册与主密码管理", "Zero-Knowledge Account & Billing Portal");
    const subEl = el("portalSubtitle");
    if (subEl) {
      subEl.textContent = en
        ? "Argon2id + HKDF key derivation and XChaCha20-Poly1305 wrapping run strictly in your browser. Servers only store ciphertext and salted auth hashes—never your master password."
        : "所有 Argon2id + HKDF 密钥派生与 XChaCha20-Poly1305 密钥信封均在浏览器本地完成；服务端仅存储密文与加盐哈希，绝不触碰主密码。";
    }
    setText("probeRelayBtn", "检测节点", "Check Relay");
    setText("tabRegister", "注册新账号", "Register");
    setText("tabRotate", "修改主密码", "Change Password");
    setText("tabReset", "忘记密码 / 重置", "Reset Account");
    setText("tabBilling", "套餐与兑换码", "Billing & Vouchers");

    setText("regEmailLabel", "账户邮箱", "Account Email");
    setText("regOtpLabel", "邮箱 6 位安全验证码", "6-Digit Email Verification Code");
    setText("regSendCodeBtn", "获取验证码", "Send Code");
    setText("regPasswordLabel", "主密码 (Master Password，至少 8 位且强度 ≥ 一般)", "Master Password (min 8 chars, fair strength or higher)");
    setAttr("regPassword", "placeholder", "输入高强度主密码或随机词组", "Enter a strong master password or passphrase");
    setText("regTogglePwBtn", "显示", "Show");
    setText("regGenPwBtn", "随机强密", "Generate");
    setText("regConfirmLabel", "确认主密码", "Confirm Master Password");
    setAttr("regConfirm", "placeholder", "再次输入主密码", "Re-enter master password");
    setText("regSubmitBtn", "生成零知识密钥并完成注册", "Generate Zero-Knowledge Keys & Register");
    setText("gotoBillingBtn", "去核销兑换码 / 查看套餐", "Continue to Billing & Checkout");
    setText("gotoRotateBtn", "去修改主密码", "Change Master Password");

    setText("billLogoutBtn", "退出验证状态", "Sign Out");
    setText("billEmailLabel", "账户邮箱", "Account Email");
    setText(
      "billPasswordLabel",
      "主密码 (仅在浏览器本地派生认证密钥，绝不上传明文)",
      "Master Password (derived locally in browser; never sent in plaintext)",
    );
    setAttr("billPassword", "placeholder", "输入主密码以验证身份", "Enter your master password to authenticate");
    setText("billAuthBtn", "验证身份并加载套餐与设备", "Authenticate & Load Plan / Devices");
    setText("billGotoRegisterBtn", "30 秒免费注册 →", "Create free account in 30s →");
    const newAccHint = el("billNewAccountHint");
    const regJumpBtn = el("billGotoRegisterBtn");
    if (newAccHint && regJumpBtn && newAccHint.firstChild) {
      newAccHint.firstChild.textContent = en ? "New to KuroPass? " : "还没有 KuroPass 账号？";
    }

    setText("billCheckoutHeading", "海外 USD 官方网页结账 (Merchant of Record)", "Instant Online Checkout (USD · Card / Apple Pay)");
    setText("billRefundLink", "14 天无理由全额退款", "14-day full refund");
    setText("billCheckoutPlanLabel", "选择海外订阅方案 (USD)", "Select Plan (USD)");
    setText("billCheckoutProviderLabel", "MoR 收款通道", "Checkout Provider");
    setText("billCheckoutBtn", "前往海外官方结账 (USD)", "Proceed to Secure Checkout (USD)");
    const planSelect = el("billCheckoutPlan");
    if (planSelect) {
      const optMap = en
        ? {
            founder_annual: "Founder Lock-In Annual ($15/yr · 500 global seats)",
            pro_annual: "Pro Standard Annual ($24/yr)",
            pro_monthly: "Pro Monthly ($2.9/mo)",
            team_annual: "Team Annual ($78/seat/yr · +2 free guest seats)",
            team_monthly: "Team Monthly ($8/seat/mo · +2 free guest seats)",
          }
        : {
            founder_annual: "Founder 创始锁价年付 ($15/yr · 全球 500 席)",
            pro_annual: "Pro 专业版年付 ($24/yr)",
            pro_monthly: "Pro 专业版月付 ($2.9/mo)",
            team_annual: "Team 团队版年付 ($78/seat/yr · 含2免费席)",
            team_monthly: "Team 团队版月付 ($8/seat/mo · 含2免费席)",
          };
      for (const opt of planSelect.options) {
        if (optMap[opt.value]) opt.textContent = optMap[opt.value];
      }
    }
    setText("billSeatQtyLabel", "Team 付费活跃席位数 (1–500)", "Paid Team Seats (1–500)");
    setText(
      "billSeatQtyHint",
      "每 1 个付费活跃席位免费附赠 2 个只读或外包代理席位。",
      "Each paid active seat includes 2 free Viewer / Delegated-Only guest seats.",
    );

    setText("billRedeemHeading", "M0 / 兑换码核销 (面包多 / 爱发电 / 内部卡密)", "Redeem Voucher Code (CNY PPP / Partner Codes)");
    setText("billRedeemHelpLink", "获取兑换码说明", "How vouchers work");
    setAttr("billRedeemHelpLink", "href", "/zh/pricing.html#early-access", "/pricing.html#early-access");
    setText("billRedeemLabel", "兑换码 (格式：KP-M0-XXXX-XXXX-XXXX)", "Voucher Code (format: KP-M0-XXXX-XXXX-XXXX)");
    setText("billRedeemBtn", "核销兑换码", "Redeem Code");

    setText("billStatusHeading", "当前权益与离线护照状态", "Current Entitlement & Offline Passport");
    setText("billPortalBtn", "管理订阅 / 发票", "Manage Subscription / Invoices");
    setText("billRefreshBtn", "刷新权益", "Refresh");
    setText("billStatTierK", "当前套餐等级", "Plan Tier");
    setText("billStatExpiryK", "到期与 7 天宽限", "Expires (+7d Grace)");
    setText("billStatDevicesK", "已同步设备配额", "Registered Devices");
    setText("billStatStorageK", "云端密文已用空间", "Encrypted Storage");
    setText("billDevicesHeading", "已绑定同步设备", "Registered Sync Devices");
    setText(
      "billRevokeOtpLabel",
      "解绑 / 更换设备安全验证码（6 位邮箱 OTP）",
      "Device Unbind Verification Code (6-Digit Email OTP)",
    );
    setAttr(
      "billRevokeOtp",
      "placeholder",
      "输入邮箱收到的 6 位验证码后点击下方解绑",
      "Enter the 6-digit email code before unbinding a device",
    );
    if (!revokeCodeTimer) {
      setText("billRevokeSendCodeBtn", "获取解绑验证码", "Send Unbind Code");
    }

    setText("billDelHeading", "Team 1 秒吊销代理 (Delegated Proxy)", "Team 1-Second Revocable Proxy (Delegated)");
    setText("billDelRefreshBtn", "刷新代理", "Refresh Proxy");
    setText(
      "billDelDesc",
      "给外包、合作方或 AI Agent 签发 veyl_del_... 代理令牌，真实上游 API Key 仅以 XChaCha20-Poly1305 密文托管；随时一键 1 秒热表吊销，且响应回显 4 编码自动脱敏。",
      "Issue veyl_del_... proxy tokens to contractors or AI agents while upstream API keys stay XChaCha20-Poly1305 encrypted at rest. Revoke in <1s via hot memory cache with 4-encoding response redaction.",
    );
    setText(
      "billDelUpgradeText",
      "Team 1 秒吊销托管代理仅对 Team 团队版 / Enterprise 企业版开放（含 100,000 次/席/月请求额度）。",
      "Team 1-Second Revocable Delegated Proxy requires an active Team or Enterprise subscription (100,000 requests/seat/month).",
    );
    setText("billDelSelectTeamBtn", "选择 Team 团队版 ($78/席/年)", "Select Team Annual ($78/seat/yr)");
    setText("delLabelText", "代理租约名称", "Grant Label");
    setText("delGranteeText", "授权对象 (外包 / AI / 服务)", "Grantee (Contractor / Agent / CI)");
    setText("delUpstreamUrlText", "上游目标 API 地址 (必须 HTTPS)", "Upstream API Base URL (HTTPS)");
    setText("delUpstreamSecretText", "真实上游 API Key (提交后加密存库，永不回显)", "Real Upstream API Key (sealed at rest, never shown again)");
    setText("delInjectModeText", "凭证注入方式", "Credential Injection");
    setText("delPolicyPresetText", "访问策略预设", "Policy Preset");
    setText("delTtlDaysText", "有效期 (天, 1–365)", "TTL (Days, 1–365)");
    setText("delHeaderNameText", "自定义请求头名", "Custom Header Name");
    setText("delHeaderPrefixText", "请求头值前缀 (可选)", "Header Value Prefix (optional)");
    setText("delQueryParamText", "Query 参数名", "Query Parameter Name");
    setText("delPathPrefixText", "允许的路径前缀", "Allowed Path Prefix");
    setText("delMaxAmountText", "JSON $.amount 硬上限 (超出即 403)", "JSON $.amount Hard Cap (403 above)");
    setText("delCustomRulesJsonText", "策略规则 JSON (PolicyRule[])", "Policy Rules JSON (PolicyRule[])");
    setText("delCreateBtn", "签发 1 秒可吊销代理令牌 (veyl_del_...)", "Issue 1-Second Revocable Token (veyl_del_...)");
    setText("delCreatedHeading", "代理令牌已签发 · 仅此一次明文展示", "Delegated Token Issued · Shown Once");
    setText(
      "delCreatedSubtitle",
      "请立即复制给外包或 AI 配置文件。KuroPass 仅保存 SHA-256 哈希，刷新后无法再次查看明文。",
      "Copy now into your contractor or AI agent config. KuroPass only stores its SHA-256 hash and cannot recover it later.",
    );
    setText("delCopyTokenBtn", "复制代理令牌", "Copy Token");
    setText("delCopyCurlBtn", "复制 curl 调用示例", "Copy curl Example");
    setText("delDismissCreatedBtn", "我已保存，收起明文", "I Saved It — Hide Secret");
    setText("billDelListHeading", "已签发代理租约", "Issued Delegated Grants");
    setText("billDelAuditHeading", "最近调用与拦截审计流水", "Recent Proxy Audit Trail");
    const injectSel = el("delInjectMode");
    if (injectSel) {
      const iMap = en
        ? {
            bearer_header: "Authorization: Bearer",
            custom_header: "Custom Header (e.g. X-Api-Key)",
            query_param: "URL Query Parameter",
          }
        : {
            bearer_header: "Authorization: Bearer",
            custom_header: "自定义请求头 (X-Api-Key 等)",
            query_param: "URL Query 参数",
          };
      for (const opt of injectSel.options) {
        if (iMap[opt.value]) opt.textContent = iMap[opt.value];
      }
    }
    const presetSel = el("delPolicyPreset");
    if (presetSel) {
      const pMap = en
        ? {
            readonly_get: "Read-only GET",
            get_and_post: "Allow GET + POST on path prefix",
            refund_cap: "Capped Write (POST JSON $.amount max)",
            custom_json: "Custom PolicyRule[] JSON",
          }
        : {
            readonly_get: "仅允许只读 GET",
            get_and_post: "允许 GET + POST 指定路径",
            refund_cap: "限额写入 (POST JSON $.amount 上限)",
            custom_json: "自定义 JSON PolicyRule[]",
          };
      for (const opt of presetSel.options) {
        if (pMap[opt.value]) opt.textContent = pMap[opt.value];
      }
    }

    updateReturnBannerText();
    updateSeatQtyVisibility();
    updateCheckoutAvailabilityHint();
    updateRevokeQuotaText();
    syncDelegatedFormVisibility();
  }

  el("portalLangBtn")?.addEventListener("click", () => {
    portalLang = isEn() ? "zh" : "en";
    try {
      localStorage.setItem("kuropass_portal_lang", portalLang);
    } catch {}
    applyPortalLanguage();
  });

  el("billGotoRegisterBtn")?.addEventListener("click", () => {
    activateTab("register");
    el("regEmail")?.focus();
  });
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

  function updateSeatQtyVisibility() {
    const planCode = el("billCheckoutPlan")?.value || "";
    const row = el("billSeatQtyRow");
    if (row) {
      row.classList.toggle("hidden", !planCode.startsWith("team_"));
    }
  }

  function updateReturnBannerText() {
    const banner = el("billReturnBanner");
    if (!banner) return;
    const params = new URLSearchParams(window.location.search);
    const state = (params.get("checkout") || "").trim().toLowerCase();
    if (state !== "success") {
      banner.classList.add("hidden");
      return;
    }
    banner.textContent = isEn()
      ? "Payment completed! Webhook activation usually finishes within a few seconds. Authenticate below with your master password to view your updated plan & offline passport."
      : "支付已完成！Webhook 通常在数秒内自动激活权益。请在下方输入主密码验证身份，查看已生效的新套餐与离线护照。";
    banner.classList.remove("hidden");
  }

  function resolveTabFromUrl() {
    const hash = window.location.hash.replace(/^#/, "").trim().toLowerCase();
    const params = new URLSearchParams(window.location.search);
    const param = params.get("tab")?.trim().toLowerCase() || "";
    const planParam = params.get("plan")?.trim().toLowerCase() || "";
    const checkoutParam = params.get("checkout")?.trim().toLowerCase() || "";
    const seatsParam = parseInt(params.get("seats") || "", 10);
    const planSelect = el("billCheckoutPlan");
    if (planParam && planSelect) {
      const valid = Array.from(planSelect.options).some((opt) => opt.value === planParam);
      if (valid) planSelect.value = planParam;
    }
    const seatInput = el("billSeatQty");
    if (seatInput && Number.isFinite(seatsParam) && seatsParam >= 1 && seatsParam <= 500) {
      seatInput.value = String(seatsParam);
    }
    updateSeatQtyVisibility();
    updateReturnBannerText();
    if (checkoutParam === "success") {
      try {
        const lastEmail = sessionStorage.getItem("kuropass_last_checkout_email") || "";
        if (lastEmail && el("billEmail") && !el("billEmail").value) {
          el("billEmail").value = lastEmail;
        }
      } catch {}
    }
    const target = tabs.find((t) => t.name === hash || t.name === param);
    if (target) {
      activateTab(target.name);
    } else if (planParam || checkoutParam === "success") {
      activateTab("billing");
    }
  }

  el("billCheckoutPlan")?.addEventListener("change", updateSeatQtyVisibility);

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
  let lastDelegatedCreated = null;
  let billingDevicePolicy = {
    requireOtp: false,
    revokesUsed30d: 0,
    maxRevokes30d: null,
  };
  let revokeCodeTimer = null;

  function updateRevokeQuotaText() {
    const meta = el("billRevokeQuotaMeta");
    if (!meta) return;
    if (billingDevicePolicy.maxRevokes30d != null) {
      meta.textContent = isEn()
        ? `Free tier replacement quota: ${billingDevicePolicy.revokesUsed30d} / ${billingDevicePolicy.maxRevokes30d} device revocations used in the last 30 days (email OTP + alert required).`
        : `Free 免费版 30 天换绑额度：已使用 ${billingDevicePolicy.revokesUsed30d} / ${billingDevicePolicy.maxRevokes30d} 次（解绑需邮箱 6 位 OTP 验证并发送安全提醒）。`;
      meta.classList.remove("hidden");
    } else if (billingDevicePolicy.requireOtp) {
      meta.textContent = isEn()
        ? "Unlimited device replacements on your plan (6-digit email OTP + security alert enabled)."
        : "当前套餐不限 30 天换绑次数（解绑需邮箱 6 位 OTP 验证并发送安全提醒）。";
      meta.classList.remove("hidden");
    } else {
      meta.textContent = "";
      meta.classList.add("hidden");
    }
  }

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
      hint.textContent = isEn()
        ? "Checking sync relay connectivity; connect to sync.kuropass.com for instant USD checkout or voucher redemption."
        : "请先确认上方同步节点在线；也可连接官方 sync.kuropass.com 查看套餐并核销 M0 兑换码。";
      return;
    }
    if (!relayHealth.cloudEdition) {
      hint.textContent = isEn()
        ? "Connected to an open-source self-hosted veyl-relay node (unlimited devices & storage—no paid plan required)."
        : "当前连接为开源自建 veyl-relay 节点（无设备与容量限制），无需付费即可使用全部本地及同步能力。";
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
      hint.textContent = isEn()
        ? "Online card checkout is not configured on this relay; redeem a KP-M0 voucher code below to activate immediately."
        : "当前云节点未启用在线 MoR 卡通道；个人冷启动请使用下方「M0 兑换码核销」即时激活。";
    } else {
      const hasPaddle = providers.map((p) => String(p).toLowerCase()).includes("paddle");
      const methods = isEn()
        ? (hasPaddle ? "Card / Apple Pay / PayPal" : "Card / Apple Pay")
        : (hasPaddle ? "信用卡 / Apple Pay / PayPal" : "信用卡 / Apple Pay");
      const seatsNote =
        relayHealth.founderSeatsRemaining !== null
          ? (isEn()
              ? ` · ${relayHealth.founderSeatsRemaining}/500 Founder seats left`
              : ` · 创始余 ${relayHealth.founderSeatsRemaining}/500 席`)
          : "";
      hint.textContent = isEn()
        ? `Live checkout provider: ${providers.map((p) => String(p).toUpperCase()).join(" / ")} (${methods}) · Instant activation + 14-day full refund${seatsNote}.`
        : `当前节点已就绪 MoR 收款通道：${providers.map((p) => String(p).toUpperCase()).join(" / ")}（${methods}）· 支付即刻激活，支持 14 天全额退款${seatsNote}。`;
    }
  }

  function clearBillingSession() {
    billingSession = null;
    billingDevicePolicy = { requireOtp: false, revokesUsed30d: 0, maxRevokes30d: null };
    lastDelegatedCreated = null;
    el("billSessionBanner")?.classList.add("hidden");
    el("billAuthForm")?.classList.remove("hidden");
    el("billStatusCard")?.classList.add("hidden");
    el("billDevicesCard")?.classList.add("hidden");
    el("billDelegatedCard")?.classList.add("hidden");
    el("billDelCreatedBox")?.classList.add("hidden");
    el("billRevokeOtpBox")?.classList.add("hidden");
    el("billPortalBtn")?.classList.add("hidden");
    showMsg(el("billPortalError"), "");
    showMsg(el("billRevokeCodeHint"), "");
    showMsg(el("billRevokeError"), "");
    showMsg(el("delCreateError"), "");
    showMsg(el("delListError"), "");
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
      btn.textContent = isEn() ? "Unbind Device" : "解绑设备";
      btn.addEventListener("click", async () => {
        const revErr = el("billRevokeError");
        showMsg(revErr, "");
        let verificationCode = null;
        if (billingDevicePolicy.requireOtp) {
          const rawCode = (el("billRevokeOtp")?.value || "").replace(/\D/g, "").trim();
          if (rawCode.length !== 6) {
            showMsg(
              revErr,
              isEn()
                ? "Click 'Send Unbind Code' and enter the 6-digit email OTP first."
                : "请先点击「获取解绑验证码」并输入邮箱收到的 6 位验证码。",
            );
            el("billRevokeOtp")?.focus();
            return;
          }
          verificationCode = rawCode;
        }
        btn.disabled = true;
        btn.textContent = isEn() ? "Unbinding…" : "解绑中…";
        try {
          const bodyObj = verificationCode ? { verification_code: verificationCode } : {};
          await apiJson(
            `${getRelayBase()}/_veyl/devices/${encodeURIComponent(dev.device_id)}/revoke`,
            {
              method: "POST",
              headers: billingAuthHeaders(),
              body: JSON.stringify(bodyObj),
            },
          );
          if (el("billRevokeOtp")) el("billRevokeOtp").value = "";
          showMsg(el("billRevokeCodeHint"), "");
          showToast(
            isEn()
              ? `Unbound ${dev.device_name || dev.device_id} (security alert sent)`
              : `已解绑设备 ${dev.device_name || dev.device_id}（已发送安全提醒邮件）`,
          );
          await loadBillingOverview();
        } catch (e) {
          const msg =
            e.status === 402
              ? (isEn()
                  ? "Free tier allows up to 2 device replacements every 30 days. Upgrade to Pro ($15/yr Founder) for up to 10 devices and unlimited replacements."
                  : "Free 免费版 30 天内最多解绑/换绑 2 次设备。升级 Founder/Pro 可解锁最多 10 台设备与不限次换绑。")
              : (e.message || (isEn() ? "Failed to unbind device" : "解绑失败"));
          showMsg(revErr, msg);
          showToast(msg);
          btn.disabled = false;
          btn.textContent = isEn() ? "Unbind Device" : "解绑设备";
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
    const billingMeta = entData?.billing || null;
    const tier = payload?.tier || devData?.tier || "self_hosted";
    el("billStatusCard")?.classList.remove("hidden");
    const seatSuffix =
      tier === "team" && Number(billingMeta?.seat_quantity || 1) > 1
        ? ` · ${billingMeta.seat_quantity} ${isEn() ? "seats" : "席"}`
        : "";
    el("billTierVal").textContent = `${formatTierLabel(tier, payload?.founder_seat_no)}${seatSuffix}`;

    if (tier === "free") {
      const trialExp = Number(payload?.expires_at || devData?.trial_expires_at || 0);
      const writeOk = payload?.quotas?.cloud_write_allowed ?? devData?.cloud_write_allowed ?? true;
      if (trialExp > 0) {
        const daysLeft = Math.max(0, Math.ceil((trialExp * 1000 - Date.now()) / 86400000));
        el("billExpiryVal").textContent = writeOk
          ? (isEn()
              ? `60d cloud trial until ${formatUnixDate(trialExp)} (${daysLeft}d left)`
              : `60 天云同步免费体验至 ${formatUnixDate(trialExp)}（剩余 ${daysLeft} 天）`)
          : (isEn()
              ? `60d cloud trial ended ${formatUnixDate(trialExp)} (read-only · local & self-host free forever)`
              : `60 天云体验已到期（${formatUnixDate(trialExp)} · 云端只读，本地与自建永久免费）`);
      } else {
        el("billExpiryVal").textContent = isEn()
          ? "60-day Free Cloud Trial (local & self-host free forever)"
          : "官方云同步 60 天免费体验（本地与自建永久免费）";
      }
    } else if (payload?.expires_at) {
      const cancelNote = billingMeta?.cancel_at_period_end
        ? (isEn() ? " · Cancels at period end" : " · 已取消续费，到期后降级")
        : "";
      el("billExpiryVal").textContent = `${formatUnixDate(payload.expires_at)} (${isEn() ? "grace until" : "宽限至"} ${formatUnixDate(payload.grace_until)})${cancelNote}`;
    } else if (tier === "self_hosted") {
      el("billExpiryVal").textContent = isEn() ? "Self-hosted · Unlimited" : "开源自建 · 无期限";
    } else {
      el("billExpiryVal").textContent = isEn() ? "Free Local Core Forever" : "本地内核永久免费";
    }

    const portalBtn = el("billPortalBtn");
    if (portalBtn) {
      portalBtn.classList.toggle("hidden", !billingMeta?.has_customer_portal);
    }
    showMsg(el("billPortalError"), "");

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

    billingDevicePolicy = {
      requireOtp: Boolean(devData?.require_device_revoke_otp),
      revokesUsed30d: Number(devData?.revokes_used_30d ?? 0),
      maxRevokes30d:
        devData?.max_device_revokes_per_30d != null
          ? Number(devData.max_device_revokes_per_30d)
          : null,
    };
    el("billRevokeOtpBox")?.classList.toggle("hidden", !billingDevicePolicy.requireOtp);
    updateRevokeQuotaText();

    renderDeviceRows(devices);
    await loadDelegatedProxySection(Boolean(entData));
  }

  // Team 1-Second Revocable Delegated Proxy Console
  function syncDelegatedFormVisibility() {
    const mode = el("delInjectMode")?.value || "bearer_header";
    el("delCustomHeaderRow")?.classList.toggle("hidden", mode !== "custom_header");
    el("delQueryParamRow")?.classList.toggle("hidden", mode !== "query_param");

    const preset = el("delPolicyPreset")?.value || "readonly_get";
    const isCustom = preset === "custom_json";
    el("delSimpleRuleRow")?.classList.toggle("hidden", isCustom);
    el("delCustomRulesRow")?.classList.toggle("hidden", !isCustom);
    el("delMaxAmountCol")?.classList.toggle("hidden", preset !== "refund_cap");
  }

  el("delInjectMode")?.addEventListener("change", syncDelegatedFormVisibility);
  el("delPolicyPreset")?.addEventListener("change", syncDelegatedFormVisibility);

  el("billDelSelectTeamBtn")?.addEventListener("click", () => {
    const planSelect = el("billCheckoutPlan");
    if (planSelect) {
      planSelect.value = "team_annual";
      updateSeatQtyVisibility();
    }
    el("billCheckoutSection")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  function formatUnixDateTime(sec) {
    if (!sec) return "-";
    try {
      return new Date(Number(sec) * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";
    } catch {
      return String(sec);
    }
  }

  function renderDelegatedGrants(grants) {
    const listEl = el("billDelGrantList");
    if (!listEl) return;
    listEl.replaceChildren();

    if (!grants || grants.length === 0) {
      const empty = document.createElement("p");
      empty.className = "bill-meta bill-meta-flush";
      empty.textContent = isEn()
        ? "No delegated proxy grants issued yet. Create one above to hand out a 1-second revocable veyl_del_... token."
        : "尚未签发任何托管代理租约。可在上方创建第一条 1 秒可吊销的 veyl_del_... 令牌。";
      listEl.appendChild(empty);
      return;
    }

    for (const g of grants) {
      const row = document.createElement("div");
      row.className = "del-grant-row";

      const main = document.createElement("div");
      main.className = "del-grant-main";

      const head = document.createElement("div");
      head.className = "del-grant-head";

      const title = document.createElement("div");
      title.className = "device-title";
      title.textContent = `${g.label} · ${g.grantee_label}`;

      const badge = document.createElement("span");
      const status = g.status || (g.revoked ? "revoked" : "active");
      badge.className = `del-badge is-${status === "active" ? "active" : status === "revoked" ? "revoked" : "expired"}`;
      badge.textContent =
        status === "active"
          ? (isEn() ? "Active" : "运行中")
          : status === "revoked"
            ? (isEn() ? "Revoked" : "已吊销")
            : (isEn() ? "Expired" : "已过期");

      head.appendChild(title);
      head.appendChild(badge);

      const meta1 = document.createElement("div");
      meta1.className = "device-meta del-mono-break";
      meta1.textContent = `${g.upstream_base_url} → ${getRelayBase()}${g.proxy_path}`;

      const meta2 = document.createElement("div");
      meta2.className = "device-meta";
      const usedCount = Number(g.req_count || 0).toLocaleString();
      const limitCount = Number(g.monthly_req_limit || 0).toLocaleString();
      const lastUsed = g.last_used_at ? formatUnixDateTime(g.last_used_at) : (isEn() ? "never" : "尚未使用");
      meta2.textContent = isEn()
        ? `Month (${g.req_month}): ${usedCount} / ${limitCount} reqs · Expires: ${formatUnixDate(g.expires_at)} · Last used: ${lastUsed}`
        : `本月 (${g.req_month}) 用量: ${usedCount} / ${limitCount} 次 · 到期: ${formatUnixDate(g.expires_at)} · 最近调用: ${lastUsed}`;

      main.appendChild(head);
      main.appendChild(meta1);
      main.appendChild(meta2);
      row.appendChild(main);

      if (status === "active") {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-danger btn-sm";
        btn.textContent = isEn() ? "Revoke (<1s)" : "1 秒吊销";
        btn.addEventListener("click", async () => {
          showMsg(el("delListError"), "");
          btn.disabled = true;
          btn.textContent = isEn() ? "Revoking…" : "吊销中…";
          try {
            const res = await apiJson(
              `${getRelayBase()}/_cloud/v1/delegated/grants/${encodeURIComponent(g.grant_id)}/revoke`,
              {
                method: "POST",
                headers: billingAuthHeaders(),
                body: "{}",
              },
            );
            const ms = Number(res?.effective_ms ?? 0);
            showToast(
              isEn()
                ? `Revoked '${g.label}' instantaneously (${ms}ms · hot cache active)`
                : `已吊销「${g.label}」（${ms}ms 写入热缓存，立即 403 拦截）`,
            );
            await loadDelegatedProxySection(true);
          } catch (e) {
            showMsg(el("delListError"), e.message || "吊销失败");
            btn.disabled = false;
            btn.textContent = isEn() ? "Revoke (<1s)" : "1 秒吊销";
          }
        });
        row.appendChild(btn);
      }

      listEl.appendChild(row);
    }
  }

  function renderDelegatedAudit(entries) {
    const listEl = el("billDelAuditList");
    if (!listEl) return;
    listEl.replaceChildren();

    if (!entries || entries.length === 0) {
      const empty = document.createElement("p");
      empty.className = "bill-meta bill-meta-flush";
      empty.textContent = isEn()
        ? "No delegated proxy activity recorded yet."
        : "暂无托管代理调用或拦截审计记录。";
      listEl.appendChild(empty);
      return;
    }

    const eventLabelMap = {
      grant_created: isEn() ? "Created" : "签发租约",
      grant_revoked: isEn() ? "Revoked" : "已吊销",
      proxy_allowed: isEn() ? "Allowed" : "已放行",
      policy_denied: isEn() ? "Policy Denied" : "策略拦截",
      revoked_blocked: isEn() ? "Revoked Blocked" : "吊销拦截",
      ssrf_blocked: isEn() ? "SSRF Blocked" : "SSRF 拦截",
      quota_exceeded: isEn() ? "Quota Limit" : "超额拦截",
      subscription_blocked: isEn() ? "Plan Expired" : "套餐过期",
      expired_blocked: isEn() ? "Expired" : "租约过期",
      upstream_error: isEn() ? "Upstream Err" : "上游异常",
    };

    for (const item of entries.slice(0, 20)) {
      const row = document.createElement("div");
      row.className = "del-audit-row";

      const left = document.createElement("div");
      left.className = "del-audit-left";

      const badge = document.createElement("span");
      const okType = item.event_type === "proxy_allowed" || item.event_type === "grant_created";
      const warnType = item.event_type === "quota_exceeded" || item.event_type === "expired_blocked";
      badge.className = `del-badge ${okType ? "is-active" : warnType ? "is-expired" : "is-revoked"}`;
      badge.textContent = eventLabelMap[item.event_type] || item.event_type;

      const detail = document.createElement("span");
      detail.className = "del-audit-detail";
      const reqPart = item.http_method && item.http_path ? `${item.http_method} ${item.http_path} · ` : "";
      const codePart = item.status_code != null ? `HTTP ${item.status_code}` : "";
      const latPart = item.latency_ms != null ? ` (${item.latency_ms}ms)` : "";
      detail.textContent = `${reqPart}${codePart}${latPart} — ${item.detail}`;

      left.appendChild(badge);
      left.appendChild(detail);

      const timeEl = document.createElement("span");
      timeEl.className = "del-audit-time";
      timeEl.textContent = formatUnixDateTime(item.created_at);

      row.appendChild(left);
      row.appendChild(timeEl);
      listEl.appendChild(row);
    }
  }

  async function loadDelegatedProxySection(hasCloudEdition) {
    const card = el("billDelegatedCard");
    if (!card) return;
    if (!hasCloudEdition) {
      card.classList.add("hidden");
      return;
    }

    try {
      const resp = await fetch(`${getRelayBase()}/_cloud/v1/delegated/grants`, {
        method: "GET",
        headers: billingAuthHeaders(),
      });
      if (!resp.ok) {
        card.classList.add("hidden");
        return;
      }
      const data = await resp.json();
      card.classList.remove("hidden");

      const enabled = Boolean(data?.enabled);
      const quota = Number(data?.monthly_quota || 0);
      const pill = el("billDelQuotaPill");
      if (pill) {
        pill.textContent = enabled
          ? (isEn() ? `Quota: ${quota.toLocaleString()} reqs/mo` : `月配额：${quota.toLocaleString()} 次`)
          : (isEn() ? "Team Plan Required" : "需 Team 团队版");
        pill.classList.toggle("ok", enabled);
        pill.classList.toggle("warn", !enabled);
      }

      el("billDelUpgradeNotice")?.classList.toggle("hidden", enabled);
      el("billDelWorkspace")?.classList.toggle("hidden", !enabled && !(data?.grants?.length > 0));
      el("billDelCreateForm")?.classList.toggle("hidden", !enabled);

      renderDelegatedGrants(data?.grants || []);

      if (enabled || (data?.grants?.length || 0) > 0) {
        try {
          const auditData = await apiJson(`${getRelayBase()}/_cloud/v1/delegated/audit?limit=20`, {
            method: "GET",
            headers: billingAuthHeaders(),
          });
          renderDelegatedAudit(auditData?.entries || []);
        } catch {
          renderDelegatedAudit([]);
        }
      }
    } catch {
      card.classList.add("hidden");
    }
  }

  function buildDelegatedRulesFromForm() {
    const preset = el("delPolicyPreset")?.value || "readonly_get";
    const prefixRaw = (el("delPathPrefix")?.value || "/").trim();
    const pathPrefix = prefixRaw.startsWith("/") ? prefixRaw : `/${prefixRaw}`;

    if (preset === "readonly_get") {
      return [
        {
          methods: ["GET"],
          path_prefix: pathPrefix,
          action: "allow",
          max_ttl_sec: 0,
          body_constraints: [],
        },
      ];
    }
    if (preset === "get_and_post") {
      return [
        {
          methods: ["GET", "POST"],
          path_prefix: pathPrefix,
          action: "allow",
          max_ttl_sec: 0,
          body_constraints: [],
        },
      ];
    }
    if (preset === "refund_cap") {
      const maxAmt = Number(el("delMaxAmount")?.value || "50000");
      if (!Number.isFinite(maxAmt) || maxAmt <= 0) {
        throw new Error(isEn() ? "Enter a valid positive $.amount cap" : "请输入大于 0 的 $.amount 上限数值");
      }
      return [
        {
          methods: ["GET"],
          path_prefix: pathPrefix,
          action: "allow",
          max_ttl_sec: 0,
          body_constraints: [],
        },
        {
          methods: ["POST"],
          path_prefix: pathPrefix,
          action: "allow",
          max_ttl_sec: 0,
          body_constraints: [
            {
              json_path: "$.amount",
              max_number: maxAmt,
              min_number: 1,
            },
          ],
        },
      ];
    }
    const rawJson = (el("delCustomRulesJson")?.value || "").trim();
    if (!rawJson) {
      throw new Error(isEn() ? "Enter valid PolicyRule[] JSON" : "请输入合法的 PolicyRule[] JSON");
    }
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error(isEn() ? "Rules JSON must be a non-empty array" : "规则 JSON 必须为非空数组");
    }
    return parsed;
  }

  el("delCreateBtn")?.addEventListener("click", async () => {
    const errEl = el("delCreateError");
    const btn = el("delCreateBtn");
    showMsg(errEl, "");

    const label = (el("delLabel")?.value || "").trim();
    const granteeLabel = (el("delGrantee")?.value || "").trim();
    const upstreamBaseUrl = (el("delUpstreamUrl")?.value || "").trim();
    const upstreamSecret = el("delUpstreamSecret")?.value || "";
    const injectMode = el("delInjectMode")?.value || "bearer_header";
    const ttlDays = Math.min(365, Math.max(1, parseInt(el("delTtlDays")?.value || "30", 10) || 30));

    if (!label) {
      showMsg(errEl, isEn() ? "Please enter a grant label" : "请填写代理租约名称");
      return;
    }
    if (!upstreamBaseUrl) {
      showMsg(errEl, isEn() ? "Please enter an HTTPS upstream API URL" : "请填写上游目标 API 地址");
      return;
    }
    if (!upstreamSecret.trim()) {
      showMsg(errEl, isEn() ? "Please enter the real upstream API key" : "请填写需要托管加密的真实上游 API Key");
      return;
    }

    let rules;
    try {
      rules = buildDelegatedRulesFromForm();
    } catch (e) {
      showMsg(errEl, e.message);
      return;
    }

    const payload = {
      label,
      grantee_label: granteeLabel,
      upstream_base_url: upstreamBaseUrl,
      upstream_secret: upstreamSecret,
      inject_mode: injectMode,
      rules,
      ttl_days: ttlDays,
    };
    if (injectMode === "custom_header") {
      payload.header_name = (el("delHeaderName")?.value || "").trim();
      payload.header_prefix = el("delHeaderPrefix")?.value || "";
    } else if (injectMode === "query_param") {
      payload.query_param = (el("delQueryParam")?.value || "").trim();
    }

    btn.disabled = true;
    btn.textContent = isEn() ? "Sealing secret & issuing token…" : "正在加密封装密钥并签发令牌…";
    try {
      await ensureBillingSession();
      const res = await apiJson(`${getRelayBase()}/_cloud/v1/delegated/grants`, {
        method: "POST",
        headers: billingAuthHeaders(),
        body: JSON.stringify(payload),
      });

      const tok = res.delegated_token || "";
      const proxyFullUrl = `${getRelayBase()}${res.proxy_path || ""}`;
      const samplePath = (rules[0]?.path_prefix || "/").replace(/\/+$/, "") || "/";
      const curlCmd = `curl -H "Authorization: Bearer ${tok}" \\\n  "${proxyFullUrl}${samplePath}"`;

      lastDelegatedCreated = { token: tok, proxyFullUrl, curlCmd };
      if (el("delUpstreamSecret")) el("delUpstreamSecret").value = "";
      if (el("delLabel")) el("delLabel").value = "";
      if (el("delCreatedToken")) el("delCreatedToken").textContent = tok;
      if (el("delCreatedProxyUrl")) el("delCreatedProxyUrl").textContent = proxyFullUrl;
      if (el("delCreatedCurl")) el("delCreatedCurl").textContent = curlCmd;
      el("billDelCreatedBox")?.classList.remove("hidden");
      el("billDelCreatedBox")?.scrollIntoView({ behavior: "smooth", block: "nearest" });

      showToast(isEn() ? "Delegated token issued! Copy it now." : "代理令牌已签发，请立即复制保存");
      await loadDelegatedProxySection(true);
    } catch (e) {
      showMsg(errEl, e.message || "签发失败");
    } finally {
      btn.disabled = false;
      btn.textContent = isEn()
        ? "Issue 1-Second Revocable Token (veyl_del_...)"
        : "签发 1 秒可吊销代理令牌 (veyl_del_...)";
    }
  });

  el("delCopyTokenBtn")?.addEventListener("click", async () => {
    if (!lastDelegatedCreated?.token) return;
    try {
      await navigator.clipboard.writeText(lastDelegatedCreated.token);
      showToast(isEn() ? "Delegated token copied" : "代理令牌已复制到剪贴板");
    } catch {
      showToast(isEn() ? "Copy failed — copy manually" : "请手动复制上方令牌");
    }
  });

  el("delCopyCurlBtn")?.addEventListener("click", async () => {
    if (!lastDelegatedCreated?.curlCmd) return;
    try {
      await navigator.clipboard.writeText(lastDelegatedCreated.curlCmd);
      showToast(isEn() ? "curl example copied" : "curl 调用示例已复制");
    } catch {
      showToast(isEn() ? "Copy failed — copy manually" : "请手动复制上方 curl 命令");
    }
  });

  el("delDismissCreatedBtn")?.addEventListener("click", () => {
    lastDelegatedCreated = null;
    if (el("delCreatedToken")) el("delCreatedToken").textContent = "-";
    if (el("delCreatedCurl")) el("delCreatedCurl").textContent = "";
    el("billDelCreatedBox")?.classList.add("hidden");
  });

  el("billDelRefreshBtn")?.addEventListener("click", async () => {
    try {
      await ensureBillingSession();
      await loadDelegatedProxySection(true);
      showToast(isEn() ? "Delegated proxy grants refreshed" : "托管代理与审计流水已刷新");
    } catch (e) {
      showToast(e.message);
    }
  });

  el("billRevokeSendCodeBtn")?.addEventListener("click", async () => {
    const errEl = el("billRevokeError");
    const hintEl = el("billRevokeCodeHint");
    const btn = el("billRevokeSendCodeBtn");
    showMsg(errEl, "");
    showMsg(hintEl, "");
    btn.disabled = true;
    btn.textContent = isEn() ? "Sending…" : "发送中…";
    try {
      const sess = await ensureBillingSession();
      const res = await apiJson(`${getRelayBase()}/_veyl/auth/send-code`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: sess.email, purpose: "revoke_device" }),
      });
      const cooldown = Number(res?.cooldown_sec || 60);
      showMsg(
        hintEl,
        isEn()
          ? `6-digit unbind verification code sent to ${sess.email} (valid 10 min).`
          : `已向 ${sess.email} 发送 6 位设备解绑验证码（10 分钟内有效）。`,
      );
      el("billRevokeOtp")?.focus();
      let left = cooldown;
      btn.textContent = `${left}s`;
      if (revokeCodeTimer) clearInterval(revokeCodeTimer);
      revokeCodeTimer = setInterval(() => {
        left -= 1;
        if (left <= 0) {
          clearInterval(revokeCodeTimer);
          revokeCodeTimer = null;
          btn.disabled = false;
          btn.textContent = isEn() ? "Send Unbind Code" : "获取解绑验证码";
        } else {
          btn.textContent = `${left}s`;
        }
      }, 1000);
    } catch (e) {
      showMsg(errEl, e.message);
      btn.disabled = false;
      btn.textContent = isEn() ? "Send Unbind Code" : "获取解绑验证码";
    }
  });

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
      showToast(isEn() ? "Plan and devices refreshed" : "套餐与设备状态已刷新");
    } catch (e) {
      showToast(e.message);
    }
  });

  el("billPortalBtn")?.addEventListener("click", async () => {
    const errEl = el("billPortalError");
    const btn = el("billPortalBtn");
    showMsg(errEl, "");
    btn.disabled = true;
    btn.textContent = isEn() ? "Opening billing portal…" : "正在打开订阅管理…";
    try {
      await ensureBillingSession();
      const res = await apiJson(`${getRelayBase()}/_cloud/v1/billing/portal`, {
        method: "POST",
        headers: billingAuthHeaders(),
        body: "{}",
      });
      const portalUrl = res?.portal?.portal_url;
      if (!portalUrl) {
        throw new Error(isEn() ? "Billing portal URL missing" : "未收到订阅管理链接");
      }
      window.location.assign(portalUrl);
    } catch (e) {
      showMsg(errEl, e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = isEn() ? "Manage Subscription / Invoices" : "管理订阅 / 发票";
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
    const rawSeats = parseInt(el("billSeatQty")?.value || "1", 10);
    const seatQuantity = planCode.startsWith("team_")
      ? Math.min(500, Math.max(1, Number.isFinite(rawSeats) ? rawSeats : 1))
      : 1;
    btn.disabled = true;
    btn.textContent = isEn() ? "Creating secure checkout session…" : "正在创建安全结账会话…";
    try {
      const sess = await ensureBillingSession();
      try {
        sessionStorage.setItem("kuropass_last_checkout_email", sess.email);
      } catch {}
      const cleanBase = `${window.location.origin}${window.location.pathname}`;
      const successParams = new URLSearchParams({
        lang: portalLang,
        checkout: "success",
        plan: planCode,
      });
      const cancelParams = new URLSearchParams({
        lang: portalLang,
        plan: planCode,
      });
      const res = await apiJson(`${getRelayBase()}/_cloud/v1/billing/checkout`, {
        method: "POST",
        headers: billingAuthHeaders(),
        body: JSON.stringify({
          plan_code: planCode,
          provider,
          currency: "USD",
          seat_quantity: seatQuantity,
          success_url: `${cleanBase}?${successParams.toString()}#billing`,
          cancel_url: `${cleanBase}?${cancelParams.toString()}#billing`,
        }),
      });
      const checkoutUrl = res?.checkout?.checkout_url;
      if (!checkoutUrl) {
        throw new Error(isEn() ? "Checkout URL missing from relay response" : "未收到有效结账跳转地址");
      }
      window.location.assign(checkoutUrl);
    } catch (e) {
      const msg = e.status === 404 || e.status === 503
        ? (isEn()
            ? `${provider.toUpperCase()} checkout is not configured on this relay. Redeem a voucher below or visit pricing.html.`
            : `当前节点尚未配置 ${provider.toUpperCase()} 在线收款环境变量，请先用下方 M0 兑换码激活或查看 pricing.html。`)
        : e.message;
      showMsg(errEl, msg);
    } finally {
      btn.disabled = false;
      btn.textContent = isEn() ? "Proceed to Secure Checkout (USD)" : "前往海外官方结账 (USD)";
    }
  });

  applyPortalLanguage();
  probeRelay();
})();
