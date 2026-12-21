const HOST_NAME = "com.kuropass.native";

let nativePort = null;
let nextReqId = 1;
const pendingRequests = new Map();

function ensurePort() {
  if (nativePort) return nativePort;
  const port = chrome.runtime.connectNative(HOST_NAME);
  port.onMessage.addListener((msg) => {
    const id = msg?.id;
    const entry = pendingRequests.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    pendingRequests.delete(id);
    if (msg.ok) {
      entry.resolve(msg.data ?? {});
    } else {
      entry.reject(new Error(msg.error || "Native host error"));
    }
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError?.message || "KuroPass Native Host 已断开，请确认已运行 `kuropass install-chrome-host`";
    for (const entry of pendingRequests.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(err));
    }
    pendingRequests.clear();
    nativePort = null;
  });
  nativePort = port;
  return port;
}

function nativeRpc(cmd, args = {}) {
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = ensurePort();
    } catch (e) {
      reject(e);
      return;
    }
    const id = nextReqId++;
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      reject(new Error(`Native host 超时 (${cmd})`));
    }, 12000);
    pendingRequests.set(id, { resolve, reject, timer });
    try {
      port.postMessage({ id, cmd, args });
    } catch (e) {
      clearTimeout(timer);
      pendingRequests.delete(id);
      nativePort = null;
      reject(e);
    }
  });
}

async function refreshBadgeForTab(tab) {
  if (!tab?.id) return;
  const url = tab.url || "";
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    await chrome.action.setBadgeText({ tabId: tab.id, text: "" });
    return;
  }
  try {
    const st = await nativeRpc("status");
    if (!st.unlocked) {
      await chrome.action.setBadgeText({ tabId: tab.id, text: "" });
      return;
    }
    const matched = await nativeRpc("match_url", { url });
    const count = (matched.matches || []).length;
    await chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#1D4ED8" });
    await chrome.action.setBadgeText({
      tabId: tab.id,
      text: count > 0 ? String(count) : "",
    });
  } catch {
    await chrome.action.setBadgeText({ tabId: tab.id, text: "" }).catch(() => {});
  }
}

async function getActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] || null;
}

async function fillTabWithItem(tabId, pageUrl, itemId) {
  const payload = await nativeRpc("get_fill_payload", {
    item_id: itemId,
    page_url: pageUrl,
  });
  try {
    const res = await chrome.tabs.sendMessage(tabId, {
      type: "VE_FILL_CREDS",
      payload,
    });
    return { ok: true, payload, filled: res || {} };
  } catch {
    // Re-inject content.js once if tab was opened before extension install/reload
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ["content.js"],
    });
    const res = await chrome.tabs.sendMessage(tabId, {
      type: "VE_FILL_CREDS",
      payload,
    });
    return { ok: true, payload, filled: res || {} };
  }
}

async function fillTabOtp(tabId, code) {
  try {
    return await chrome.tabs.sendMessage(tabId, { type: "VE_FILL_OTP", code });
  } catch {
    await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] });
    return chrome.tabs.sendMessage(tabId, { type: "VE_FILL_OTP", code });
  }
}

async function fillTabPassword(tabId, password) {
  try {
    return await chrome.tabs.sendMessage(tabId, { type: "VE_FILL_PASSWORD_ONLY", password });
  } catch {
    await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] });
    return chrome.tabs.sendMessage(tabId, { type: "VE_FILL_PASSWORD_ONLY", password });
  }
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await refreshBadgeForTab(tab);
  } catch {}
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" || changeInfo.url) {
    await refreshBadgeForTab(tab);
  }
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "quick-autofill") return;
  const tab = await getActiveTab();
  if (!tab?.id || !tab.url) return;
  try {
    const matched = await nativeRpc("match_url", { url: tab.url });
    const first = (matched.matches || [])[0];
    if (first) {
      await fillTabWithItem(tab.id, tab.url, first.item_id);
    }
  } catch {}
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "VE_RPC": {
        const data = await nativeRpc(msg.cmd, msg.args || {});
        if (msg.cmd === "unlock" || msg.cmd === "lock" || msg.cmd === "save_login") {
          const tab = await getActiveTab();
          if (tab) await refreshBadgeForTab(tab);
        }
        return { ok: true, data };
      }
      case "VE_FILL_ACTIVE_ITEM": {
        const tab = await getActiveTab();
        if (!tab?.id) throw new Error("未找到活动标签页");
        return await fillTabWithItem(tab.id, tab.url || "", msg.itemId);
      }
      case "VE_FILL_ACTIVE_OTP": {
        const tab = await getActiveTab();
        if (!tab?.id) throw new Error("未找到活动标签页");
        const res = await fillTabOtp(tab.id, msg.code);
        return { ok: true, filled: res };
      }
      case "VE_FILL_ACTIVE_PASSWORD": {
        const tab = await getActiveTab();
        if (!tab?.id) throw new Error("未找到活动标签页");
        const res = await fillTabPassword(tab.id, msg.password);
        return { ok: true, filled: res };
      }
      case "VE_INLINE_MATCH": {
        const url = sender.tab?.url || msg.url || "";
        const st = await nativeRpc("status");
        if (!st.unlocked) {
          return { ok: true, unlocked: false, initialized: st.initialized, matches: [] };
        }
        const matched = await nativeRpc("match_url", { url });
        return { ok: true, unlocked: true, matches: matched.matches || [] };
      }
      case "VE_INLINE_FILL": {
        const tabId = sender.tab?.id;
        const pageUrl = sender.tab?.url || "";
        if (!tabId) throw new Error("Missing sender tab");
        const payload = await nativeRpc("get_fill_payload", {
          item_id: msg.itemId,
          page_url: pageUrl,
        });
        return { ok: true, payload };
      }
      case "VE_CAPTURE_SUBMIT": {
        const tabId = sender.tab?.id;
        if (!tabId || !msg.password) return { ok: false };
        const key = `pending_${tabId}`;
        await chrome.storage.session.set({
          [key]: {
            url: msg.url || sender.tab?.url || "",
            title: msg.title || sender.tab?.title || "",
            username: msg.username || "",
            password: msg.password,
            ts: Date.now(),
          },
        });
        // Check if already stored with identical username to avoid noisy banner
        let alreadyExact = false;
        try {
          const m = await nativeRpc("match_url", { url: msg.url || "" });
          const matches = m.matches || [];
          alreadyExact = matches.some(
            (it) => (it.username || "").toLowerCase() === (msg.username || "").toLowerCase()
          );
        } catch {}
        return { ok: true, suggestBanner: !alreadyExact };
      }
      case "VE_GET_PENDING_SAVE": {
        const tab = await getActiveTab();
        if (!tab?.id) return { ok: true, pending: null };
        const key = `pending_${tab.id}`;
        const got = await chrome.storage.session.get(key);
        const pending = got[key] || null;
        if (pending && Date.now() - pending.ts > 5 * 60 * 1000) {
          await chrome.storage.session.remove(key);
          return { ok: true, pending: null };
        }
        return { ok: true, pending };
      }
      case "VE_DISMISS_PENDING_SAVE": {
        const tabId = sender.tab?.id || (await getActiveTab())?.id;
        if (tabId) {
          await chrome.storage.session.remove(`pending_${tabId}`);
        }
        return { ok: true };
      }
      default:
        return { ok: false, error: "Unknown message type" };
    }
  })()
    .then(sendResponse)
    .catch((e) => sendResponse({ ok: false, error: e?.message || String(e) }));
  return true;
});
