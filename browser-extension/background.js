const HOST_NAME = "com.manyeeter.authenticator";

let nativePort = null;
let requestCounter = 0;
const pendingRequests = new Map();
const lastOtpFrameByTab = new Map();

function ensureNativePort() {
  if (nativePort) return nativePort;
  try {
    nativePort = chrome.runtime.connectNative(HOST_NAME);
  } catch (err) {
    nativePort = null;
    return null;
  }

  nativePort.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "response" && msg.requestId !== undefined) {
      const entry = pendingRequests.get(msg.requestId);
      if (entry) {
        clearTimeout(entry.timer);
        pendingRequests.delete(msg.requestId);
        entry.resolve(msg);
      }
      return;
    }
    if (msg.type === "query-active-tab") {
      handleQueryActiveTab(msg.bridgeId);
      return;
    }
    if (msg.type === "fill-tab") {
      handleFillTab(msg.bridgeId, msg.tabId, msg.code);
    }
  });

  nativePort.onDisconnect.addListener(() => {
    nativePort = null;
    for (const [reqId, entry] of pendingRequests.entries()) {
      clearTimeout(entry.timer);
      pendingRequests.delete(reqId);
      entry.resolve({ ok: false, error: { code: "host_disconnected" } });
    }
  });

  return nativePort;
}

function sendToNative(payload) {
  return new Promise((resolve) => {
    const port = ensureNativePort();
    if (!port) {
      resolve({ ok: false, error: { code: "host_unavailable" } });
      return;
    }
    const requestId = ++requestCounter;
    const timer = setTimeout(() => {
      pendingRequests.delete(requestId);
      resolve({ ok: false, error: { code: "host_timeout" } });
    }, 3000);
    pendingRequests.set(requestId, { resolve, timer });
    try {
      port.postMessage({ ...payload, requestId });
    } catch (err) {
      clearTimeout(timer);
      pendingRequests.delete(requestId);
      nativePort = null;
      resolve({ ok: false, error: { code: "host_unavailable" } });
    }
  });
}

function sendBridgeReply(bridgeId, data) {
  const port = ensureNativePort();
  if (!port) return;
  try {
    port.postMessage({ type: "bridge-response", bridgeId, data });
  } catch (err) {
    nativePort = null;
  }
}

async function sendTabMessage(tabId, message, frameId) {
  try {
    const opts = typeof frameId === "number" ? { frameId } : {};
    const response = await chrome.tabs.sendMessage(tabId, message, opts);
    return response || null;
  } catch (err) {
    return null;
  }
}

async function handleQueryActiveTab(bridgeId) {
  try {
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const tab = tabs && tabs[0];
    if (!tab) {
      sendBridgeReply(bridgeId, { ok: false });
      return;
    }
    let hostname = "";
    let origin = "";
    try {
      if (tab.url) {
        const parsed = new URL(tab.url);
        hostname = parsed.hostname || "";
        origin = parsed.origin || "";
      }
    } catch (e) {}

    const baseTab = {
      tabId: tab.id,
      windowId: tab.windowId,
      url: tab.url || "",
      origin,
      hostname,
      title: tab.title || "",
      hasOtpField: false,
      hasFocusedOtp: false,
    };

    const remembered = lastOtpFrameByTab.get(tab.id);
    const frameOrder = remembered && typeof remembered.frameId === "number"
      ? (remembered.frameId === 0 ? [0] : [remembered.frameId, 0])
      : [0];

    for (const frameId of frameOrder) {
      const ctx = await sendTabMessage(tab.id, { type: "get-page-context" }, frameId);
      if (ctx && typeof ctx === "object") {
        if (ctx.hasOtpField || frameId === frameOrder[frameOrder.length - 1]) {
          sendBridgeReply(bridgeId, {
            ok: true,
            tab: {
              ...baseTab,
              ...ctx,
              tabId: tab.id,
              windowId: tab.windowId,
              url: ctx.url || baseTab.url,
              origin: ctx.origin || baseTab.origin,
              hostname: ctx.hostname || baseTab.hostname,
              title: baseTab.title || ctx.title || "",
            },
          });
          return;
        }
      }
    }

    sendBridgeReply(bridgeId, { ok: true, tab: baseTab });
  } catch (err) {
    sendBridgeReply(bridgeId, { ok: false });
  }
}

async function handleFillTab(bridgeId, tabId, code) {
  if (!tabId || !code) {
    sendBridgeReply(bridgeId, { ok: false, filled: false });
    return;
  }
  const remembered = lastOtpFrameByTab.get(tabId);
  const frameOrder = remembered && typeof remembered.frameId === "number"
    ? (remembered.frameId === 0 ? [0] : [remembered.frameId, 0])
    : [0];

  for (const frameId of frameOrder) {
    const res = await sendTabMessage(tabId, { type: "fill-otp", code: String(code) }, frameId);
    if (res && res.filled) {
      sendBridgeReply(bridgeId, { ok: true, filled: true });
      return;
    }
  }
  sendBridgeReply(bridgeId, { ok: true, filled: false });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;
  const tabId = sender && sender.tab ? sender.tab.id : undefined;
  const windowId = sender && sender.tab ? sender.tab.windowId : undefined;
  const frameId = sender && typeof sender.frameId === "number" ? sender.frameId : 0;

  if (message.type === "otp-context") {
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      const activeTab = tabs && tabs[0];
      const isActiveTab = Boolean(activeTab && tabId !== undefined && activeTab.id === tabId);
      const windowFocused = Boolean(activeTab && windowId !== undefined && activeTab.windowId === windowId);
      const ctx = {
        ...(message.context || {}),
        tabId,
        windowId,
        frameId,
        active: Boolean(sender && sender.tab && sender.tab.active),
        windowFocused,
        isActiveTab,
      };
      if (tabId !== undefined && ctx.hasOtpField) {
        lastOtpFrameByTab.set(tabId, { frameId, updatedAt: Date.now() });
      }
      sendToNative({ type: "otp-context", context: ctx }).then(sendResponse);
    });
    return true;
  }

  if (message.type === "get-code") {
    sendToNative({
      type: "get-code",
      id: message.id,
      useNext: Boolean(message.useNext),
      userTriggered: message.userTriggered === true,
      hostname: typeof message.hostname === "string" ? message.hostname : "",
    }).then(sendResponse);
    return true;
  }

  if (message.type === "add-hint") {
    sendToNative({
      type: "add-hint",
      id: message.id,
      hint: message.hint,
    }).then(sendResponse);
    return true;
  }

  if (message.type === "open-popup") {
    const ctx = {
      ...(message.context || {}),
      tabId,
      windowId,
    };
    sendToNative({ type: "open-popup", context: ctx }).then(sendResponse);
    return true;
  }

  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  lastOtpFrameByTab.delete(tabId);
});

async function triggerCommandOnActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const tab = tabs && tabs[0];
  if (!tab) return;
  const remembered = lastOtpFrameByTab.get(tab.id);
  const frameOrder = remembered && typeof remembered.frameId === "number"
    ? (remembered.frameId === 0 ? [0] : [remembered.frameId, 0])
    : [0];

  for (const frameId of frameOrder) {
    const res = await sendTabMessage(tab.id, { type: "trigger-fill-prompt" }, frameId);
    if (res && res.handled) return;
  }
  await sendToNative({
    type: "open-popup",
    context: {
      tabId: tab.id,
      windowId: tab.windowId,
      url: tab.url || "",
      title: tab.title || "",
    },
  });
}

chrome.commands.onCommand.addListener((command) => {
  if (command === "fill-otp") {
    triggerCommandOnActiveTab();
  }
});

chrome.action.onClicked.addListener(() => {
  triggerCommandOnActiveTab();
});

// Keep native port ready when browser starts or worker wakes.
ensureNativePort();
