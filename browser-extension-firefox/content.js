(() => {
  if (window.__omarchyAuthInitialized) return;
  window.__omarchyAuthInitialized = true;

  const OTP_ATTR_RE = /\b(?:otp|totp|2fa|mfa|two[-_ ]?factor|auth[-_ ]?code|verification[-_ ]?code|security[-_ ]?code|passcode|one[-_ ]?time|app_otp|totppin|otc)\b/i;
  const CONTEXT_KW_RE = /\b(?:2fa|mfa|totp|otp|two[- ]?factor|authenticator|verification\s+code|security\s+code|one[- ]?time|passcode|6[- ]digit|8[- ]digit)\b/i;
  const IGNORED_TYPES = new Set(["hidden", "checkbox", "radio", "submit", "button", "reset", "file", "image", "range", "color", "date", "email", "url", "search"]);
  const MIN_SCAN_INTERVAL_MS = 900;

  let promptHost = null;
  let promptShadow = null;
  let promptMode = "";
  let promptToken = 0;
  let toastTimer = null;

  let activeTargets = [];
  let activeMatches = [];
  let activeLocked = false;
  let autoFilledTargets = new WeakSet();
  let autoFillInFlight = "";
  let dismissedForKey = "";
  let scanTimer = null;
  let scanIdleId = null;
  let lastScanAt = 0;
  let lastReportedSignature = "";
  let lastUrl = location.href;
  let ignoredHosts = new Set();

  function loadIgnoredHosts() {
    try {
      if (chrome && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get({ ignoredHosts: [] }, (res) => {
          if (res && Array.isArray(res.ignoredHosts)) {
            ignoredHosts = new Set(res.ignoredHosts.map((h) => String(h || "").toLowerCase()).filter(Boolean));
          }
        });
      }
    } catch (err) {}
  }

  function isCurrentSiteIgnored() {
    const host = (location.hostname || "").toLowerCase();
    return Boolean(host && ignoredHosts.has(host));
  }

  function addIgnoredSite(hostname) {
    const host = String(hostname || "").trim().toLowerCase();
    if (!host) return;
    ignoredHosts.add(host);
    try {
      if (chrome && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get({ ignoredHosts: [] }, (res) => {
          const list = Array.isArray(res && res.ignoredHosts) ? res.ignoredHosts.slice() : [];
          if (!list.includes(host)) list.push(host);
          chrome.storage.local.set({ ignoredHosts: list.slice(-200) });
        });
      }
    } catch (err) {}
  }

  try {
    if (chrome && chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, area) => {
        if (area === "local" && changes.ignoredHosts && Array.isArray(changes.ignoredHosts.newValue)) {
          ignoredHosts = new Set(changes.ignoredHosts.newValue.map((h) => String(h || "").toLowerCase()).filter(Boolean));
        }
      });
    }
  } catch (err) {}
  loadIgnoredHosts();

  function isVisible(el, visibilityCache) {
    if (!el || !el.isConnected) return false;
    if (el.disabled || el.readOnly) return false;
    if (visibilityCache && visibilityCache.has(el)) return visibilityCache.get(el);
    let visible = false;
    if (typeof el.getClientRects === "function" && el.getClientRects().length === 0) {
      visible = false;
    } else {
      const style = window.getComputedStyle(el);
      if (style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0") {
        const rect = el.getBoundingClientRect();
        visible = rect.width > 4 && rect.height > 4;
      }
    }
    if (visibilityCache) visibilityCache.set(el, visible);
    return visible;
  }

  function describedByText(el) {
    const ids = (el.getAttribute("aria-describedby") || "").trim().split(/\s+/).filter(Boolean);
    if (!ids.length) return "";
    const parts = [];
    for (const id of ids.slice(0, 4)) {
      const ref = document.getElementById(id);
      if (ref && ref.textContent) parts.push(ref.textContent.trim().slice(0, 120));
    }
    return parts.join(" ");
  }

  function attrText(el) {
    if (!el || typeof el.getAttribute !== "function") return "";
    return [
      el.getAttribute("autocomplete") || "",
      el.name || "",
      el.id || "",
      el.placeholder || "",
      el.getAttribute("aria-label") || "",
      describedByText(el),
      el.getAttribute("data-testid") || "",
      el.getAttribute("data-test") || "",
      typeof el.className === "string" ? el.className : "",
    ].join(" ");
  }

  function nearbyText(el, containerTextCache) {
    const parts = [];
    const aria = el.getAttribute("aria-label") || "";
    if (aria) parts.push(aria);
    if (el.id) {
      const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lbl) parts.push(lbl.textContent || "");
    }
    const parentLabel = el.closest ? el.closest("label") : null;
    if (parentLabel) parts.push(parentLabel.textContent || "");
    const container = (el.closest ? el.closest("form, section, [role='dialog'], main") : null) || el.parentElement;
    if (container) {
      let ctext = containerTextCache ? containerTextCache.get(container) : undefined;
      if (ctext === undefined) {
        const raw = typeof container.innerText === "string" ? container.innerText : (container.textContent || "");
        ctext = raw.slice(0, 400);
        if (containerTextCache) containerTextCache.set(container, ctext);
      }
      if (ctext) parts.push(ctext);
    }
    return parts.join(" ");
  }

  function isStrongOtpInput(el, visibilityCache, containerTextCache) {
    if (!el || el.tagName !== "INPUT") return false;
    if (!isVisible(el, visibilityCache)) return false;
    const type = (el.type || "text").toLowerCase();
    if (IGNORED_TYPES.has(type)) return false;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac === "one-time-code") return true;
    const attrs = attrText(el);
    if (type === "password") {
      return /\b(?:otp|totp|2fa|mfa|two[-_ ]?factor|otc)\b/i.test(attrs);
    }
    if (OTP_ATTR_RE.test(attrs)) return true;
    const maxLen = Number(el.getAttribute("maxlength"));
    const inputMode = (el.getAttribute("inputmode") || "").toLowerCase();
    if ((maxLen === 6 || maxLen === 8 || inputMode === "numeric" || type === "tel" || type === "number")
        && CONTEXT_KW_RE.test(nearbyText(el, containerTextCache))) {
      return true;
    }
    return false;
  }

  function hasSplitOtpSignal(box, group, containerTextCache) {
    if (group.some((g) => (g.getAttribute("autocomplete") || "").toLowerCase() === "one-time-code")) {
      return true;
    }
    if (group.some((g) => OTP_ATTR_RE.test(attrText(g)))) {
      return true;
    }
    if (OTP_ATTR_RE.test(attrText(box))) {
      return true;
    }
    const formOrBox = (box.closest ? box.closest("form, fieldset, [role='dialog'], section") : null) || box;
    let boxText = containerTextCache ? containerTextCache.get(formOrBox) : undefined;
    if (boxText === undefined) {
      const raw = typeof formOrBox.innerText === "string" ? formOrBox.innerText : (formOrBox.textContent || "");
      boxText = raw.slice(0, 500);
      if (containerTextCache) containerTextCache.set(formOrBox, boxText);
    }
    const ctx = `${attrText(formOrBox)} ${boxText} ${document.title || ""}`;
    return CONTEXT_KW_RE.test(ctx);
  }

  function findSplitOtpGroup(seed, forcePrompt = false, visibilityCache = null, containerTextCache = null) {
    const inputs = Array.from(document.querySelectorAll("input")).filter((el) => {
      if (!isVisible(el, visibilityCache)) return false;
      const type = (el.type || "text").toLowerCase();
      if (IGNORED_TYPES.has(type) || type === "password") return false;
      return Number(el.getAttribute("maxlength")) === 1;
    });
    if (inputs.length < 4) return null;

    // Walk up ancestors up to 3 levels and bucket by ancestor.
    const buckets = new Map();
    for (const inp of inputs) {
      let node = inp.parentElement;
      for (let depth = 1; depth <= 3 && node; depth++) {
        let entry = buckets.get(node);
        if (!entry) {
          entry = { depth, inputs: [] };
          buckets.set(node, entry);
        } else if (depth < entry.depth) {
          entry.depth = depth;
        }
        entry.inputs.push(inp);
        node = node.parentElement;
      }
    }

    const candidates = [];
    for (const [box, entry] of buckets.entries()) {
      const len = entry.inputs.length;
      if (len >= 4 && len <= 8) {
        const hasSignal = hasSplitOtpSignal(box, entry.inputs, containerTextCache);
        if (!hasSignal && !forcePrompt) continue;
        const containsSeed = Boolean(seed && entry.inputs.includes(seed));
        const preferredLen = (len === 6 || len === 8) ? 1 : 0;
        candidates.push({
          box,
          group: entry.inputs,
          depth: entry.depth,
          containsSeed,
          preferredLen,
          hasSignal,
        });
      }
    }
    if (!candidates.length) return null;
    candidates.sort((a, b) => {
      if (a.containsSeed !== b.containsSeed) return a.containsSeed ? -1 : 1;
      if (a.preferredLen !== b.preferredLen) return a.preferredLen ? -1 : 1;
      if (a.hasSignal !== b.hasSignal) return a.hasSignal ? -1 : 1;
      return a.depth - b.depth;
    });
    return candidates[0].group;
  }

  function detectOtpTargets(includeFocusedGeneric = false, checkSplit = true) {
    const active = document.activeElement;
    const visibilityCache = new WeakMap();
    const containerTextCache = new WeakMap();

    const activeIsSplitCandidate = Boolean(
      active && active.tagName === "INPUT" && Number(active.getAttribute("maxlength")) === 1
    );
    if (checkSplit || includeFocusedGeneric || activeIsSplitCandidate) {
      const split = findSplitOtpGroup(
        active && active.tagName === "INPUT" ? active : null,
        includeFocusedGeneric,
        visibilityCache,
        containerTextCache
      );
      if (split && split.length >= 4) {
        const filledLen = split.map((i) => i.value || "").join("").length;
        if (filledLen < split.length || includeFocusedGeneric) {
          return { targets: split, digits: split.length, focused: split.includes(active) };
        }
      }
    }

    const candidates = Array.from(document.querySelectorAll("input"))
      .filter((el) => isStrongOtpInput(el, visibilityCache, containerTextCache));
    if (active && candidates.includes(active)) {
      const maxLen = Number(active.getAttribute("maxlength"));
      return {
        targets: [active],
        digits: maxLen === 8 ? 8 : (maxLen === 6 ? 6 : undefined),
        focused: true,
      };
    }
    if (candidates.length > 0) {
      const target = candidates[0];
      const maxLen = Number(target.getAttribute("maxlength"));
      return {
        targets: [target],
        digits: maxLen === 8 ? 8 : (maxLen === 6 ? 6 : undefined),
        focused: active === target,
      };
    }

    if (includeFocusedGeneric && active && active.tagName === "INPUT" && isVisible(active, visibilityCache)) {
      const type = (active.type || "text").toLowerCase();
      if (!IGNORED_TYPES.has(type)) {
        return { targets: [active], digits: undefined, focused: true };
      }
    }
    return null;
  }

  function extractUsernameHint() {
    const inputs = document.querySelectorAll("input[type='email'], input[autocomplete='username'], input[name*='user' i], input[name*='email' i]");
    for (const inp of inputs) {
      const val = (inp.value || "").trim();
      if (val && val.length <= 120 && !/\s/.test(val)) return val;
    }
    const bodyText = document.body && typeof document.body.innerText === "string"
      ? document.body.innerText.slice(0, 1500)
      : "";
    const emailMatch = bodyText.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
    return emailMatch ? emailMatch[0] : "";
  }

  function buildContext(detection) {
    return {
      url: location.href,
      origin: location.origin,
      hostname: location.hostname,
      title: document.title || "",
      usernameHint: extractUsernameHint(),
      digits: detection ? detection.digits : undefined,
      hasOtpField: Boolean(detection && detection.targets.length > 0),
      hasFocusedOtp: Boolean(detection && detection.focused),
    };
  }

  function setNativeInputValue(input, value) {
    const proto = window.HTMLInputElement && window.HTMLInputElement.prototype;
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (desc && typeof desc.set === "function") {
      desc.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true, cancelable: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, cancelable: true }));
    input.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, key: value.slice(-1) || "0" }));
  }

  function fillOtpTargets(targets, code) {
    if (!targets || targets.length === 0 || !code) return false;
    const clean = String(code).trim();
    if (!clean) return false;
    if (targets.length > 1) {
      const chars = clean.split("");
      for (let i = 0; i < targets.length; i++) {
        const el = targets[i];
        el.focus();
        setNativeInputValue(el, chars[i] || "");
      }
      const last = targets[Math.min(chars.length, targets.length) - 1];
      if (last) last.focus();
      return true;
    }
    const target = targets[0];
    target.focus();
    setNativeInputValue(target, clean);
    return true;
  }

  function clearToastTimer() {
    if (toastTimer !== null) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
  }

  function removePrompt() {
    clearToastTimer();
    promptMode = "";
    promptToken += 1;
    if (promptHost && promptHost.isConnected) {
      promptHost.remove();
    }
    promptHost = null;
    promptShadow = null;
  }

  function ensurePromptContainer(anchor) {
    if (!promptHost || !promptHost.isConnected) {
      promptHost = document.createElement("div");
      promptHost.setAttribute("data-omarchy-auth-prompt", "1");
      promptHost.style.cssText = "all: initial; position: fixed; z-index: 2147483647; pointer-events: auto;";
      promptShadow = promptHost.attachShadow({ mode: "closed" });
      document.documentElement.appendChild(promptHost);
    }
    const rect = anchor.getBoundingClientRect();
    const maxW = 310;
    const left = Math.max(8, Math.min(window.innerWidth - maxW - 8, rect.left));
    const belowTop = rect.bottom + 8;
    const top = belowTop + 160 < window.innerHeight ? belowTop : Math.max(8, rect.top - 110);
    promptHost.style.left = `${Math.round(left)}px`;
    promptHost.style.top = `${Math.round(top)}px`;
  }

  function showToast(text) {
    removePrompt();
    const anchor = activeTargets[0] || document.activeElement || document.body;
    if (!anchor) return;
    ensurePromptContainer(anchor);
    promptMode = "toast";
    const token = ++promptToken;
    const wrap = document.createElement("div");
    wrap.style.cssText = "font-family: system-ui, sans-serif; font-size: 12px; font-weight: 600; color: #f8fafc; background: #0f172a; border: 1px solid #38bdf8; border-radius: 10px; padding: 8px 12px; box-shadow: 0 10px 28px rgba(0,0,0,0.45);";
    wrap.textContent = text;
    promptShadow.appendChild(wrap);
    toastTimer = setTimeout(() => {
      if (promptToken === token && promptMode === "toast") {
        removePrompt();
      }
    }, 1800);
  }

  function targetsHaveValues(targets) {
    return (targets || []).some((el) => String((el && el.value) || "").trim() !== "");
  }

  function targetsAlreadyAutoFilled(targets) {
    return Boolean(targets && targets.length > 0 && targets.every((el) => autoFilledTargets.has(el)));
  }

  function targetFillKey(acc, targets) {
    const ids = (targets || []).map((el) => `${el.id || ""}:${el.name || ""}`).join(",");
    return `${location.href}|${acc.id}|${ids}`;
  }

  function confidentAutofillMatch(matches, locked = false) {
    if (locked || !Array.isArray(matches) || matches.length === 0) return null;
    const top = matches[0];
    if (!top || !top.id || top.hostMatched === false) return null;
    const score = Number(top.score) || 0;
    if (matches.length === 1) {
      return score >= 45 ? top : null;
    }
    const secondScore = Number(matches[1] && matches[1].score) || 0;
    if (score >= 50 && score - secondScore >= 20) return top;
    return null;
  }

  async function fillAccountById(acc, targets = null) {
    if (!acc || !acc.id) return false;
    const fillTargets = Array.isArray(targets) && targets.length ? targets : activeTargets;
    if (!fillTargets || fillTargets.length === 0) return false;
    if (fillTargets.some((el) => !el || !el.isConnected)) return false;
    const href = location.href;
    const res = await chrome.runtime.sendMessage({
      type: "get-code",
      id: acc.id,
      userTriggered: true,
      hostname: location.hostname || "",
    });
    if (location.href !== href) return false;
    if (!res || !res.ok || !res.code) {
      if (res && res.error && res.error.code === "vault_locked") {
        activeLocked = true;
        renderPrompt();
      }
      return false;
    }
    if (fillTargets.some((el) => !el || !el.isConnected)) return false;
    const ok = fillOtpTargets(fillTargets, res.code);
    if (ok) {
      for (const el of fillTargets) autoFilledTargets.add(el);
      dismissedForKey = `${location.href}:${acc.id}`;
      showToast(`Filled ${acc.issuer || acc.label}`);
    }
    return ok;
  }

  function renderPrompt() {
    clearToastTimer();
    if (!activeTargets.length) {
      removePrompt();
      return;
    }
    const anchor = activeTargets[0];
    if (!isVisible(anchor)) {
      removePrompt();
      return;
    }
    ensurePromptContainer(anchor);
    promptMode = "card";
    promptToken += 1;
    while (promptShadow.firstChild) promptShadow.removeChild(promptShadow.firstChild);

    const style = document.createElement("style");
    style.textContent = `
      .card {
        font-family: system-ui, -apple-system, sans-serif;
        background: #111827;
        color: #f9fafb;
        border: 1px solid rgba(148, 163, 184, 0.35);
        border-radius: 10px;
        padding: 9px 10px;
        box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
        min-width: 240px;
        max-width: 310px;
        box-sizing: border-box;
      }
      .head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 6px;
      }
      .titleWrap {
        display: flex;
        flex-direction: column;
        min-width: 0;
      }
      .title {
        font-size: 11px;
        font-weight: 700;
        color: #93c5fd;
        letter-spacing: 0.02em;
      }
      .host {
        font-size: 10px;
        color: #9ca3af;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .host.warn {
        color: #fbbf24;
      }
      .close {
        all: unset;
        cursor: pointer;
        color: #9ca3af;
        font-size: 14px;
        line-height: 1;
        padding: 2px 4px;
        border-radius: 4px;
      }
      .close:hover { color: #fff; background: rgba(255,255,255,0.08); }
      .row {
        display: flex;
        flex-direction: column;
        gap: 5px;
      }
      .btn {
        all: unset;
        cursor: pointer;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding: 6px 9px;
        border-radius: 7px;
        background: #2563eb;
        color: #ffffff;
        font-size: 12px;
        font-weight: 600;
        box-sizing: border-box;
      }
      .btn:hover { background: #1d4ed8; }
      .btn.secondary {
        background: rgba(255, 255, 255, 0.08);
        color: #e5e7eb;
        font-weight: 500;
      }
      .btn.secondary:hover { background: rgba(255, 255, 255, 0.14); }
      .sub {
        font-size: 11px;
        font-weight: 400;
        opacity: 0.85;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        max-width: 140px;
      }
      .name {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .foot {
        margin-top: 6px;
        display: flex;
        justify-content: flex-end;
      }
      .ignoreLink {
        all: unset;
        cursor: pointer;
        font-size: 10px;
        color: #9ca3af;
      }
      .ignoreLink:hover {
        color: #e5e7eb;
        text-decoration: underline;
      }
    `;
    promptShadow.appendChild(style);

    const card = document.createElement("div");
    card.className = "card";

    const head = document.createElement("div");
    head.className = "head";
    const titleWrap = document.createElement("div");
    titleWrap.className = "titleWrap";
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = activeLocked ? "Authenticator Locked" : "Omarchy Authenticator";
    titleWrap.appendChild(title);

    const hostName = location.hostname || "";
    if (hostName) {
      const hostEl = document.createElement("div");
      const topMatch = activeMatches[0];
      const hostWarn = Boolean(!activeLocked && topMatch && topMatch.hostMatched === false);
      hostEl.className = hostWarn ? "host warn" : "host";
      hostEl.textContent = hostWarn ? `⚠ ${hostName} (unverified host)` : hostName;
      titleWrap.appendChild(hostEl);
    }

    const closeBtn = document.createElement("button");
    closeBtn.className = "close";
    closeBtn.type = "button";
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      dismissedForKey = location.href;
      removePrompt();
    });
    head.appendChild(titleWrap);
    head.appendChild(closeBtn);
    card.appendChild(head);

    const row = document.createElement("div");
    row.className = "row";

    if (activeLocked) {
      const unlockBtn = document.createElement("button");
      unlockBtn.className = "btn";
      unlockBtn.type = "button";
      unlockBtn.textContent = "Unlock & Fill";
      unlockBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        chrome.runtime.sendMessage({
          type: "open-popup",
          context: buildContext({ targets: activeTargets, focused: true }),
        });
        removePrompt();
      });
      row.appendChild(unlockBtn);
    } else {
      const shown = activeMatches.slice(0, 3);
      shown.forEach((acc, idx) => {
        const btn = document.createElement("button");
        btn.className = idx === 0 ? "btn" : "btn secondary";
        btn.type = "button";
        const name = document.createElement("span");
        name.className = "name";
        name.textContent = idx === 0 ? `Fill ${acc.issuer || acc.label}` : (acc.issuer || acc.label);
        const sub = document.createElement("span");
        sub.className = "sub";
        sub.textContent = acc.issuer && acc.label ? acc.label : "";
        btn.appendChild(name);
        if (sub.textContent) btn.appendChild(sub);
        btn.addEventListener("mousedown", (e) => e.preventDefault());
        btn.addEventListener("click", (e) => {
          e.preventDefault();
          e.stopPropagation();
          fillAccountById(acc);
        });
        row.appendChild(btn);
      });

      const chooseBtn = document.createElement("button");
      chooseBtn.className = "btn secondary";
      chooseBtn.type = "button";
      chooseBtn.textContent = shown.length > 0 ? "Other account…" : "Choose account…";
      chooseBtn.addEventListener("mousedown", (e) => e.preventDefault());
      chooseBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        chrome.runtime.sendMessage({
          type: "open-popup",
          context: buildContext({ targets: activeTargets, focused: true }),
        });
        removePrompt();
      });
      row.appendChild(chooseBtn);
    }

    card.appendChild(row);

    if (hostName) {
      const foot = document.createElement("div");
      foot.className = "foot";
      const ignoreBtn = document.createElement("button");
      ignoreBtn.className = "ignoreLink";
      ignoreBtn.type = "button";
      ignoreBtn.textContent = "Never ask on this site";
      ignoreBtn.addEventListener("mousedown", (e) => e.preventDefault());
      ignoreBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        addIgnoredSite(hostName);
        dismissedForKey = location.href;
        removePrompt();
      });
      foot.appendChild(ignoreBtn);
      card.appendChild(foot);
    }

    promptShadow.appendChild(card);
  }

  async function scanAndPrompt(forcePrompt = false, checkSplit = true) {
    if (document.hidden && !forcePrompt) return;
    if (location.href !== lastUrl) {
      lastUrl = location.href;
      dismissedForKey = "";
      lastReportedSignature = "";
      autoFilledTargets = new WeakSet();
      autoFillInFlight = "";
    }
    if (!forcePrompt && isCurrentSiteIgnored()) {
      activeTargets = [];
      removePrompt();
      return;
    }
    lastScanAt = Date.now();
    const detection = detectOtpTargets(forcePrompt, checkSplit);
    if (!detection) {
      activeTargets = [];
      if (promptMode !== "toast") removePrompt();
      return;
    }

    activeTargets = detection.targets;
    if (!forcePrompt && targetsHaveValues(activeTargets)) {
      if (promptMode === "card") removePrompt();
      return;
    }
    const ctx = buildContext(detection);
    const sig = `${ctx.url}|${ctx.hostname}|${ctx.digits || ""}|${ctx.hasFocusedOtp}`;

    if (forcePrompt || sig !== lastReportedSignature) {
      lastReportedSignature = sig;
      const res = await chrome.runtime.sendMessage({ type: "otp-context", context: ctx });
      if (!res || !res.ok) return;
      activeLocked = Boolean(res.locked);
      activeMatches = Array.isArray(res.matches) ? res.matches : [];
    }

    if (!forcePrompt && dismissedForKey === location.href) return;

    if (!forcePrompt && !activeLocked && !targetsAlreadyAutoFilled(activeTargets)) {
      const autoMatch = confidentAutofillMatch(activeMatches, activeLocked);
      if (autoMatch) {
        const fillKey = targetFillKey(autoMatch, activeTargets);
        if (autoFillInFlight === fillKey) return;
        autoFillInFlight = fillKey;
        let filled = false;
        try {
          filled = await fillAccountById(autoMatch, activeTargets);
        } finally {
          if (autoFillInFlight === fillKey) autoFillInFlight = "";
        }
        if (filled) return;
        if (location.href !== lastUrl) return;
        if (activeLocked) {
          renderPrompt();
          return;
        }
        if (!activeTargets.some((el) => el && el.isConnected)) return;
      }
    }

    if (!forcePrompt && !detection.focused && activeMatches.length === 0 && !activeLocked) return;

    renderPrompt();
  }

  function cancelPendingScan() {
    if (scanTimer !== null) {
      clearTimeout(scanTimer);
      scanTimer = null;
    }
    if (scanIdleId !== null && typeof cancelIdleCallback === "function") {
      cancelIdleCallback(scanIdleId);
      scanIdleId = null;
    }
  }

  function scheduleScan(delay = 140, checkSplit = true, immediate = false) {
    if (document.hidden) return;
    cancelPendingScan();
    const elapsed = Date.now() - lastScanAt;
    const waitMs = immediate ? delay : Math.max(delay, MIN_SCAN_INTERVAL_MS - elapsed);
    scanTimer = setTimeout(() => {
      scanTimer = null;
      if (typeof requestIdleCallback === "function" && !immediate) {
        scanIdleId = requestIdleCallback(() => {
          scanIdleId = null;
          scanAndPrompt(false, checkSplit);
        }, { timeout: 600 });
      } else {
        scanAndPrompt(false, checkSplit);
      }
    }, Math.max(0, waitMs));
  }

  function mutationContainsInput(mutation) {
    if (mutation.target && mutation.target.tagName === "INPUT") return true;
    for (const nodeList of [mutation.addedNodes, mutation.removedNodes]) {
      if (!nodeList) continue;
      for (const node of nodeList) {
        if (!node || node.nodeType !== 1) continue;
        if (node.tagName === "INPUT") return true;
        if (typeof node.querySelector === "function" && node.querySelector("input")) return true;
      }
    }
    return false;
  }

  document.addEventListener("focusin", (e) => {
    const el = e.target;
    if (!el || el.tagName !== "INPUT") return;
    if (isCurrentSiteIgnored()) return;
    if (isStrongOtpInput(el) || findSplitOtpGroup(el, false)) {
      dismissedForKey = "";
      scheduleScan(50, true, true);
    }
  }, true);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && promptHost) {
      dismissedForKey = location.href;
      removePrompt();
    }
  }, true);

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !promptHost) {
      scheduleScan(150, true, true);
    }
  });

  const observer = new MutationObserver((mutations) => {
    if (document.hidden) return;
    if (location.href !== lastUrl) {
      scheduleScan(180, true, false);
      return;
    }
    if (promptHost && promptMode === "card") return;
    let hasInputMutation = false;
    for (const m of mutations) {
      if (mutationContainsInput(m)) {
        hasInputMutation = true;
        break;
      }
    }
    if (!hasInputMutation) return;
    scheduleScan(320, true, false);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;

    if (msg.type === "get-page-context") {
      const detection = detectOtpTargets(false, true);
      sendResponse(buildContext(detection));
      return false;
    }

    if (msg.type === "fill-otp") {
      const detection = detectOtpTargets(true, true);
      const targets = detection ? detection.targets : activeTargets;
      const filled = fillOtpTargets(targets, msg.code);
      if (filled) showToast("Auto-filled 2FA code");
      sendResponse({ filled });
      return false;
    }

    if (msg.type === "trigger-fill-prompt") {
      const detection = detectOtpTargets(true, true);
      if (!detection) {
        sendResponse({ handled: false });
        return false;
      }
      activeTargets = detection.targets;
      chrome.runtime.sendMessage({ type: "otp-context", context: buildContext(detection) })
        .then((res) => {
          if (res && res.ok) {
            activeLocked = Boolean(res.locked);
            activeMatches = Array.isArray(res.matches) ? res.matches : [];
            const autoMatch = confidentAutofillMatch(activeMatches, activeLocked);
            if (autoMatch) {
              fillAccountById(autoMatch, activeTargets);
            } else {
              renderPrompt();
            }
          }
          sendResponse({ handled: true });
        });
      return true;
    }

    return false;
  });

  scheduleScan(250, true, true);
})();
