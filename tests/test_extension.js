#!/usr/bin/env node
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const contentPath = path.resolve(__dirname, "..", "browser-extension", "content.js");
const contentSrc = fs.readFileSync(contentPath, "utf8");

function makeHarness({
  hostname = "example.com",
  title = "Example",
  url = "https://example.com/login",
  ignoredHosts = [],
  locked = false,
  matches = null,
  getCodeResponse = null,
} = {}) {
  const listeners = new Map();
  let messageListener = null;
  let mutationCallback = null;
  const sentMessages = [];
  const storageData = { ignoredHosts: ignoredHosts.slice() };
  const storageListeners = [];
  let rectCalls = 0;
  const defaultMatches = matches !== null
    ? matches
    : [{ id: "0123456789abcdef", issuer: "GitHub", label: "a@b.com", score: 80, hostMatched: hostname === "github.com" }];

  class MockElement {
    constructor(tagName, attrs = {}, text = "") {
      this.tagName = tagName.toUpperCase();
      this.nodeType = 1;
      this.attrs = { ...attrs };
      this.children = [];
      this.parentElement = null;
      this.isConnected = true;
      this.disabled = false;
      this.readOnly = false;
      this.value = attrs.value || "";
      this.id = attrs.id || "";
      this.name = attrs.name || "";
      this.placeholder = attrs.placeholder || "";
      this.type = attrs.type || (this.tagName === "INPUT" ? "text" : "");
      this.className = attrs.class || "";
      this._text = text;
      this.style = {};
      this.shadowRoot = null;
      this._listeners = new Map();
    }
    get textContent() {
      return this._text + this.children.map((c) => c.textContent).join(" ");
    }
    set textContent(v) {
      this._text = String(v);
      this.children = [];
    }
    get innerText() {
      return this.textContent;
    }
    get firstChild() {
      return this.children[0] || null;
    }
    appendChild(child) {
      child.parentElement = this;
      child.isConnected = this.isConnected;
      this.children.push(child);
      return child;
    }
    removeChild(child) {
      this.children = this.children.filter((c) => c !== child);
      child.parentElement = null;
      child.isConnected = false;
    }
    remove() {
      if (this.parentElement) this.parentElement.removeChild(this);
      this.isConnected = false;
    }
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "name") this.name = String(v);
      if (k === "type") this.type = String(v);
    }
    getAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
    }
    attachShadow() {
      this.shadowRoot = new MockElement("shadow-root");
      return this.shadowRoot;
    }
    getClientRects() {
      return [{ width: 100, height: 24 }];
    }
    getBoundingClientRect() {
      rectCalls++;
      return { left: 10, top: 20, bottom: 44, width: 100, height: 24 };
    }
    closest(selector) {
      const tags = selector.split(",").map((s) => s.trim().toLowerCase());
      let cur = this;
      while (cur) {
        for (const sel of tags) {
          if (sel === "[role='dialog']" && cur.getAttribute("role") === "dialog") return cur;
          if (sel === "[role='group']" && cur.getAttribute("role") === "group") return cur;
          if (cur.tagName.toLowerCase() === sel) return cur;
        }
        cur = cur.parentElement;
      }
      return null;
    }
    querySelectorAll(selector) {
      const wantTag = selector.split(",")[0].split("[")[0].trim().toUpperCase();
      const out = [];
      const walk = (node) => {
        for (const ch of node.children) {
          if (!wantTag || ch.tagName === wantTag) {
            if (selector.includes("maxlength") || !selector.includes("[")) {
              out.push(ch);
            }
          }
          walk(ch);
        }
      };
      walk(this);
      return out;
    }
    querySelector(selector) {
      if (selector.startsWith("label[for=")) {
        const m = selector.match(/label\[for="(.+)"\]/);
        if (m) {
          const all = this.querySelectorAll("label");
          return all.find((l) => l.getAttribute("for") === m[1]) || null;
        }
      }
      return this.querySelectorAll(selector)[0] || null;
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    dispatchEvent(ev) {
      const fns = this._listeners.get(ev.type) || [];
      for (const fn of fns) fn(ev);
    }
    focus() {
      doc.activeElement = this;
    }
    click() {
      this.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {} });
    }
  }

  const rootEl = new MockElement("html");
  const bodyEl = new MockElement("body");
  rootEl.appendChild(bodyEl);

  const doc = {
    documentElement: rootEl,
    body: bodyEl,
    title,
    hidden: false,
    activeElement: bodyEl,
    createElement: (tag) => new MockElement(tag),
    querySelectorAll: (sel) => rootEl.querySelectorAll(sel),
    querySelector: (sel) => rootEl.querySelector(sel),
    getElementById: (id) => rootEl.querySelectorAll("*").find((e) => e.id === id) || null,
    addEventListener: (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };

  let timers = [];
  let timerIdCounter = 0;

  const win = {
    document: doc,
    location: { href: url, origin: `https://${hostname}`, hostname },
    innerWidth: 1280,
    innerHeight: 800,
    CSS: { escape: (s) => String(s) },
    Event: class { constructor(type) { this.type = type; } },
    KeyboardEvent: class { constructor(type) { this.type = type; } },
    HTMLInputElement: { prototype: {} },
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    MutationObserver: class {
      constructor(cb) { mutationCallback = cb; }
      observe() {}
    },
    setTimeout: (fn, ms) => {
      const id = ++timerIdCounter;
      timers.push({ id, fn, ms, cancelled: false });
      return id;
    },
    clearTimeout: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cancelled = true;
    },
    chrome: {
      storage: {
        local: {
          get: (_def, cb) => cb({ ignoredHosts: storageData.ignoredHosts.slice() }),
          set: (obj) => {
            if (obj.ignoredHosts) storageData.ignoredHosts = obj.ignoredHosts.slice();
          },
        },
        onChanged: {
          addListener: (fn) => storageListeners.push(fn),
        },
      },
      runtime: {
        sendMessage: async (msg) => {
          sentMessages.push(msg);
          if (msg.type === "otp-context") {
            return {
              ok: true,
              locked,
              matches: locked ? [] : defaultMatches,
            };
          }
          if (msg.type === "get-code") {
            if (typeof getCodeResponse === "function") return getCodeResponse(msg);
            return getCodeResponse || { ok: true, code: "287082" };
          }
          return { ok: true };
        },
        onMessage: {
          addListener: (fn) => { messageListener = fn; },
        },
      },
    },
  };
  win.window = win;
  win.self = win;

  vm.runInNewContext(contentSrc, win, { filename: contentPath });

  return {
    win,
    doc,
    bodyEl,
    MockElement,
    sentMessages,
    storageData,
    getRectCalls: () => rectCalls,
    resetRectCalls: () => { rectCalls = 0; },
    triggerMutations: (muts) => mutationCallback && mutationCallback(muts),
    sendMessage: (msg) => new Promise((resolve) => {
      let asyncFlag = false;
      asyncFlag = messageListener(msg, {}, resolve);
      if (!asyncFlag) {
        // already resolved synchronously
      }
    }),
    flushTimers: async () => {
      for (let guard = 0; guard < 20; guard++) {
        const pending = timers.filter((t) => !t.cancelled);
        if (!pending.length) break;
        timers = [];
        for (const t of pending) {
          if (!t.cancelled) await t.fn();
        }
      }
    },
  };
}

async function runTests() {
  // 1. BUG-02: Wrapper div per digit IS detected when context says "Verification code"
  {
    const h = makeHarness({ hostname: "github.com", title: "Verify" });
    const form = new h.MockElement("form", {}, "Enter your verification code");
    for (let i = 0; i < 6; i++) {
      const wrap = new h.MockElement("div");
      wrap.appendChild(new h.MockElement("input", { maxlength: "1", type: "text" }));
      form.appendChild(wrap);
    }
    h.bodyEl.appendChild(form);
    const ctx = await h.sendMessage({ type: "get-page-context" });
    assert.strictEqual(ctx.hasOtpField, true, "wrapped 6-digit OTP should be detected");
    assert.strictEqual(ctx.digits, 6);
  }

  // 2. BUG-02: Generic 6-field postal code form is NOT detected without forcePrompt
  {
    const h = makeHarness({ hostname: "shop.example.com", title: "Shipping address" });
    const form = new h.MockElement("form", {}, "Enter postal code");
    const inputs = [];
    for (let i = 0; i < 6; i++) {
      const wrap = new h.MockElement("div");
      const inp = new h.MockElement("input", { maxlength: "1", type: "text" });
      inputs.push(inp);
      wrap.appendChild(inp);
      form.appendChild(wrap);
    }
    h.bodyEl.appendChild(form);
    inputs[0].focus();
    const ctx = await h.sendMessage({ type: "get-page-context" });
    assert.strictEqual(ctx.hasOtpField, false, "postal code 6-box form must not auto-detect");
  }

  // 3. PERF-04: Non-input DOM mutations do NOT trigger layout reads
  {
    const h = makeHarness({ hostname: "chat.example.com", title: "Chat" });
    await h.flushTimers();
    h.resetRectCalls();
    const msgDiv = new h.MockElement("div", {}, "New chat message");
    h.triggerMutations([{ target: h.bodyEl, addedNodes: [msgDiv], removedNodes: [] }]);
    await h.flushTimers();
    assert.strictEqual(h.getRectCalls(), 0, "non-input mutations should not call getBoundingClientRect");
  }

  // 4. FEAT-01: Prompt shows hostname + warning on mismatch + "Never ask on this site" persists
  {
    const h = makeHarness({ hostname: "phish.example", title: "Login" });
    const form = new h.MockElement("form", {}, "Verification code");
    const otp = new h.MockElement("input", { autocomplete: "one-time-code" });
    form.appendChild(otp);
    h.bodyEl.appendChild(form);
    otp.focus();
    await h.sendMessage({ type: "trigger-fill-prompt" });
    const hostEl = h.doc.documentElement.children.find((c) => c.getAttribute("data-omarchy-auth-prompt") === "1");
    assert.ok(hostEl, "prompt host should be rendered");
    const text = hostEl.shadowRoot.textContent;
    assert.ok(text.includes("phish.example"), "prompt should show hostname");
    assert.ok(text.includes("unverified host"), "prompt should warn on host mismatch");
    const ignoreBtn = hostEl.shadowRoot.querySelectorAll("button").find((b) => b.textContent.includes("Never ask"));
    assert.ok(ignoreBtn, "Never ask button should exist");
    ignoreBtn.click();
    assert.ok(h.storageData.ignoredHosts.includes("phish.example"), "ignored host should be stored");
  }

  // 5. BUG-13: Fill toast timer does not remove a newer prompt
  {
    const h = makeHarness({ hostname: "github.com", title: "2FA" });
    const inp1 = new h.MockElement("input", { autocomplete: "one-time-code", id: "otp1" });
    const inp2 = new h.MockElement("input", { autocomplete: "one-time-code", id: "otp2" });
    h.bodyEl.appendChild(inp1);
    h.bodyEl.appendChild(inp2);
    inp1.focus();
    await h.sendMessage({ type: "fill-otp", code: "123456" });
    // Now immediately trigger a prompt on inp2 before 1.8s toast timer fires
    inp2.focus();
    await h.sendMessage({ type: "trigger-fill-prompt" });
    await h.flushTimers();
    const hostEl = h.doc.documentElement.children.find((c) => c.getAttribute("data-omarchy-auth-prompt") === "1");
    assert.ok(hostEl && hostEl.isConnected, "new prompt should not be removed by stale toast timer");
  }

  const settleTimers = async (h) => {
    await h.flushTimers();
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
  };

  // 6. Auto-fill on detection: enters the code without clicking the prompt
  {
    const h = makeHarness({ hostname: "github.com", title: "2FA" });
    const form = new h.MockElement("form", {}, "Verification code");
    const otp = new h.MockElement("input", { autocomplete: "one-time-code" });
    form.appendChild(otp);
    h.bodyEl.appendChild(form);
    await settleTimers(h);
    assert.strictEqual(otp.value, "287082", "single confident match should auto-fill on detection");
    const getCodeMsgs = h.sentMessages.filter((m) => m.type === "get-code");
    assert.strictEqual(getCodeMsgs.length, 1, "auto-fill should request the code once");
    const hostEl = h.doc.documentElement.children.find((c) => c.getAttribute("data-omarchy-auth-prompt") === "1");
    assert.ok(hostEl && hostEl.shadowRoot.textContent.includes("Filled GitHub"), "auto-fill should show a toast");
    assert.strictEqual(hostEl.shadowRoot.querySelectorAll("button").length, 0, "successful auto-fill should not show manual buttons");

    // A follow-up scan must not overwrite/refill the already filled field.
    h.triggerMutations([{ target: otp, addedNodes: [], removedNodes: [] }]);
    await settleTimers(h);
    assert.strictEqual(otp.value, "287082");
    assert.strictEqual(h.sentMessages.filter((m) => m.type === "get-code").length, 1, "already filled field should not refill");
  }

  // 7. Locked vault falls back to the manual Unlock & Fill button
  {
    const h = makeHarness({ hostname: "github.com", title: "2FA", locked: true });
    const form = new h.MockElement("form", {}, "Verification code");
    const otp = new h.MockElement("input", { autocomplete: "one-time-code" });
    form.appendChild(otp);
    h.bodyEl.appendChild(form);
    otp.focus();
    await settleTimers(h);
    assert.strictEqual(otp.value, "", "locked vault must not auto-fill");
    const hostEl = h.doc.documentElement.children.find((c) => c.getAttribute("data-omarchy-auth-prompt") === "1");
    assert.ok(hostEl, "manual prompt should appear when locked");
    const text = hostEl.shadowRoot.textContent;
    assert.ok(text.includes("Authenticator Locked"));
    assert.ok(hostEl.shadowRoot.querySelectorAll("button").some((b) => b.textContent.includes("Unlock & Fill")));
  }

  // 8. Ambiguous matches fall back to manual account selection
  {
    const h = makeHarness({
      hostname: "github.com",
      title: "2FA",
      matches: [
        { id: "0123456789abcdef", issuer: "GitHub", label: "work@acme.com", score: 80, hostMatched: true },
        { id: "fedcba9876543210", issuer: "GitHub", label: "personal@me.com", score: 80, hostMatched: true },
      ],
    });
    const form = new h.MockElement("form", {}, "Verification code");
    const otp = new h.MockElement("input", { autocomplete: "one-time-code" });
    form.appendChild(otp);
    h.bodyEl.appendChild(form);
    otp.focus();
    await settleTimers(h);
    assert.strictEqual(otp.value, "", "ambiguous matches must not auto-fill");
    const hostEl = h.doc.documentElement.children.find((c) => c.getAttribute("data-omarchy-auth-prompt") === "1");
    assert.ok(hostEl && hostEl.isConnected, "manual prompt should appear for ambiguous matches");
    assert.ok(hostEl.shadowRoot.querySelectorAll("button").some((b) => b.textContent.includes("Fill GitHub")));
  }

  // 9. Failed automatic code fetch falls back to the manual Fill button
  {
    const h = makeHarness({
      hostname: "github.com",
      title: "2FA",
      getCodeResponse: { ok: false, error: { code: "fill_failed" } },
    });
    const form = new h.MockElement("form", {}, "Verification code");
    const otp = new h.MockElement("input", { autocomplete: "one-time-code" });
    form.appendChild(otp);
    h.bodyEl.appendChild(form);
    otp.focus();
    await settleTimers(h);
    assert.strictEqual(otp.value, "", "failed auto-fill must not change the field");
    const hostEl = h.doc.documentElement.children.find((c) => c.getAttribute("data-omarchy-auth-prompt") === "1");
    assert.ok(hostEl && hostEl.isConnected, "manual prompt should appear when auto-fill fails");
    assert.ok(hostEl.shadowRoot.querySelectorAll("button").some((b) => b.textContent.includes("Fill GitHub")));
  }

  // 10. Existing user input is never overwritten by auto-fill
  {
    const h = makeHarness({ hostname: "github.com", title: "2FA" });
    const form = new h.MockElement("form", {}, "Verification code");
    const otp = new h.MockElement("input", { autocomplete: "one-time-code", value: "999999" });
    form.appendChild(otp);
    h.bodyEl.appendChild(form);
    await settleTimers(h);
    assert.strictEqual(otp.value, "999999", "auto-fill should not overwrite existing user input");
    assert.strictEqual(h.sentMessages.filter((m) => m.type === "get-code").length, 0);
  }

  console.log(JSON.stringify({ extension_tests: 10, failed: 0 }));
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
