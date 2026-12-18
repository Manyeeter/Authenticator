// Pure helpers for the authenticator widget. Everything here works on values
// that came from the helper JSON or from text fields, so it bounds and
// sanitizes them before they reach the UI.

var MAX_ACCOUNTS = 100
var MAX_LABEL = 120
var MAX_ISSUER = 80
var MAX_PERIOD = 300
var MAX_IMPORT_TEXT = 65536
var MAX_MATCH_HINTS = 12
var MAX_HINT_LEN = 80
var MAX_TAGS = 8
var MAX_TAG_LEN = 32
var MAX_NOTES = 200
var CLIPBOARD_CLEAR_CHOICES = [15, 30, 60, 120]

var SERVICE_BADGES = [
  { match: ["github"], glyph: "󰊤", color: "#6e5494" },
  { match: ["gitlab"], glyph: "󰮠", color: "#fc6d26" },
  { match: ["google", "gmail", "youtube"], glyph: "󰊭", color: "#4285f4" },
  { match: ["aws", "amazon"], glyph: "󰸏", color: "#ff9900" },
  { match: ["cloudflare"], glyph: "󰅟", color: "#f38020" },
  { match: ["discord"], glyph: "󰙯", color: "#5865f2" },
  { match: ["proton"], glyph: "󰇰", color: "#6d4aff" },
  { match: ["bitwarden"], glyph: "󰦝", color: "#175ddc" },
  { match: ["1password"], glyph: "󰌋", color: "#0094f5" },
  { match: ["steam"], glyph: "󰓓", color: "#1b6ca8" },
  { match: ["microsoft", "azure", "outlook", "office"], glyph: "󰍲", color: "#00a4ef" },
  { match: ["tailscale"], glyph: "󰖂", color: "#4c6ef5" },
  { match: ["apple", "icloud"], glyph: "󰀵", color: "#8e8e93" },
  { match: ["dropbox"], glyph: "󰇣", color: "#0061ff" },
  { match: ["slack"], glyph: "󰒱", color: "#e01e5a" },
  { match: ["reddit"], glyph: "󰑍", color: "#ff4500" },
  { match: ["twitch"], glyph: "󰕃", color: "#9146ff" },
  { match: ["docker"], glyph: "󰡨", color: "#2496ed" },
  { match: ["npm"], glyph: "󰛷", color: "#cb3837" },
  { match: ["stripe"], glyph: "󰄭", color: "#635bff" },
  { match: ["digitalocean"], glyph: "󰈸", color: "#0080ff" },
  { match: ["ssh", "linux", "arch", "ubuntu"], glyph: "󰣇", color: "#1793d1" }
]

var FALLBACK_COLORS = [
  "#3b82f6", "#8b5cf6", "#ec4899", "#f59e0b",
  "#10b981", "#06b6d4", "#6366f1", "#ef4444"
]

function applyLimits(limits) {
  if (!limits || typeof limits !== "object" || Array.isArray(limits)) return
  function posInt(val, fallback) {
    var n = Number(val)
    return (isFinite(n) && n > 0 && Math.floor(n) === n) ? n : fallback
  }
  MAX_ACCOUNTS = posInt(limits.MAX_ACCOUNTS, MAX_ACCOUNTS)
  MAX_LABEL = posInt(limits.MAX_LABEL, MAX_LABEL)
  MAX_ISSUER = posInt(limits.MAX_ISSUER, MAX_ISSUER)
  MAX_PERIOD = posInt(limits.MAX_PERIOD, MAX_PERIOD)
  MAX_IMPORT_TEXT = posInt(limits.MAX_IMPORT_TEXT, MAX_IMPORT_TEXT)
  MAX_MATCH_HINTS = posInt(limits.MAX_MATCH_HINTS, MAX_MATCH_HINTS)
  MAX_HINT_LEN = posInt(limits.MAX_HINT_LEN, MAX_HINT_LEN)
  MAX_TAGS = posInt(limits.MAX_TAGS, MAX_TAGS)
  MAX_TAG_LEN = posInt(limits.MAX_TAG_LEN, MAX_TAG_LEN)
  MAX_NOTES = posInt(limits.MAX_NOTES, MAX_NOTES)
}

function cleanText(value, limit) {
  var text = String(value === undefined || value === null ? "" : value)
    .replace(/\s+/g, " ")
    .replace(/^\s+|\s+$/g, "")
  return text.length > limit ? text.slice(0, limit) : text
}

function parseResponse(raw) {
  try {
    var data = JSON.parse(String(raw || ""))
    if (!data || typeof data !== "object" || Array.isArray(data))
      return { ok: false, error: { code: "bad_response" } }
    return data
  } catch (e) {
    return { ok: false, error: { code: "bad_response" } }
  }
}

function errorCode(error) {
  var code = ""
  if (error && typeof error === "object") code = String(error.code || "")
  else if (typeof error === "string") code = error
  if (/^[a-z][a-z0-9_]{0,40}$/.test(code)) return code
  return "generic"
}

function errorKey(error) {
  return "error." + errorCode(error)
}

function boundedCount(value, cap) {
  var n = Number(value)
  if (!isFinite(n) || n < 0) return 0
  var limit = Number(cap)
  if (!isFinite(limit) || limit <= 0) limit = 10000
  return Math.min(Math.floor(limit), Math.floor(n))
}

function sanitizeImportResult(data) {
  var source = data && typeof data === "object" && !Array.isArray(data) ? data : {}
  var batchIndex = boundedCount(source.batchIndex, 1000)
  var batchSize = boundedCount(source.batchSize, 1000)
  if (batchSize <= 1 || batchIndex >= batchSize) {
    batchIndex = 0
    batchSize = 0
  }
  var firstError = ""
  if (Array.isArray(source.errors) && source.errors.length > 0) {
    var entry = source.errors[0]
    if (entry && typeof entry === "object") {
      var code = errorCode(entry.code)
      if (code !== "generic") firstError = code
    }
  }
  return {
    added: boundedCount(source.added),
    duplicates: boundedCount(source.duplicates),
    failed: boundedCount(source.failed),
    remaining: boundedCount(source.remaining),
    partial: source.partial === true,
    firstError: firstError,
    batchIndex: batchIndex,
    batchSize: batchSize
  }
}

function sanitizeMatchHints(raw) {
  if (!Array.isArray(raw)) return []
  var out = []
  var count = Math.min(raw.length, MAX_MATCH_HINTS)
  for (var i = 0; i < count; i++) {
    var h = cleanText(raw[i], MAX_HINT_LEN).toLowerCase()
    if (h !== "" && out.indexOf(h) < 0) out.push(h)
  }
  return out
}

function formatMatchHints(hints) {
  return sanitizeMatchHints(hints).join(", ")
}

function sanitizeTags(raw) {
  if (!Array.isArray(raw)) return []
  var out = []
  var count = Math.min(raw.length, MAX_TAGS)
  for (var i = 0; i < count; i++) {
    var t = cleanText(raw[i], MAX_TAG_LEN).toLowerCase().replace(/^#+/, "")
    if (t !== "" && out.indexOf(t) < 0) out.push(t)
  }
  return out
}

function formatTags(tags) {
  return sanitizeTags(tags).join(", ")
}

function sanitizeColor(raw) {
  var c = String(raw === undefined || raw === null ? "" : raw).trim().toLowerCase()
  return /^#[0-9a-f]{6}$/.test(c) ? c : ""
}

function sanitizeAccount(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  var id = typeof raw.id === "string" ? raw.id : ""
  if (!/^[0-9a-f]{16}$/.test(id)) return null
  var otpType = String(raw.type || "totp").toLowerCase()
  if (otpType !== "totp" && otpType !== "hotp") otpType = "totp"
  var counter = boundedCount(raw.counter, 2147483647)
  var code = typeof raw.code === "string" ? raw.code : ""
  if (!/^[0-9]{6,8}$/.test(code)) return null
  var digits = Number(raw.digits)
  if ((digits !== 6 && digits !== 8) || String(Math.floor(digits)) !== String(raw.digits)) digits = code.length
  if (digits !== 6 && digits !== 8) return null
  if (code.length !== digits) return null
  var nextCode = typeof raw.next_code === "string" ? raw.next_code : ""
  if (!/^[0-9]{6,8}$/.test(nextCode) || nextCode.length !== digits) nextCode = ""
  var period = Number(raw.period)
  if (!isFinite(period) || Math.floor(period) !== period || period < 1 || period > MAX_PERIOD) period = 30
  var algorithm = String(raw.algorithm || "SHA1").toUpperCase()
  if (algorithm !== "SHA1" && algorithm !== "SHA256" && algorithm !== "SHA512") algorithm = "SHA1"
  var issuer = cleanText(raw.issuer, MAX_ISSUER)
  var label = cleanText(raw.label, MAX_LABEL)
  if (issuer === "" && label === "") return null
  var pinned = raw.pinned === true
  var order = boundedCount(raw.order, 10000)
  var hints = sanitizeMatchHints(raw.matchHints)
  var tags = sanitizeTags(raw.tags)
  var noAutofill = raw.noAutofill === true
  var notes = cleanText(raw.notes || "", MAX_NOTES)
  var color = sanitizeColor(raw.color)
  return {
    id: id,
    type: otpType,
    counter: counter,
    issuer: issuer,
    label: label,
    code: code,
    next_code: nextCode,
    algorithm: algorithm,
    digits: digits,
    period: period,
    pinned: pinned,
    order: order,
    matchHints: hints,
    tags: tags,
    noAutofill: noAutofill,
    notes: notes,
    color: color
  }
}

function arrayEqual(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b)) return false
  if (a.length !== b.length) return false
  for (var i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function accountsMetadataEqual(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b)) return false
  if (a.length !== b.length) return false
  for (var i = 0; i < a.length; i++) {
    var x = a[i]
    var y = b[i]
    if (!x || !y) return false
    if (x.id !== y.id || x.type !== y.type || x.issuer !== y.issuer || x.label !== y.label) return false
    if (x.algorithm !== y.algorithm || x.digits !== y.digits || x.period !== y.period) return false
    if (x.pinned !== y.pinned || x.order !== y.order) return false
    if (x.noAutofill !== y.noAutofill || x.notes !== y.notes || x.color !== y.color) return false
    if (!arrayEqual(x.matchHints, y.matchHints)) return false
    if (!arrayEqual(x.tags, y.tags)) return false
  }
  return true
}

function mergeCodesInPlace(existing, incoming) {
  if (!accountsMetadataEqual(existing, incoming)) return incoming
  for (var i = 0; i < existing.length; i++) {
    existing[i].code = incoming[i].code
    existing[i].next_code = incoming[i].next_code
    existing[i].counter = incoming[i].counter
  }
  return existing
}

function buildCodesById(accounts) {
  var map = {}
  if (!Array.isArray(accounts)) return map
  for (var i = 0; i < accounts.length; i++) {
    var acc = accounts[i]
    if (!acc || !acc.id) continue
    map[acc.id] = {
      code: String(acc.code || ""),
      next_code: String(acc.next_code || ""),
      counter: Number(acc.counter || 0)
    }
  }
  return map
}

function sanitizeContext(raw) {
  var ctx = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  var tabId = Number(ctx.tabId)
  if (!isFinite(tabId) || tabId <= 0) tabId = 0
  else tabId = Math.floor(tabId)
  return {
    windowAddress: cleanText(ctx.windowAddress || "", 40),
    appClass: cleanText(ctx.appClass || "", 80),
    title: cleanText(ctx.title || "", 120),
    hostname: cleanText(ctx.hostname || "", 120),
    url: cleanText(ctx.url || "", 300),
    tabId: tabId,
    browser: cleanText(ctx.browser || "", 16),
    hasOtpField: ctx.hasOtpField === true,
    browserConnected: ctx.browserConnected === true,
    source: cleanText(ctx.source || "", 32)
  }
}

function contextLabel(ctx) {
  if (!ctx || typeof ctx !== "object") return ""
  if (ctx.hostname) return cleanText(ctx.hostname, 60)
  if (ctx.title) {
    var cleaned = cleanText(ctx.title, 80)
      .replace(/\s*(?:-|—|\|)\s*(?:Google Chrome|Chromium|Brave|Mozilla Firefox|Microsoft Edge|Vivaldi|Zen Browser).*$/i, "")
    if (cleaned) return cleaned
  }
  if (ctx.appClass) return cleanText(ctx.appClass, 40)
  return ""
}

function sanitizeMatches(raw) {
  if (!Array.isArray(raw)) return []
  var out = []
  var count = Math.min(raw.length, 5)
  for (var i = 0; i < count; i++) {
    var item = raw[i]
    if (!item || typeof item !== "object" || Array.isArray(item)) continue
    var id = typeof item.id === "string" ? item.id : ""
    if (!/^[0-9a-f]{16}$/.test(id)) continue
    out.push({
      id: id,
      issuer: cleanText(item.issuer || "", MAX_ISSUER),
      label: cleanText(item.label || "", MAX_LABEL),
      score: boundedCount(item.score, 1000)
    })
  }
  return out
}

function sanitizeAccounts(raw) {
  if (!Array.isArray(raw)) return []
  var out = []
  var count = Math.min(raw.length, MAX_ACCOUNTS)
  for (var i = 0; i < count; i++) {
    var account = sanitizeAccount(raw[i])
    if (account) out.push(account)
  }
  return out
}

function sanitizeSettings(raw) {
  var s = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  var autoLock = Number(s.autoLockMinutes)
  if (autoLock !== 0 && autoLock !== 5 && autoLock !== 15 && autoLock !== 60) autoLock = 15
  var clearSec = Number(s.clipboardClearSeconds)
  if (clearSec !== 15 && clearSec !== 30 && clearSec !== 60 && clearSec !== 120) clearSec = 60
  return {
    autoLockMinutes: autoLock,
    lockOnSleep: s.lockOnSleep !== false,
    closeOnCopy: s.closeOnCopy === true,
    promptOnOtpWindow: s.promptOnOtpWindow !== false,
    clipboardClearSeconds: clearSec
  }
}

function sanitizeCapabilities(raw) {
  var c = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  return {
    screenQr: c.screenQr === true,
    clipboardQr: c.clipboardQr !== false,
    autoType: c.autoType === true,
    keyring: c.keyring === true,
    hyprland: c.hyprland === true,
    browserHostInstalled: c.browserHostInstalled === true,
    hasBrowserBridge: typeof c.browserBridgeConnected === "boolean",
    browserBridgeConnected: c.browserBridgeConnected === true
  }
}

function collectTags(accounts) {
  if (!Array.isArray(accounts)) return []
  var seen = {}
  var out = []
  for (var i = 0; i < accounts.length; i++) {
    var tags = accounts[i] && accounts[i].tags
    if (!Array.isArray(tags)) continue
    for (var j = 0; j < tags.length; j++) {
      var t = String(tags[j] || "")
      if (t !== "" && !seen[t]) {
        seen[t] = true
        out.push(t)
      }
    }
  }
  out.sort()
  return out
}

function filterAccounts(accounts, query, activeTag) {
  if (!Array.isArray(accounts)) return []
  var rawQuery = cleanText(query, 120).toLowerCase()
  var tagFilters = []
  if (activeTag && String(activeTag).trim() !== "") {
    tagFilters.push(String(activeTag).trim().toLowerCase())
  }
  var terms = []
  if (rawQuery !== "") {
    var parts = rawQuery.split(/\s+/)
    for (var p = 0; p < parts.length; p++) {
      var tok = parts[p]
      if (tok.indexOf("tag:") === 0 && tok.length > 4) {
        tagFilters.push(tok.slice(4))
      } else if (tok !== "") {
        terms.push(tok)
      }
    }
  }
  var q = terms.join(" ")
  if (q === "" && tagFilters.length === 0) return accounts

  var exact = []
  var fuzzy = []
  for (var i = 0; i < accounts.length; i++) {
    var acc = accounts[i]
    var accTags = Array.isArray(acc.tags) ? acc.tags : []
    var tagOk = true
    for (var tf = 0; tf < tagFilters.length; tf++) {
      var want = tagFilters[tf]
      var matchedTag = false
      for (var at = 0; at < accTags.length; at++) {
        if (String(accTags[at]).toLowerCase().indexOf(want) >= 0) {
          matchedTag = true
          break
        }
      }
      if (!matchedTag) {
        tagOk = false
        break
      }
    }
    if (!tagOk) continue
    if (q === "") {
      exact.push(acc)
      continue
    }
    var hintsText = Array.isArray(acc.matchHints) ? acc.matchHints.join(" ") : ""
    var tagsText = accTags.join(" ")
    var hay = (String(acc.issuer || "") + " " + String(acc.label || "") + " " + hintsText + " " + tagsText).toLowerCase()
    if (hay.indexOf(q) >= 0) {
      exact.push(acc)
    } else if (isSubsequence(q, hay)) {
      fuzzy.push(acc)
    }
  }
  return exact.concat(fuzzy)
}

function isSubsequence(needle, haystack) {
  if (needle.length === 0) return true
  if (needle.length > haystack.length) return false
  var ni = 0
  for (var hi = 0; hi < haystack.length && ni < needle.length; hi++) {
    if (haystack.charAt(hi) === needle.charAt(ni)) ni++
  }
  return ni === needle.length
}

function serviceBadge(issuer, label, colorOverride) {
  var title = cleanText(issuer, MAX_ISSUER) || cleanText(label, MAX_LABEL)
  var lower = title.toLowerCase()
  var override = sanitizeColor(colorOverride)
  for (var i = 0; i < SERVICE_BADGES.length; i++) {
    var entry = SERVICE_BADGES[i]
    for (var j = 0; j < entry.match.length; j++) {
      if (lower.indexOf(entry.match[j]) >= 0) {
        return { glyph: entry.glyph, monogram: "", color: override || entry.color }
      }
    }
  }
  var clean = title.replace(/[^A-Za-z0-9 ]+/g, " ").replace(/^\s+|\s+$/g, "")
  var parts = clean ? clean.split(/\s+/) : []
  var mono = "?"
  if (parts.length >= 2) {
    mono = (parts[0].charAt(0) + parts[1].charAt(0)).toUpperCase()
  } else if (parts.length === 1 && parts[0].length >= 2) {
    mono = parts[0].slice(0, 2).toUpperCase()
  } else if (title.length > 0) {
    mono = title.slice(0, 2).toUpperCase()
  }
  var hash = 0
  for (var k = 0; k < lower.length; k++) {
    hash = ((hash << 5) - hash) + lower.charCodeAt(k)
    hash = hash & 0x7fffffff
  }
  return {
    glyph: "",
    monogram: mono,
    color: override || FALLBACK_COLORS[hash % FALLBACK_COLORS.length]
  }
}

function displayTitle(account) {
  if (!account) return ""
  return cleanText(account.issuer, MAX_ISSUER) || cleanText(account.label, MAX_LABEL)
}

function displaySubtitle(account) {
  if (!account) return ""
  var issuer = cleanText(account.issuer, MAX_ISSUER)
  var label = cleanText(account.label, MAX_LABEL)
  return issuer !== "" && label !== "" ? label : ""
}

function groupCode(code) {
  var digits = String(code || "").replace(/[^0-9]/g, "")
  if (digits.length <= 4) return digits
  var cut = Math.ceil(digits.length / 2)
  return digits.slice(0, cut) + " " + digits.slice(cut)
}

function remainingSeconds(nowSec, period) {
  var now = Number(nowSec)
  var step = Number(period)
  if (!isFinite(now) || !isFinite(step) || step <= 0) return 0
  step = Math.max(1, Math.min(MAX_PERIOD, Math.floor(step)))
  var remaining = step - (Math.floor(now) % step)
  return Math.max(1, Math.min(step, remaining))
}

function needsRefresh(nowSec, fetchedNowSec, accounts) {
  var now = Number(nowSec)
  var fetched = Number(fetchedNowSec)
  if (!isFinite(now) || !isFinite(fetched) || fetched <= 0) return true
  if (!Array.isArray(accounts)) return false
  for (var i = 0; i < accounts.length; i++) {
    if (accounts[i] && accounts[i].type === "hotp") continue
    var period = Number(accounts[i].period)
    if (!isFinite(period) || period <= 0) continue
    if (Math.floor(now / period) !== Math.floor(fetched / period)) return true
  }
  return false
}

function needsNextCodeRefresh(nowSec, accounts, codesById) {
  var now = Number(nowSec)
  if (!isFinite(now) || !Array.isArray(accounts)) return false
  for (var i = 0; i < accounts.length; i++) {
    var acc = accounts[i]
    if (!acc || acc.type === "hotp") continue
    var rem = remainingSeconds(now, acc.period)
    if (rem <= 5) {
      var live = codesById && codesById[acc.id] ? codesById[acc.id] : acc
      if (!live.next_code) return true
    }
  }
  return false
}

function earliestBoundaryMs(nowSec, accounts) {
  var now = Number(nowSec)
  if (!isFinite(now) || !Array.isArray(accounts) || accounts.length === 0) return 0
  var minMs = 0
  for (var i = 0; i < accounts.length; i++) {
    var acc = accounts[i]
    if (!acc || acc.type === "hotp") continue
    var step = Number(acc.period)
    if (!isFinite(step) || step <= 0) continue
    step = Math.max(1, Math.min(MAX_PERIOD, Math.floor(step)))
    var remSec = step - (now - Math.floor(now / step) * step)
    var ms = Math.max(50, Math.round(remSec * 1000))
    if (minMs === 0 || ms < minMs) minMs = ms
  }
  return minMs
}

function formPayload(name, secret) {
  var cleanSecret = String(secret === undefined || secret === null ? "" : secret).trim()
  if (/^otpauth:\/\//i.test(cleanSecret)) return { uri: cleanSecret }
  return {
    issuer: "",
    label: String(name === undefined || name === null ? "" : name).trim(),
    secret: cleanSecret
  }
}
