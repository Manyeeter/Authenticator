# Authenticator Plugin - Improvement Plan

Analysis date: 2026-12-16
Scope: `~/Projects/Plugins/Authenticator/` (bar widget, Python helper, native messaging host, browser extension, tests).

This document lists concrete improvements to features, correctness, security, efficiency, and speed. Each item has an ID, priority, exact locations, the current behaviour, and the change to apply. Apply items in ID order unless a dependency is noted. Keep the existing privacy constraint: **the widget must make no network requests**.

---

## Baseline measured on this machine

Measured with `/usr/bin/python3` on 2026-12-16 (5 runs, median):

| Operation | Median time |
|---|---:|
| Bare Python startup (`python3 -c pass`) | 21 ms |
| Import `authenticator.py` (includes `cryptography`) | 90 ms |
| Import `cryptography.hazmat.primitives.ciphers.aead.AESGCM` alone | 46 ms |
| `authenticator.py codes` with an empty temporary store | 125 ms |

The widget spawns separate Python processes for `status`, `codes`, and `context` (plus one per action). `cryptography` is imported unconditionally at module load, even when the store is plaintext `v1`. Every popup open pays two process spawns (`codes` + `context`), about 250 ms of CPU/startup on top of actual work.

---

## Priority summary

| ID | Priority | Type | Title |
|---|---|---|---|
| BUG-01 | P1 | Correctness / speed | Stop treating Firefox/Zen as a Chromium bridge target |
| BUG-02 | P1 | Correctness / security | Split-field OTP detection matches unrelated 6/8 single-char inputs |
| BUG-03 | P1 | Correctness / security | Background tabs/iframes can overwrite active browser context |
| BUG-04 | P1 | Correctness | Lock-on-screen-lock does not observe logind session objects |
| BUG-05 | P1 | Security | `OMARCHY_AUTHENTICATOR_PASSPHRASE` bypasses auto-lock and misreports errors |
| BUG-06 | P1 | Speed / disk I/O | Session key file rewritten on every read and twice per `codes` |
| BUG-07 | P1 | Speed | `secret-tool` spawned twice per `codes`/`status`/`context` in keyring mode |
| BUG-08 | P1 | Speed / reliability | Native host blocks its read loop during `otp-context` matching |
| BUG-09 | P2 | Cleanup | Remove dead `spawn_detached_clipboard_clear` |
| BUG-10 | P2 | Correctness / security | Bridge fill failure falls back to `wtype` in a browser window |
| BUG-11 | P2 | Speed | `watch-windows` spawns `hyprctl`, reloads settings and reads disk on every Hyprland event |
| BUG-12 | P1 | UX / speed | Full list rebuild every TOTP refresh resets scroll and delegates |
| BUG-13 | P3 | Correctness | Content script toast timer can remove a newer prompt |
| BUG-14 | P2 | Portability | Hardcoded `/usr/bin/python3`; missing `cryptography` fails without JSON error |
| BUG-15 | P1 | Security | Codes and passphrases passed in process argv |
| BUG-16 | P2 | Correctness | Concurrent store mutations can lose updates |
| BUG-17 | P3 | Correctness | Minor error-code mismatches (keyring unlock, env passphrase) |
| PERF-01 | P1 | Speed | Lazy-import `cryptography` and cache decoded secrets / RS generator polynomials |
| PERF-02 | P1 | Speed | Avoid computing `next_code` for every account on every refresh |
| PERF-03 | P2 | Speed | Cache capabilities and remove bridge ping from `codes` |
| PERF-04 | P2 | Speed | Content script scans DOM on every mutation with layout reads |
| PERF-05 | P2 | Speed | Reduce/prefer single process per popup open; optional persistent helper |
| PERF-06 | P3 | Speed | Misaligned 1 s countdown timer and late refresh at period boundary |
| PERF-07 | P3 | Size | Share limit constants between Python and `Model.js`; deduplicate code |
| FEAT-01 | P2 | Feature | Show site hostname in the browser fill prompt and add per-site ignore list |
| FEAT-02 | P2 | Feature | Save QR code as PNG (Python implementation already exists) |
| FEAT-03 | P2 | Feature | Additional import formats (Aegis, 2FAS, CSV, plain `otpauth` list) |
| FEAT-04 | P2 | Feature | HOTP (counter-based) support |
| FEAT-05 | P3 | Feature | Undo delete instead of only 4 s confirm |
| FEAT-06 | P3 | Feature | Configurable clipboard clear delay and per-account settings |
| FEAT-07 | P3 | Feature | Partial backup import with summary and merge options |
| FEAT-08 | P3 | Feature | Lock on Hyprland screen lock/idle and configurable idle timeout |
| FEAT-09 | P3 | Feature | Search across match hints/domains and tag/folder grouping |

---

## Correctness and security

### BUG-01 - Stop treating Firefox/Zen as a Chromium bridge target
**Priority:** P1. **Files:** `authenticator.py` (`BROWSER_CLASSES`, `_is_chromium_class` at line 2652, `resolve_live_context` at line 2657), `README.md`.

**Current:** `BROWSER_CLASSES` includes `firefox` and `zen`, and `_is_chromium_class()` returns true for anything in `BROWSER_CLASSES`. `resolve_live_context()` therefore calls `send_bridge_command({"type": "query-active-tab"}, timeout=0.4)` when Firefox/Zen is focused. The bridge asks the Chrome extension for Chrome's active tab, so either it blocks 0.4 s and returns Chrome's tab (wrong hostname/title for matching), or it times out. The same path runs from `autofill` and `watch-windows`.

**Change:**
1. Split the sets: `CHROMIUM_CLASSES = {"google-chrome", "google-chrome-beta", "google-chrome-unstable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge", "vivaldi-stable"}` plus `chrome-*` PWAs. Keep Firefox/Zen only for Hyprland title matching.
2. In `resolve_live_context()`, consult the bridge only when `app_class` is a Chromium class and the active window title/browser context is consistent. For Firefox/Zen, use Hyprland `appClass`/`title` directly.
3. Only read the 20 s `browser-context.json` cache for Chromium windows; include `windowAddress` and/or `tabId` in the cache and require a match with the current window before using it.

**Acceptance:**
- With Firefox focused, `resolve_live_context()` makes no Unix socket connection to `browser-bridge.sock`.
- With Chrome focused and extension bridge down, `context` still returns the Hyprland window data without waiting 0.4 s in the bridge call when the socket file is not present (`send_bridge_command` already returns quickly if missing).
- Add a unit test in `tests/test_authenticator.py` that monkeypatches `send_bridge_command` and asserts it is not called for `appClass="firefox"`.

---

### BUG-02 - Split-field OTP detection matches unrelated 6/8 single-char inputs
**Priority:** P1. **Files:** `browser-extension/content.js` (`findSplitOtpGroup` at line 77, `detectOtpTargets` at line 106, `isVisible` at line 25).

**Current:**
- `findSplitOtpGroup` groups `input[maxlength=1]` by their closest `div` ancestor only. Common forms that wrap each digit in its own `<div>` produce groups of size 1 and are not detected, even though the comment says "within 3 levels".
- When a seed input is supplied, `if (seed && group.includes(seed)) return group` returns immediately without checking `CONTEXT_KW_RE` or OTP attributes. Any page with a focused 6-digit PIN/postal-code-like single-char input group will prompt the user to fill a 2FA code.

**Change:**
1. Walk up ancestors up to 3 levels for each single-char visible input and bucket by each ancestor; accept the nearest ancestor whose bucket has 4-8 inputs (prefer 6 or 8).
2. Require at least one strong signal before accepting a group: `autocomplete="one-time-code"` on any member, an OTP attribute regex match on the group/container, or `CONTEXT_KW_RE` matching nearby text/title. Keep `seed` only as a preference, not a substitute for the context check. Add an escape hatch only for `forcePrompt` user shortcut.
3. Add an `aria-label`/description check on each member input.

**Acceptance:**
- Fixture HTML with wrapper `div` per digit (`<form><div><input maxlength=1></div> x6</form>`) is detected when the form says "Verification code".
- A generic 6-field "Enter postal code" form is not detected unless the user presses the manual shortcut.

---

### BUG-03 - Background tabs/iframes can overwrite active browser context
**Priority:** P1. **Files:** `native_host.py` (`handle_native_message` `otp-context`, lines 102-124), `browser-extension/background.js` (message handler lines 188-198).

**Current:** `content.js` runs in all frames on all pages and sends `otp-context` whenever it detects an OTP field. `background.js` forwards it with `tabId`/`windowId`, and `native_host.py` writes `browser-context.json` unconditionally. A background tab (or cross-origin iframe) with an OTP field can overwrite the cached context used by global autofill for the active tab.

**Change:**
1. In `background.js`, include `active: tab.active`, `windowFocused`/`lastFocusedWindow` state, and `frameId` in `otp-context`. Use `chrome.tabs.query({active:true, lastFocusedWindow:true})` or cache the last active tab/window IDs.
2. In `native_host.py`, only write `browser_context_path()` for contexts from the active tab of the last focused window. Optionally merge/keep the last active context per tab keyed by `tabId`.
3. Include the site `hostname` in the context returned to QML and verify in `resolve_live_context()` that the cached `hostname`/`tabId` is still the active tab before using it for matching.

**Acceptance:**
- Opening a background tab with an OTP field does not change `browser-context.json`.
- `context`/`autofill` uses the foreground tab's hostname after tab switches.

---

### BUG-04 - Lock-on-screen-lock does not observe logind session objects
**Priority:** P1. **Files:** `BarWidget.qml` (`sleepWatcher` at line 894), `README.md`.

**Current:** `sleepWatcher` runs:
```
gdbus monitor --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1
```
It locks when a line contains `PrepareForSleep (true` or `.Lock`. The logind session's `LockedHint` property is on `/org/freedesktop/login1/session/...`, not on the manager object `/org/freedesktop/login1`, so screen-lock (`loginctl lock-session`/hyprlock) is likely not seen. This was inspected in code, not live-tested.

**Change:**
1. Prefer the Hyprland event socket already used by `watch-windows`: Hyprland emits `lock`/`unlock` (and `idle`/`active` events) on `$XDG_RUNTIME_DIR/hypr/<sig>/.socket2.sock`. Watch those in a small helper or extend `watch-windows` to call `lock_vault` on `lock`.
2. Keep the logind sleep watcher for `PrepareForSleep (true` only, and parse the signal more strictly.
3. Verify with `loginctl lock-session` and `hyprlock` in a live Hyprland session before merging.

**Acceptance:**
- Locking the Hyprland session clears the passphrase session key (`session-*.json` removed) and the bar icon changes to locked.
- Resuming from suspend leaves the vault locked.

---

### BUG-05 - `OMARCHY_AUTHENTICATOR_PASSPHRASE` bypasses auto-lock and misreports errors
**Priority:** P1. **Files:** `authenticator.py` (`resolve_vault_key` lines 1963-1988, `load_accounts` line 1991).

**Current:** `resolve_vault_key()` reads `OMARCHY_AUTHENTICATOR_PASSPHRASE` before checking the session key. If the variable is set (for example in a shell profile or test harness), the vault never locks, even after the auto-lock timeout. Also `load_accounts()` passes `wrong_key_code="vault_tampered" if passphrase is None else "wrong_passphrase"`, so a wrong env passphrase reports `vault_tampered` rather than `wrong_passphrase`.

**Change:**
1. Restrict the env var to explicit CLI use only (e.g., strip it in `main()` unless the command is in an allowlist such as `export`/`list`/`code` and a `--allow-env-passphrase` flag is absent). Better: remove the env fallback and add `--passphrase-stdin` for CLI automation.
2. If keeping the env fallback, track whether the key came from the env or session and use `wrong_passphrase` on `InvalidTag` for env-derived keys; do not refresh/write a session file for env keys.
3. Document that `OMARCHY_AUTHENTICATOR_NOW` is test-only and should not be exported in normal environments (it also affects session expiry).

**Acceptance:**
- With `OMARCHY_AUTHENTICATOR_PASSPHRASE` set in the environment, `codes` after the auto-lock window returns `vault_locked`.
- A wrong env passphrase returns `wrong_passphrase`.

---

### BUG-06 - Session key file rewritten on every read and twice per `codes`
**Priority:** P1. **Files:** `authenticator.py` (`load_session_key` line 926, `store_meta` line 1940, `load_accounts` line 1991, `codes_payload` line 2037).

**Current:** `load_session_key()` calls `save_session_key()` on every successful load to slide the expiry, which does a temp file, `fsync`, `os.replace` and chmod. In passphrase mode `codes_payload()` calls `store_meta()` (calls `load_session_key`) and then `load_accounts()` -> `resolve_vault_key()` (calls `load_session_key` again). That is two temp-file write/fsync/rename cycles per `codes` refresh (every 30 s while the popup is open) and on every `context`/`status`/`match` call.

**Change:**
1. Cache the resolved vault key/meta per process, or at least avoid resolving it twice inside one command: add a helper `load_store_and_key(store_path)` returning `(meta, accounts, key)` and call `load_accounts` once per CLI command.
2. In `load_session_key()`, only rewrite the expiry if the stored `expiresAt` is older than a threshold (e.g., more than 60 s of drift) or update the file in place without full fsync; sliding expiration can also be stored as an in-memory daemon state if PERF-05 is implemented.
3. Do not refresh the session on read-only background calls made by the widget while the popup is closed unless the popup is open; better, refresh only on explicit user activity (popup open, copy, unlock).

**Acceptance:**
- A `codes` call in passphrase mode reads/decrypts the store once and writes the session file at most once every N seconds.
- No `session-*.json` mtime change when the popup is closed.

---

### BUG-07 - `secret-tool` spawned twice per `codes`/`status`/`context` in keyring mode
**Priority:** P1. **Files:** `authenticator.py` (`store_meta` line 1940, `resolve_vault_key` line 1963, `codes_payload` line 2037), `native_host.py` (`handle_native_message` line 102).

**Current:** In keyring mode, `store_meta()` calls `keyring_lookup()` (spawns `secret-tool`, 5 s timeout), then `load_accounts()` -> `resolve_vault_key()` calls `keyring_lookup()` again. Each `secret-tool` invocation is a D-Bus round trip and process spawn. `match_payload()` called from the browser extension's `otp-context` does the same for every page context message.

**Change:**
1. Add a single key-resolution path: `store_meta()` should return the key or let callers use a new `open_vault(store_path)` that resolves the key once and returns `(mode, locked, key, envelope)`.
2. Cache the key per process (in `native_host.py` keep the last key with an mtime check of the store file) and in CLI commands reuse it for the whole command.
3. Consider caching in a short-lived keyring key cache under `$XDG_RUNTIME_DIR` (0600) only if acceptable; otherwise accept one `secret-tool` call per CLI command but never two.

**Acceptance:**
- Monkeypatch `keyring_lookup` in a unit test and assert it is called once per `codes` and once per `status` in keyring mode.
- Keyring-mode `codes` latency drops by one `secret-tool` startup.

---

### BUG-08 - Native host blocks its read loop during `otp-context` matching
**Priority:** P1. **Files:** `native_host.py` (`handle_native_message` lines 85-158, `call_browser` line 64, `run` line 221).

**Current:** The main thread reads native messages in `run()`. `handle_native_message("otp-context")` calls `auth.match_payload()` synchronously. In keyring/passphrase modes that may spawn `secret-tool` (up to 5 s) or read/decrypt disk. While it runs, the main thread cannot read `bridge-response` messages that the browser sends in reply to `call_browser()`. The socket thread waiting in `call_browser()` times out (0.4-0.55 s) and `query-active-tab`/`fill-tab` fail under load. It also blocks `get-code` replies.

**Change:**
1. Handle `otp-context` asynchronously: read/validate the message on the main thread, then enqueue it to a worker thread that computes `match_payload` and sends the response under `_stdout_lock`. Keep `bridge-response` reading on the main thread.
2. Cache the vault key/accounts in memory keyed by store mtime, so matching does not decrypt/spawn `secret-tool` for every context message.
3. Guard outputs with unique `requestId`; the current write lock is enough if replies are sent from workers.

**Acceptance:**
- While a slow `match_payload` is in progress (simulate 2 s delay in a test), `query-active-tab`/`fill-tab` bridge calls still complete within their timeout.
- `otp-context` responses still reach the extension with the correct `requestId`.

---

### BUG-09 - Remove dead `spawn_detached_clipboard_clear`
**Priority:** P2. **Files:** `authenticator.py` line 3041.

**Current:** `spawn_detached_clipboard_clear` contains `subprocess.Popen(...).communicate(...) if False else None` and is never called. It is dead code with contradictory intent and leaks a confused reader's time.

**Change:** Delete the function. Keep `launch_clipboard_clear_daemon` and `run_clipboard_clear_worker`, or replace them with the single daemon approach in PERF-05.

**Acceptance:** `grep -R spawn_detached_clipboard_clear` returns nothing; tests pass.

---

### BUG-10 - Bridge fill failure falls back to `wtype` in a browser window
**Priority:** P2. **Files:** `authenticator.py` (`fill_context_payload` lines 2823-2846), `BarWidget.qml` (`autoTypeAccount` lines 724-746).

**Current:** If `tabId > 0` and the bridge `fill-tab` returns `filled: false` or times out, `fill_context_payload()` falls back to `_focus_window_if_needed(window_address)` + `_type_with_wtype(code)`. For a browser with no focused OTP field (or the wrong window), this types the code into whatever has focus (address bar, chat box, another window). It can also leak the code into a window that is not the intended form.

**Change:**
1. If `tabId > 0` (browser context), do **not** fall back to `wtype` silently. Return `{"ok": false, "error": {"code": "fill_failed"}}` or add an explicit `allowWtypeFallback` flag and notify the user.
2. If falling back for a non-browser window, verify after focus that `hyprctl activewindow -j` reports the target `windowAddress` before typing; if not, fail with a clear error instead of typing.
3. In QML, show the error/toast and let the user copy the code instead.

**Acceptance:**
- With a bridge that returns `filled:false`, `fill-context` returns an error and does not spawn `wtype`.
- Add a test that monkeypatches `_type_with_wtype` and asserts it is not called for `tabId > 0`.

---

### BUG-11 - `watch-windows` is expensive and unbounded
**Priority:** P2. **Files:** `authenticator.py` (`watch_windows` lines 2956-3018), `BarWidget.qml` (`windowWatcher` line 887).

**Current:**
- On every `activewindow`, `activewindowv2`, or `windowtitlev2` event, it calls `load_settings()` (disk read), `get_active_window_context()` (spawns `hyprctl activewindow -j`, up to 1.5 s), checks `store_meta()` (disk/keyring), and reloads/decrypts accounts if unlocked.
- `windowtitlev2` fires on every title update (e.g., while typing in a terminal), causing a constant stream of subprocess spawns.
- `last_notified` dictionary grows without bound (keys include window address + account id).
- Settings are re-read for every event even if unchanged.

**Change:**
1. Parse event data directly: `activewindow>>class,title`, `windowtitlev2>>address,title` give class/title/address without spawning `hyprctl`; only query `hyprctl` for terminal cmdline when the OTP regex matches and the class is a terminal.
2. Debounce events (e.g., ignore duplicate `(windowAddress, title)` and cap handling to once per 250-500 ms). Skip `windowtitlev2` for classes where the title cannot match the OTP regex before doing any I/O.
3. Cache settings until the settings file mtime changes (`stat().st_mtime_ns`) and cache accounts/matches in memory with invalidation on store mtime.
4. Bound `last_notified` (e.g., prune entries older than 10 minutes when size > 64).
5. Add reconnect backoff and log nothing sensitive.

**Acceptance:**
- Typing in a terminal (many `windowtitlev2` events) produces zero `hyprctl` spawns when the title does not match `OTP_WINDOW_TITLE_RE`.
- `last_notified` stays bounded in a long-running test.
- OTP window detection still triggers a notification once per 30 s window.

---

### BUG-12 - Full list rebuild every TOTP refresh resets scroll and delegates
**Priority:** P1. **Files:** `BarWidget.qml` (`finishCodes` lines 563-618, `codeTick` line 791), `PopupContent.qml` (`filteredAccounts` line 63, `Flickable` line 703, `Repeater` line 731), `Model.js` (`sanitizeAccount` line 105, `sanitizeAccounts` line 206).

**Current:** Every period boundary, `codeTick` calls `refreshCodes()`. `finishCodes()` parses the JSON into new arrays and new objects via `Model.sanitizeAccounts`, then assigns `accounts = list`. `filteredAccounts` returns a new array, the `Repeater` model resets, all row delegates are destroyed and recreated, scroll position is lost, hover/selection animations restart, and every `serviceBadge`/binding is recomputed. With 100 accounts this is visible and wasteful every 30 s.

**Change:**
1. Keep account metadata stable; on a codes refresh that returns the same account ids in the same order, update only `code` and `next_code` fields in place (e.g., maintain a `ListModel` with `setProperty(index, "code", ...)`, or keep `accounts` objects mutable and assign `accounts = Model.mergeCodes(accounts, list)` only when metadata changed).
2. Do not replace the `accounts` array identity when only codes change. In `Model.js`, add `mergeCodes(existing, incoming)` that returns a new array only if ids/order/metadata changed, otherwise mutates existing items and returns the old array reference (QML bindings can be notified via a separate `codesRevision` or `nowSec`-driven binding; simplest is a `ListModel` or exposing `codesById` map).
3. In `PopupContent.qml`, bind the displayed code to a `codesById[modelData.id]` map (updated each refresh) rather than replacing `modelData`.
4. Keep scroll position across model updates; preserve `selectedIndex` by account id, not just index (filtering/refresh can reorder).
5. Only call `refreshCodes()` when a code actually changes, and schedule it at the period boundary (see PERF-06).

**Acceptance:**
- With 20 accounts and the popup scrolled to the bottom, the scroll offset is preserved across a code refresh.
- Delegate creation count on refresh is 0 for unchanged accounts (verify with logging or QML `Component.onCompleted` counter).
- Search/selection still works.

---

### BUG-13 - Content script toast timer can remove a newer prompt
**Priority:** P3. **Files:** `browser-extension/content.js` (`showToast` line 227, `removePrompt` line 218).

**Current:** `showToast()` calls `setTimeout(removePrompt, 1800)`. If the code is filled and a new prompt renders within 1.8 s (focus moves, another field), the old timer removes the new prompt.

**Change:** Track a `toastTimer`; in `removePrompt()` only clear the prompt if it is the toast, and store the host element/token to compare on timeout. `clearTimeout(toastTimer)` when a new prompt is rendered.

**Acceptance:** Filling a code then focusing another OTP field within 1 s keeps the new prompt visible.

---

### BUG-14 - Hardcoded Python path and missing dependency error
**Priority:** P2. **Files:** `BarWidget.qml` line 18 (`pythonPath: "/usr/bin/python3"`), `authenticator.py` lines 46-47 (`from cryptography...`), `native_host.py` line 33 (`import authenticator as auth`), `README.md`.

**Current:** `pythonPath` is fixed to `/usr/bin/python3`. On systems where Python is elsewhere (or where `cryptography` is installed in a user environment), all helper calls fail. If `cryptography` is missing, the module raises `ModuleNotFoundError` at import time before the JSON protocol starts; QML sees empty output and only reports `helper_failed`/`bad_response`.

**Change:**
1. Resolve Python via `Quickshell.env("OMARCHY_AUTHENTICATOR_PYTHON")` fallback to `/usr/bin/python3`, then `python3` from PATH (`["python3", ...]` or a `which` lookup helper). Record the choice in README.
2. Wrap the `cryptography` import in `try/except ImportError` and set a flag; only require it for encrypted-store operations. If missing, return a clear JSON error code `crypto_unavailable` with message "Install python-cryptography" from `main()` / commands that need it. Keep `store_meta` able to report `mode` and locked state for v1 stores.
3. Document required packages (`python-cryptography`, optional `zbar`, `wl-clipboard`, `wtype`, `grim`/`slurp`, `gdbus`, `secret-tool`).
4. `native_host.py` should catch import failure and exit with a log to stderr; Chrome native host errors are otherwise opaque.

**Acceptance:**
- Running with a missing `cryptography` module returns valid JSON with `error.code == "crypto_unavailable"` for encrypted operations, and `codes` still works for v1 plaintext stores if lazy import is done.
- Overriding `OMARCHY_AUTHENTICATOR_PYTHON` changes the interpreter used by all QML processes.
- Add unit test for missing-crypto error path (monkeypatch import or module flag).

---

### BUG-15 - Codes and passphrases passed in process argv
**Priority:** P1 (security hardening). **Files:** `BarWidget.qml` (`copyAccount` lines 700-711, `copySensitiveText` lines 713-722), `authenticator.py` (`_type_with_wtype` line 2778, CLI `copy` line 3143, CLI `export --passphrase` lines 3273-3281), `tests/test_authenticator.py` (expectations that inspect argv?).

**Current:**
- QML runs `["wl-copy", "--sensitive", "--", code]`: the TOTP code is visible in `/proc/<pid>/cmdline` and `ps` while the process runs.
- `_type_with_wtype` and CLI `type` run `wtype -- <code>`: same exposure.
- CLI `copy` uses `wl-copy ... code`.
- `export --passphrase X` puts the backup passphrase in argv (visible to other processes and shell history).

**Change:**
1. QML `copyAccount`/`copySensitiveText`: set `copyProc.stdinEnabled = true`, run `["wl-copy", "--sensitive"]`, write the code to stdin in `onStarted`, then close stdin (`stdinEnabled = false` after write). Verify `wl-copy --sensitive` reads stdin (it does: it copies stdin when no arguments).
2. `wtype`: use `wtype -` or write text to `wtype`'s stdin if supported by the installed version; verify with `wtype --help`. If not supported, pass via `--` from a temporary pipe/FIFO and document the residual exposure, or use `wtype` only with `--` and accept; prefer stdin if available.
3. CLI `copy`: pipe code via stdin (`subprocess.run([wl_copy, "--sensitive"], input=code, text=True)`).
4. `export --passphrase`: add `--passphrase-stdin`/`--passphrase-file` and deprecate `--passphrase` in argv; warn on stderr if used. For QML, passphrase already goes via JSON stdin (good).
5. `autoTypeTimer` in QML currently passes `pendingAutoTypeCode` in `autoTypeProc.command = ["wtype", "--", code]` (line 821-837) - fix alongside.

**Acceptance:**
- While copying, `/proc/<wl-copy pid>/cmdline` contains no digits of the code; `wl-paste` returns the code and `wl-copy --clear` clears it after 60 s.
- CLI tests updated to use stdin where needed; existing copy/type tests still pass.

---

### BUG-16 - Concurrent store mutations can lose updates
**Priority:** P2. **Files:** `authenticator.py` (`save_accounts` line 2009 and all mutation handlers; `atomic_write_text` line 1068).

**Current:** Every mutation does load -> modify -> save with no inter-process lock. The widget serializes actions with `busy`, but the browser extension (`add-hint`), CLI, notification action (`type-id` is read-only), and a second widget instance/CLI call can mutate concurrently. Last writer wins and can drop an added account, pin, or hint. Atomic replace prevents corruption but not lost updates.

**Change:**
1. Add a lock file next to the store (e.g., `.accounts.lock`) and wrap read-modify-write mutations in `fcntl.flock(fd, LOCK_EX)` with a timeout (e.g., 3 s). Use a context manager `store_lock(store_path)`.
2. Keep `atomic_write_text` as is; add lock acquisition before `load_accounts()` in `add_account`, `remove_account`, `update_account`, `add_hint_account`, `toggle_pin_account`, `reorder_account`, `commit_import`, `import_backup_payload`, `setup_vault`, `save_settings`.
3. Ensure lock file is created with 0600 in the store directory and excluded from store backups.
4. Avoid deadlocks: do not call `save_accounts` while holding a nested lock (re-entrant design or explicit lock helper).

**Acceptance:**
- A test with two concurrent `add_account` subprocesses results in both accounts saved and no lost update.
- Existing tests pass; corrupt/locked store returns a clear error (`store_busy`) if lock cannot be acquired.

---

### BUG-17 - Minor error-code mismatches
**Priority:** P3. **Files:** `authenticator.py` (`unlock_vault` line 2338, `resolve_vault_key` line 1963, `load_accounts` line 1991).

**Current:** In keyring mode, if the key is missing from the keyring, `unlock_vault()` raises `keyring_unavailable` even though the keyring tool is available; it should surface `vault_locked` or `keyring_missing`. In env-passphrase mode a wrong passphrase maps to `vault_tampered` (see BUG-05). `store_meta()` marks `locked` based only on whether a session key file exists; a corrupt/wrong session key is reported as unlocked until decrypt fails.

**Change:** Use `vault_locked` when the keyring has no entry; validate/decrypt or at least check key length on session load; map wrong passphrase consistently (`wrong_passphrase` for user-supplied/env passphrase, `vault_tampered` only for unauthenticated/corrupt data with no passphrase).

**Acceptance:** Unit tests for each error code path.

---

## Efficiency and speed

### PERF-01 - Lazy import `cryptography` and cache decoded secrets / RS polynomials
**Priority:** P1. **Files:** `authenticator.py` lines 46-47, `decode_secret` line 1136, `totp_code` line 1176, `_rs_gen_poly` line 72, `codes_payload` line 2037.

**Measured:** Importing `authenticator` costs ~90 ms; importing `cryptography` alone ~46 ms. `codes` on an empty v1 store is ~125 ms. `totp_code` calls `normalize_algorithm` (string work), `validate_options`, then `decode_secret` -> `normalize_secret` (regex, Base32 decode) on every call; `codes_payload` calls `totp_code` twice per account (current + next), so 200 decodes for 100 accounts every refresh. `_rs_gen_poly(degree)` rebuilds GF tables for every RS block on every QR encode.

**Change:**
1. Move `cryptography` imports into a lazy loader used only by `encrypt_envelope`, `decrypt_envelope`, and `keyring`/vault code. If the import fails, raise `AuthError("crypto_unavailable")` (see BUG-14). `totp_code`, parsing, import, QR, matching, and v1 store operations must not import it.
2. Cache decoded secret bytes and normalized secret with `functools.lru_cache` (e.g., `_decoded_secret_cached(secret)` returns bytes; `normalize_secret` cached for valid input). Remember normalized secret is preserved for otpauth export.
3. In `codes_payload()`, decode each secret once and compute current and (conditionally) next code from the same key with a lower-level helper `totp_from_key(key, timestamp, digits, period, algorithm)`; avoid `normalize_algorithm`/`validate_options` per call by validating once per account load.
4. Decorate `_rs_gen_poly` with `@lru_cache(maxsize=None)`.
5. Optional: precompute GF tables module-level already done; `_gf_mul` Python call overhead in QR RS loops can be reduced with local `_EXP`/`_LOG` lookups and inlining in `_rs_remainder`.

**Acceptance:**
- `python3 -c "import sys; sys.path.insert(0,'.'); import authenticator; print('cryptography' in sys.modules)"` prints `False`.
- `codes` with an empty v1 store drops from ~125 ms to ~80 ms or less (measure again; report before/after).
- RFC 6238 test vectors and existing `test_authenticator.py` pass unchanged.

---

### PERF-02 - Avoid computing `next_code` for every account on every refresh
**Priority:** P1. **Files:** `authenticator.py` (`codes_payload` lines 2037-2082), `PopupContent.qml` row `expiring` logic lines 743-747.

**Current:** `codes_payload()` always computes `next_code = totp_code(secret, timestamp + period, ...)` for every account. The UI only displays `next_code` when `remaining <= 5` seconds (README: "When <= 5s remain, the next time-step code is previewed"). That is up to 100 unnecessary HMAC computations per 30 s refresh (200 total HMAC operations instead of ~100).

**Change:**
1. Compute `next_code` only for accounts whose `remaining <= 5` at the requested `timestamp`; set `next_code = ""` otherwise. The UI already tolerates empty `next_code` (`rowCard.modelData.next_code !== ""`).
2. If the popup opens with `remaining > 5`, the next refresh at the boundary will compute the new code; when crossing into the last 5 s, the next periodic refresh or a targeted `codes` call needs `next_code`. Either refresh once at the 5 s mark for those accounts or compute `next_code` lazily in a separate `next-code` action; simplest: include next_code when `remaining <= 6` to avoid an extra call.
3. Model.js `sanitizeAccount` already accepts empty `next_code`.

**Acceptance:**
- With 100 accounts at t=mid-period, `codes` performs ~100 HMACs not 200 (instrument or count via mock).
- At remaining<=5, `next_code` is present and matches `totp_code(now+period)`.

---

### PERF-03 - Cache capabilities and remove bridge ping from `codes`
**Priority:** P2. **Files:** `authenticator.py` (`capabilities_info` line 867, `browser_bridge_connected` line 830, `codes_payload` line 2037, `context_payload` line 2700), `BarWidget.qml` (`finishCodes` capabilities handling, `statusProc`).

**Current:** `capabilities_info()` runs 7 `shutil.which()` calls, `browser_host_installed()` (reads JSON manifests), `discover_hyprland_signature()` (directory scan), and `browser_bridge_connected()` (Unix socket connect with 0.15 s timeout, plus `json` encode/decode) on every `codes`, `context`, and `status` command. In keyring/passphrase modes this adds latency to every refresh.

**Change:**
1. Split into `static_capabilities()` (tools + hyprland + browser host + installed dir, cached per process with a short TTL or `lru_cache`) and `bridge_connected()` (dynamic).
2. Do not call `browser_bridge_connected()` from `codes_payload()`. Return bridge status only from `status`/`context` or let QML ping the bridge lazily when the popup opens or when auto-fill UI needs it.
3. Cache `browser_host_installed()` result per process; only recheck on `install-browser-host` action or popup open.
4. In `BarWidget.qml`, avoid re-setting properties that did not change to prevent unnecessary QML notifications.

**Acceptance:**
- `codes` performs no socket connect and no `shutil.which` after the first call in a process (or in a unit test, monkeypatch `shutil.which` and count calls).
- Capabilities shown in Security & Settings remain correct after installing the browser host (invalidate cache on action).

---

### PERF-04 - Content script scans DOM on every mutation with layout reads
**Priority:** P2. **Files:** `browser-extension/content.js` (`scheduleScan` line 470, `MutationObserver` line 491, `isVisible` line 25, `detectOtpTargets` line 106, `findSplitOtpGroup` line 77).

**Current:**
- `MutationObserver` on the whole `documentElement` subtree schedules a scan 320 ms after any DOM change when no prompt is shown. On chat/SPA pages this is continuous.
- Each scan runs `document.querySelectorAll("input")` twice (split group + strong inputs) and `isVisible()` calls `window.getComputedStyle()` and `el.getBoundingClientRect()` for each candidate (forced layout).
- `findSplitOtpGroup` queries all inputs first, regardless of whether the active element is an input.
- `nearbyText` reads `container.innerText` (can trigger layout and return large text) for candidate inputs.

**Change:**
1. On mutation, cheaply check whether added/removed nodes contain an `input` (or the mutation target is inside/near an input) before scheduling a scan; ignore attribute-only changes unless relevant.
2. Throttle scans with `requestIdleCallback` (fallback `setTimeout`) and a minimum interval (e.g., 800-1000 ms); cancel pending scan before scheduling a new one.
3. Only call `findSplitOtpGroup` when `document.activeElement` is an input; only run full detection on focusin or when the current context path changes, not on every mutation.
4. Avoid repeated `getComputedStyle`/`getBoundingClientRect` for the same element within a short window; check `el.offsetParent !== null` / `el.getClientRects().length` quick path before computed style.
5. Cache `nearbyText` results per form/container and cap to the nearest label/aria text rather than `container.innerText.slice(0, 600)` for every input.
6. Do not scan while `document.hidden` (background tab), send context only when active (see BUG-03).

**Acceptance:**
- On a page that mutates the DOM every 100 ms (simple test page), the content script performs at most ~1 scan per second and does not call `getBoundingClientRect` for non-input nodes.
- OTP fields added dynamically are still detected within 1-2 s; focused OTP field prompt appears promptly via focusin.

---

### PERF-05 - Reduce process spawns per popup; optional persistent helper
**Priority:** P2 (architecture). **Files:** `BarWidget.qml`, `authenticator.py`, `native_host.py`, `README.md`.

**Current:** Every action spawns a fresh Python interpreter and re-imports all modules (`codes`, `context`, `add`, `remove`, `update`, `toggle-pin`, `reorder`, `reveal`, `qr`, `export`, `import`, `settings`, `unlock`, etc.). Opening the popup spawns `codes` and `context`; startup also spawns `status`; copying uses `wl-copy` process per copy; CLI copy spawns a sleeping Python daemon for 60 s.

**Change (incremental):**
1. Short term: keep one `context` call optional; if context is not needed (no popup), don't call it. At popup open, call a single combined `session` command that returns codes + settings + capabilities + status, and call `context` only when a browser window is active or on demand. That removes one process spawn per popup open.
2. Replace the per-copy sleeping Python worker (`launch_clipboard_clear_daemon`) with a lightweight helper: the widget already has `copyClearTimer`/`clipboardCheck`; CLI `copy` can use `systemd-run --user --on-active=60s` if available or a tiny `sh -c 'sleep 60; ...'` that does not import the whole helper. Ensure the comparison of expected clipboard content is preserved (pass expected code via a 0600 runtime file or stdin, not argv, per BUG-15).
3. Longer term: add a long-lived helper mode (`authenticator.py serve` over an AF_UNIX socket at `runtime_dir()/helper.sock`, mode 0600, peer credential check) used by QML and `native_host.py`. It caches decrypted accounts/key in memory, validates store mtime, and handles JSON requests. This removes Python startup + import + PBKDF2/secret-tool cost from every interaction. Keep CLI commands working via the same functions. Do not start automatically at login unless the widget runs; use lazy start from `BarWidget`.
4. If a daemon is added, define an idle exit (e.g., 5 min after popup closes) and ensure the store lock (BUG-16) still protects CLI mutations.

**Acceptance:**
- After `serve`, opening the popup and refreshing codes performs no Python interpreter spawns from QML.
- If implemented incrementally, measure popup-open-to-codes with 100 accounts before/after and record numbers in the PR/commit message.
- Existing CLI and native host tests pass.

---

### PERF-06 - Countdown timer alignment and refresh timing
**Priority:** P3. **Files:** `BarWidget.qml` (`codeTick` line 791, `clockBase`/`clockReceivedAt`, `refreshCodes` line 539), `Model.js` (`remainingSeconds` line 322, `needsRefresh` line 331).

**Current:** `codeTick` is a free-running 1000 ms timer started when the popup opens. If it starts at t=0.3 s, ticks happen at 0.3, 1.3, ...; when a period ends at t=30.0, the refresh triggers at ~30.3 s plus process time (~0.12 s), so the old code can show for ~0.4-1.1 s past its validity and the countdown shows 1 while the code is already expired. Individual accounts can have different periods (1-300 s), but one global tick drives them.

**Change:**
1. On codes load, compute the next boundary from the helper's `now` and each account's period; schedule a single-shot timer to fire at the earliest boundary (minus a small lead, e.g., 150 ms), show a new code when the response arrives (or compute the next code locally? no, secret is not in QML; keep helper refresh).
2. Align the 1 s UI tick to the next integer second (`interval = 1000 - (Date.now() % 1000)`) and update `nowSec` from server-anchored clock, not wall-clock jumps; handle suspend/resume by recomputing from `clockBase`+elapsed and refreshing immediately on resume.
3. Better UX: when `remaining <= 5`, show next code (already), and refresh at the boundary so the displayed code never lags. Optionally have the helper return `periodStart` and `periodEnd` for each account to let QML schedule exactly.

**Acceptance:**
- Displayed code changes within 250 ms after period boundary (with helper round trip included).
- Countdown second display stays aligned to the real remaining seconds; no display of an expired code.

---

### PERF-07 - Share limit constants and reduce duplication
**Priority:** P3. **Files:** `authenticator.py` lines ~484-510 (`MAX_ACCOUNTS`, `MAX_LABEL`, etc.), `Model.js` lines 5-9, `PopupContent.qml` service badges vs `SERVICE_BADGES` in `Model.js` vs `SERVICE_DOMAIN_ALIASES` in `authenticator.py`.

**Current:** Limits and service metadata are duplicated between Python and JS. Drift can cause UI/backend mismatch (e.g., a label accepted in QML sanitization but rejected by Python or vice versa). Service icon list exists only in JS; domain alias list only in Python; adding a service requires editing both.

**Change:** Send a `limits` object in a new `constants` or `status` response (or keep a shared `constants.json` read by both) and have `BarWidget`/`Model.js` use the backend values when available, with current values as fallback. Keep `SERVICE_BADGES` and `SERVICE_DOMAIN_ALIASES` in one source if practical (e.g., Python emits badge data in `codes` per account or a small `services` table; or generate `Model.js` constants in a test check). At minimum add a test asserting Python and JS `MAX_*` constants match.

**Acceptance:** Test compares constants; no behaviour change.

---

## Feature improvements

### FEAT-01 - Show site hostname in browser fill prompt and add per-site ignore list
**Priority:** P2. **Files:** `browser-extension/content.js` (`renderPrompt` line 261), `manifest.json` (permissions), `background.js`.

**Current:** The inline prompt shows matched account names and a "Fill ..." button, but not the current site's hostname. A user cannot easily confirm the page is the right origin, especially on phishing pages with a matching page title or issuer hint. There is no way to suppress prompts on a site.

**Change:**
1. Show `location.hostname` (and optionally a warning icon if the hostname has no match to the account's domain/alias) in the prompt header.
2. Add a "Never ask on this site" link in the prompt; store an ignore list in `chrome.storage.local` (add `"storage"` permission to `browser-extension/manifest.json`). Check it before reporting/rendering. Also add an options page or popup to manage ignored sites (optional).
3. Require user click for fill when the hostname does not match the account's issuer/domain/hint; keep auto-fill only for high-confidence exact host matches (score threshold already in `submit`/trigger paths).
4. Ensure `get-code` requests include `hostname` so native host can log/validate (do not weaken existing `userTriggered` check).

**Acceptance:**
- Prompt shows the hostname; clicking "Never ask on this site" stops prompts on that hostname after reload.
- Existing content script tests/preview still pass.

---

### FEAT-02 - Save QR code as PNG
**Priority:** P2. **Files:** `authenticator.py` (`render_qr_png` line 442, `qr_account` line 2237, `main`), `tests/test_authenticator.py` line 768 (already tests PNG generation), `PopupContent.qml` QR page around line 1498 (`qrCanvas`), `BarWidget.qml` (`showQrPage` line 281 / `finishAction` qr handling).

**Current:** `render_qr_png()` exists and is tested, but no command or UI path uses it. QR page only draws the matrix on a Canvas.

**Change:**
1. Extend `qr_account()` to accept `format: "png"` or add command `qr-png` that returns/ writes PNG bytes; for file output, add `--out PATH` CLI flag and `out_path` payload (validate path, write with `atomic_write_text` binary variant or write bytes with 0600/0644 as appropriate). Prefer returning base64 PNG in JSON for QML to save via `Process`/File dialog, or use an out path passed by UI.
2. In the QR page, add a "Save PNG" button; default filename `omarchy-authenticator-<issuer>-<timestamp>.png` in `~/Downloads` or chosen path. Show saved path status with existing status text pattern.
3. Update README.

**Acceptance:**
- `authenticator.py qr-png --id ... --out /tmp/test.png` creates a valid PNG readable by `zbarimg`/Pillow; UI save reports the path.
- Permission of written file is 0600 or chosen safe mode; existing `render_qr_png` test passes.

---

### FEAT-03 - Additional import formats
**Priority:** P2. **Files:** `authenticator.py` (`parse_import_text` line 1500), `tests/test_authenticator.py`, `PopupContent.qml` import hint text, `README.md`.

**Current:** Import supports `otpauth://` URIs, `Name | secret`/TSV lines, and Google Authenticator migration URIs. Users of Aegis, 2FAS, Bitwarden, or generic CSV are not covered.

**Change (incremental):**
1. Add JSON detection in `parse_import_text`/`import_payload`: if the text parses as JSON, recognize:
   - Aegis plaintext export (`{"db": {"entries": [...]}}` with `type: "totp"`, `info.secret`, `info.issuer`, `info.alias`, `info.digits`, `info.period`, `info.algo`; skip/note encrypted entries).
   - 2FAS export (`services`/`schemaVersion` shape; map `otpauth` field if present).
   - Generic list of objects with `issuer`/`label`/`secret`/`algorithm`/`digits`/`period`.
2. Add CSV parsing (header-based) with columns `name,issuer,secret,algorithm,digits,period`, using `csv.DictReader` on bounded text.
3. Keep the existing result summary (`added`, `duplicates`, `failed`, `errors`) and batch fields; record rejected entries with line/index.
4. Bound sizes with existing `MAX_IMPORT_TEXT`, `MAX_IMPORT_LINES`; avoid enabling arbitrary URL fetching/network.

**Acceptance:** Fixture exports for Aegis/2FAS/CSV import into a temporary store with correct fields; malformed input yields per-line errors and partial import; existing Google/URI tests pass.

---

### FEAT-04 - HOTP (counter-based) support
**Priority:** P2. **Files:** `authenticator.py` (`parse_otpauth` line 1213, `parse_otp_parameters` line 1349, `decode_migration_uri` line 1437, `totp_code`/new `hotp_code`, `normalize_stored_account`, `codes_payload`, `add_account`, `update_account`, `remove_account`/counter increment command), `Model.js`, `PopupContent.qml`, tests.

**Current:** Only TOTP is supported; `parse_otpauth` rejects non-`totp` netloc; `parse_otp_parameters` skips type 1 (HOTP) in migration exports (`type_value not in (0, 2)`). Steam-style custom alphabets are not handled (separate feature).

**Change:**
1. Extend account schema with optional `type: "totp"|"hotp"` and `counter` (int >= 0, bounded e.g. <= 2^31-1), default `totp` for backward compatibility; store version can remain 1 if extra keys are optional and normalization defaults them. Update `public_account`/`normalize_stored_account`/`add_account`/`import`.
2. Implement `hotp_code(secret, counter, digits, algorithm)` using the same dynamic truncation; TOTP can reuse it with counter = floor(time/period).
3. `otpauth://hotp/...` parsing with `counter=` param; migration proto type 1 with field 7 counter.
4. Add JSON command `advance-hotp` (or `code-for-id` with `advance: true` after copy/fill); ensure counter increment is atomic under store lock and saved. UI: show HOTP badge/counter and an explicit "Next code"/advance action rather than countdown bar; disable countdown/refresh timer for HOTP accounts.
5. Tests: RFC 4226 HOTP vectors, migration type 1, copy increments counter once, persistence.

**Acceptance:** RFC 4226 test vectors pass for 6/8 digits with SHA1/256/512; existing TOTP tests unaffected; store remains backward compatible.

---

### FEAT-05 - Undo delete instead of only 4 s confirmation
**Priority:** P3. **Files:** `PopupContent.qml` (`startDeleteConfirm` line 215, row delete UI lines ~970-1040), `BarWidget.qml` (`finishRemove` line 680), `authenticator.py` (no change needed if undo re-adds).

**Current:** Delete requires a 4 s inline confirm, then immediately removes and saves. No undo; accidental confirm loses the account (user must re-enter secret).

**Change:** Keep confirmation, and on confirm remove via helper but keep the removed account object (including secret? QML never receives secrets; helper must return deleted account's otpauth URI or store a short-lived undo snapshot in helper/runtime dir with 0600 permissions for ~30 s) and show an "Undo" toast. Add helper command `restore-undo` or `re-add` that re-imports the URI, or implement delete as move to a `trash` list in the store file for 30 s. Ensure undo restores pinned/order/matchHints. Clear undo snapshot on new action/lock. Simpler alternative: helper `remove` returns the `otpauth://` URI (secret) only to the widget; widget holds it in memory for 30 s and can `add` it back. Be mindful of secret exposure in QML memory/logs; avoid printing it.

**Acceptance:** Delete then Undo within 30 s restores the account with same fields/order; after 30 s or lock, Undo is unavailable; secret is not written to logs or disk in plaintext outside store.

---

### FEAT-06 - Configurable clipboard clear delay and per-account settings
**Priority:** P3. **Files:** `Model.js` (`sanitizeSettings` line 217), `authenticator.py` (`load_settings`, `save_settings`, `run_clipboard_clear_worker`, `launch_clipboard_clear_daemon`), `BarWidget.qml` (`copyClearTimer` line 840, `copyAccount`), `PopupContent.qml` settings page, `i18n/en.json`, tests.

**Current:** Clipboard auto-clear is fixed at 60 s in QML and helper; `closeOnCopy` and other settings exist but copy clear delay is not configurable. No per-account overrides (e.g., copy next code default, auto-fill enabled/disabled, icon override).

**Change:**
1. Add setting `clipboardClearSeconds` with choices (e.g., 15, 30, 60, 120) validated in Python `save_settings`/`Model.sanitizeSettings`; default 60. Pass to `copyClearTimer.interval` and CLI `copy`/`run_clipboard_clear_worker` clamp.
2. Optionally add per-account fields (e.g., `noAutofill` boolean, `icon`/`color` override, `notes`) sanitized in `Model.sanitizeAccount` and `normalize_stored_account`; UI edit form fields. Keep schema backward compatible.
3. Sync `Model.js` limits/settings across front/back.

**Acceptance:** Changing delay in settings changes timer interval and CLI worker delay; existing store loads with defaults.

---

### FEAT-07 - Partial backup import with summary/merge options
**Priority:** P3. **Files:** `authenticator.py` (`import_backup_payload` line 2298, `commit_import` line 1544), `BarWidget.qml` (`finishAction` import-backup), tests.

**Current:** `import_backup_payload` decrypts a backup and calls `commit_import(imported, [], store_path)`. If adding all accounts would exceed `MAX_ACCOUNTS`, it raises `too_many_accounts` and imports nothing. Duplicate detection uses `(secret, issuer.casefold(), label.casefold())`; merge strategies are not configurable, and errors only report counts without line/entry detail. It also ignores the backup envelope's mode metadata beyond decrypting with the provided passphrase.

**Change:** Return a summary with `added`, `duplicates`, `failed`, and `remaining`; if over capacity, import as many as fit and report `too_many_accounts` count or a partial flag (decide consistent with existing bulk import semantics; add tests). Optionally support `mode: "replace"` with explicit confirmation and atomic backup of current store before replacing. Return per-entry indices for rejected entries. Validate backup envelope fields (iterations bounds, salt length) as in `resolve_vault_key`.

**Acceptance:** Test backup with >MAX_ACCOUNTS capacity returns partial summary and saves up to limit without corrupting store; existing round-trip test passes.

---

### FEAT-08 - Lock on Hyprland lock/idle and configurable idle timeout
**Priority:** P3. **Files:** `BarWidget.qml` (`sleepWatcher`), `authenticator.py` (`watch_windows` or new `watch-session`), `README.md`.

**Current:** Auto-lock uses session file expiry refreshed on reads; there is no explicit idle detection beyond `autoLockMinutes` settings (0, 5, 15, 60). Screen lock is only partially watched (see BUG-04). Suspend lock exists via logind watcher only in passphrase mode.

**Change:** Add an idle watcher using Hyprland events (`idle`/`active`, `lock`/`unlock`) or `hypridle` integration; lock when idle exceeds `autoLockMinutes` (even if widget is not reading) and on `lock`. For keyring mode there is no session key; decide whether to lock UI only. Keep no-network constraint. Add clear settings labels and tests for pure state logic.

**Acceptance:** With 5-minute auto-lock, after 5 minutes idle on Hyprland `codes` returns locked; focusing popup after lock shows unlock screen; unlocking works.

---

### FEAT-09 - Search across match hints/domains and tag/folder grouping
**Priority:** P3. **Files:** `Model.js` (`filterAccounts` line 242), `PopupContent.qml` search placeholder/local result display, `authenticator.py` store normalization.

**Current:** Search matches issuer and label only. `matchHints` are used for auto-fill matching but not searchable/visible in the list. No tags/folders for larger vaults.

**Change:** Include `matchHints` in `filterAccounts` haystack and show a small hint in the edit UI/list; add optional `tags` array per account with validation/limit, a tag filter/group header in the list (maintain pinned grouping), and search syntax `tag:work` (simple parser). Keep 100-account UI performant (see BUG-12).

**Acceptance:** Searching a hint finds the account; tag filter works; store normalizes older accounts without tags to `[]`; tests for filtering.

---

## Suggested implementation order for a coding agent

1. **Safety/security first:** BUG-15 (stdin codes/passphrase), BUG-05 (env passphrase), BUG-01 (Firefox bridge), BUG-10 (no wtype fallback in browser), BUG-03 (active tab context), BUG-02 (split detection), BUG-04 (verify/lock).
2. **Remove obvious waste:** BUG-09 (dead code), BUG-07 (one keyring lookup), BUG-06 (session writes), BUG-08 (async native host), PERF-01 (lazy crypto + caches), PERF-02 (next_code), PERF-03 (caps cache).
3. **UI performance:** BUG-12 (in-place code updates), PERF-06 (timer alignment), PERF-04 (content script scan throttle), BUG-11 (watch-windows throttle/cache).
4. **Reliability/portability:** BUG-14 (python path/import error), BUG-16 (store lock), BUG-17 (error codes), BUG-13 (toast).
5. **Features:** FEAT-01, FEAT-02 (quick wins), then FEAT-03, FEAT-04, FEAT-05, FEAT-06, FEAT-07, FEAT-08, FEAT-09.
6. **Architecture:** PERF-05 (combined `session` command, then optional `serve` daemon), PERF-07 (shared constants).

---

## Verification commands

Run after changes (existing README commands plus targeted new tests):

```bash
cd ~/Projects/Plugins/Authenticator
python3 tests/test_authenticator.py
python3 tests/test_qml_logic.py
python3 tests/render_preview.py --state all --out /tmp/authenticator-preview.png
omarchy plugin validate .
```

Additional checks to add as tests:
- `test_authenticator.py`: lazy import (`cryptography` not in `sys.modules` after importing helper), keyring lookup count, session file not rewritten on read, env passphrase locking, no `wtype` fallback for browser tab, store lock concurrency, `next_code` only near boundary, HOTP vectors, import formats.
- `test_qml_logic.py`: code refresh preserves list identity/scroll (`mergeCodes`/model update), settings clipboard delay.
- Extension tests: add a small Node/JSDOM or browser harness (or manual test page) for split-digit wrappers, generic 6-box form rejection, active-tab context, prompt hostname/ignore list.
- Performance measurement script/record: time `codes` with 0 and 100 accounts before/after, measure popup open latency.

## Constraints and notes

- Do not add network calls; keep QR scanning via `wl-paste`/`zbarimg` and backups local.
- Keep `OMARCHY_AUTHENTICATOR_STORE`, `OMARCHY_AUTHENTICATOR_RUNTIME`, and test env overrides working for existing tests; restrict `OMARCHY_AUTHENTICATOR_PASSPHRASE`/`NOW` as described.
- Preserve atomic store writes, 0700/0600 permissions, symlink rejection, and existing error code contract (`Model.js` expects lowercase snake_case error codes; add new codes to `ERROR_MESSAGES`, `i18n/en.json`, and `ERROR_MESSAGES` fallback as needed).
- Keep secrets out of stdout/stderr/logs and process argv (BUG-15).
- Update `README.md`, `manifest.json` version, and `i18n/en.json` for user-visible changes.
