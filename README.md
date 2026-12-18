# Authenticator

Time-based (TOTP) and counter-based (HOTP) authenticator in the Omarchy bar. The
widget sits on the right side of the bar and opens a popup with your current
codes. Click a code to copy it; the clipboard clears after a configurable delay
(default 60 seconds), and only if the code is still on the clipboard.

## Add an account

Open the popup and choose **Add**.

- Paste a setup link (`otpauth://totp/...`) into the setup key field. The link
  sets the service and account name.
- Or enter a name (for example `GitHub: you@example.com`) and the Base32
  setup key shown by the service. A name with a colon becomes service and
  account.

SHA1, SHA256, and SHA512 codes are supported, with 6 or 8 digits and any time
step from 1 to 300 seconds. The default is SHA1, 6 digits, 30 seconds.

## Bulk import

Open the popup and choose **Import**. Paste one account per line:

- An `otpauth://totp/...` or `otpauth://hotp/...` link.
- `Name | setup key`, or `Service: account | setup key`. A tab also works
  instead of `|`.
- A Google Authenticator export link (`otpauth-migration://offline?data=...`).
- Plaintext Aegis JSON, 2FAS JSON, generic JSON arrays, or header-based CSV.

Choose **Import** to add them all in one save. The popup reports how many
accounts were added, skipped as duplicates, or rejected because a line was
invalid. Valid lines still import when other lines fail.

### Import from Google Authenticator

Google Authenticator has no public sign-in or import API for other apps, so
this plugin cannot sign in with your Google account. It supports Google
Authenticator's official export instead:

1. In Google Authenticator, open **Transfer accounts** (**Transfer codes** on
   Android), then **Export accounts** (**Export codes** on Android).
2. Pick the accounts and let the app show the export QR code.
3. Copy a screenshot of the QR code to the clipboard.
4. Choose **Scan QR from clipboard** in the Import page.

Google splits more than 10 accounts into several QR codes. Scan each one;
the popup shows which code in the batch was imported. Pasting the decoded
`otpauth-migration://` link into the import box also works.

QR scanning uses `wl-paste` and `zbarimg` (from the `zbar` package). The
widget still makes no network requests.

## Features & Shortcuts

- **Search, Tags & Keyboard Navigation**: Type immediately in the search bar to filter by issuer, label, match hints, or `tag:<name>`. Use `Up`/`Down` to select, `Enter` to copy, `Shift+Enter` (or `Shift+Click`) to copy the upcoming code when expiring, `Ctrl+Enter` to auto-fill/auto-type, and `Ctrl+1`..`Ctrl+9` to quick-copy visible rows. First `Escape` clears the filter; second `Escape` closes the popup.
- **Context-Aware Auto-Fill**:
  - **Chrome / Chromium Extension (`browser-extension/`) and Firefox Extension (`browser-extension-firefox/`)**: Detect 2FA/OTP inputs (single fields and split digit boxes) and automatically fill the code directly into the DOM via `native_host.py` when there is a single confident match on the site's hostname. When auto-fill is not possible (locked vault, multiple or weak matches, an unverified host, or a failed fill), they fall back to a prompt pill with the site hostname (plus a "Never ask on this site" ignore toggle) so you can click to fill manually (or press `Alt+Shift+A`). Load the Chrome folder in `chrome://extensions` and select `manifest.json` in the Firefox folder from `about:debugging` (This Firefox > Load Temporary Add-on). Firefox/Zen without the extension installed still use Hyprland window title matching.
  - **Desktop & Global Hotkey (`Super+Alt+O`)**: Runs `authenticator.py autofill` to match the active Chrome or Firefox tab, or the Hyprland window (`hyprctl activewindow` + terminal child process), auto-filling immediately when there is a single confident match or opening the popup with suggested matches / unlock prompt.
  - **App 2FA Window Prompts**: Watches Hyprland window events (`watch-windows`) and sends a transient desktop notification with a **Fill** action when an app requests a 2FA code (toggleable in **Security & Settings**).
  - **Custom Match Hints, Tags & Per-Account Options**: Edit any account (`󰏫`) to add comma-separated domains/keywords (`matchHints`), tags, optional notes, or disable auto-fill (`noAutofill`).
- **Edit, Pin, Reorder, HOTP & Undo Delete**: Pin critical accounts (`󰐃`) above others, edit metadata or reveal/show QR (`󰏫`), advance HOTP counter codes (`󰒭`), reorder within pinned/unpinned groups, confirm deletions inline within 4 seconds (`󰆴`), and undo accidental deletions within 30 seconds.
- **Export, PNG QR & Backup**: Export all accounts as `otpauth://` URIs (copied with auto-clear), save/restore passphrase-encrypted `.json.enc` backups (with partial/replace merge support), display a scannable QR code per account, or save it directly as a PNG (`qr-png`).
- **Screen-Region & Drag-and-Drop QR Import**: Capture a screen region directly (`grim` + `slurp` piped in memory to `zbarimg`) or drop a `.png`/`.jpg`/`.webp` QR image onto the Import box.
- **Service Icons & Next-Code Preview**: Known services show Nerd Font icons and brand colors; unknown services show a deterministic monogram. When `<= 5s` remain, the next time-step code is previewed.

## Security & Storage

The helper keeps accounts in:

```
${XDG_DATA_HOME:-~/.local/share}/omarchy-authenticator/accounts.json
```

The directory is mode `0700` and the file is mode `0600`. Existing `v1` plaintext stores continue to work seamlessly, or you can upgrade to an encrypted `v2` vault (PBKDF2-HMAC-SHA256 + AES-256-GCM passphrase or Freedesktop `secret-tool` keyring) from **Security & Settings** (creating an atomic `.v1.bak` backup on upgrade). Configurable auto-lock timeout (`0`, `5m`, `15m`, `60m`), lock-on-sleep / Hyprland lock & idle (`watch-session` / logind), clipboard clear delay (`15s`, `30s`, `60s`, `120s`), and `closeOnCopy` are stored in `accounts.settings.json`. The widget makes no network requests.

## Requirements & Environment

- Required for encrypted vaults/backups: `python-cryptography` (plaintext `v1` stores run without it).
- Optional desktop tools: `wl-clipboard` (`wl-copy`/`wl-paste`), `zbar` (`zbarimg`), `grim` + `slurp` (screen QR), `wtype` (desktop auto-type), `libsecret` (`secret-tool` for keyring mode), `gdbus` (sleep/session lock watcher).
- Override the Python interpreter used by the widget via `OMARCHY_AUTHENTICATOR_PYTHON` (defaults to `python3` from `PATH`).

## CLI Subcommands

```bash
./authenticator.py list [--json] [--passphrase-stdin|--passphrase-file PATH]
./authenticator.py code <query>
./authenticator.py copy <query>     # copies via wl-copy --sensitive stdin & clears after delay
./authenticator.py type <query>     # auto-types via wtype stdin
./authenticator.py autofill         # context-aware auto-fill for active browser tab / window
./authenticator.py qr-png --id <id> [--out PATH]
./authenticator.py install-browser-host
./authenticator.py export --format uri|encrypted [--passphrase-stdin|--passphrase-file PATH] [--out ...]
./authenticator.py serve            # optional local Unix helper socket (auto-started by widget)
```

The helper accepts `OMARCHY_AUTHENTICATOR_STORE` to point at another account
file, and `OMARCHY_AUTHENTICATOR_NOW` (test-only) to pin the clock for tests.
For CLI automation on encrypted vaults, use `--passphrase-stdin` or
`--passphrase-file`, or explicitly pass `--allow-env-passphrase` with
`OMARCHY_AUTHENTICATOR_PASSPHRASE` (ignored by background/widget commands).

## Files

| File | Purpose |
|---|---|
| `manifest.json` | Plugin manifest and bar widget placement |
| `BarWidget.qml` | Bar icon, popup host, helper processes, clipboard handling |
| `PopupContent.qml` | Popup list, countdown, add form, and import page |
| `Model.js` | Bounds checks, code grouping, countdown, refresh and import result helpers |
| `authenticator.py` | Secret storage, otpauth and Google export parsing, TOTP, QR scanning, matching & autofill |
| `native_host.py` | Chrome and Firefox Native Messaging host and local Unix bridge for browser auto-fill |
| `browser-extension/` | Unpacked MV3 Chrome/Chromium extension for OTP field detection and DOM fill |
| `browser-extension-firefox/` | Unpacked MV3 Firefox extension for OTP field detection and DOM fill |
| `i18n/en.json` | English strings |
| `tests/` | Helper tests, QML logic tests, QR fixture, and a popup preview harness |

## Tests

```bash
python3 tests/test_authenticator.py
python3 tests/test_qml_logic.py
python3 tests/render_preview.py --state all --out /tmp/authenticator-preview.png
omarchy plugin validate .
```

`test_authenticator.py` checks RFC 6238 test vectors, otpauth parsing, Google
Authenticator migration decoding, bulk import, QR scanning, input validation,
atomic storage permissions, and CLI output. `test_qml_logic.py` loads the real
widget offscreen and drives loading, add, bulk import, QR import, copy, remove,
error, and markup-label cases with a fixture store and QR image.
`render_preview.py` renders popup states in a temporary floating window and
saves PNGs, without touching the running bar or the real store. Both need
Quickshell and Omarchy's shell modules; `OMARCHY_SHELL` can point at a checkout
when they are not at `/usr/share/omarchy/shell`. QR tests also use `zbarimg`.

## Bar placement

```bash
omarchy plugin enable manyeeter.authenticator
omarchy bar move manyeeter.authenticator --after omarchy.power
```

`omarchy bar put` adds a widget and leaves one already on the bar where it
is. Use `omarchy bar move` to place it after the last right-side widget and
keep it at the top-right end of the bar. Enable and disable it with
`omarchy plugin enable` and `omarchy plugin disable`. Settings are not
required.
