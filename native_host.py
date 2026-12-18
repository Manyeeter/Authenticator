#!/usr/bin/env python3
"""Chrome Native Messaging host and local Unix bridge for Omarchy Authenticator.

Speaks Chrome's 4-byte little-endian length-prefixed JSON protocol on stdio and
exposes a private (0600) Unix domain socket so the Omarchy bar widget or global
hotkey can query the active browser tab and fill an OTP input on demand.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import authenticator as auth  # noqa: E402
except Exception as exc:  # pragma: no cover - startup failure path
    sys.stderr.write(f"omarchy-authenticator native_host: failed to import authenticator: {exc}\n")
    sys.stderr.flush()
    sys.exit(1)

MAX_NATIVE_BYTES = 1_048_576


def detect_browser(argv: list[str] | None = None) -> str:
    """Return which browser started this host from its launch arguments."""
    args = [str(arg) for arg in (sys.argv[1:] if argv is None else argv)]
    for arg in args:
        if arg.startswith("chrome-extension://"):
            return "chromium"
    for arg in args:
        if arg == auth.FIREFOX_EXTENSION_ID or arg.endswith(f"/{auth.NATIVE_HOST_NAME}.json"):
            return "firefox"
    return "chromium"


class NativeBridge:
    def __init__(self, store_path: Path | None = None, browser: str | None = None) -> None:
        self.store_path = store_path or auth.default_store_path()
        self.browser = auth._browser_family(browser) if browser else detect_browser()
        self._stdout_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[str, dict] = {}
        self._counter = 0
        self._stop = threading.Event()
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="auth-native")
        self._cache_lock = threading.Lock()
        self._cached_vault: dict | None = None
        self._cached_sig: tuple | None = None
        self._cached_at = 0.0
        self._contexts_by_tab: dict[int, dict] = {}

    def write_native(self, payload: dict) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_NATIVE_BYTES:
            return
        header = struct.pack("<I", len(encoded))
        with self._stdout_lock:
            sys.stdout.buffer.write(header)
            sys.stdout.buffer.write(encoded)
            sys.stdout.buffer.flush()

    def read_native(self) -> dict | None:
        raw_len = sys.stdin.buffer.read(4)
        if not raw_len or len(raw_len) < 4:
            return None
        (length,) = struct.unpack("<I", raw_len)
        if length <= 0 or length > MAX_NATIVE_BYTES:
            return None
        raw_body = sys.stdin.buffer.read(length)
        if len(raw_body) < length:
            return None
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def call_browser(self, payload: dict, timeout: float = 0.45) -> dict | None:
        with self._pending_lock:
            self._counter += 1
            bridge_id = f"b{self._counter}"
            slot = {"event": threading.Event(), "response": None}
            self._pending[bridge_id] = slot
        msg = dict(payload)
        msg["bridgeId"] = bridge_id
        try:
            self.write_native(msg)
        except OSError:
            with self._pending_lock:
                self._pending.pop(bridge_id, None)
            return None
        ok = slot["event"].wait(timeout=timeout)
        with self._pending_lock:
            self._pending.pop(bridge_id, None)
        if not ok:
            return None
        return slot["response"]

    def _get_vault_cached(self) -> dict:
        store_sig = auth._stat_sig(self.store_path)
        sess_sig = auth._stat_sig(auth.session_file_for(self.store_path))
        sig = (store_sig, sess_sig)
        now = time.monotonic()
        with self._cache_lock:
            if self._cached_vault is not None and sig == self._cached_sig:
                if self._cached_vault.get("mode") != "keyring" or (now - self._cached_at) < 3.0:
                    return self._cached_vault
        vault = auth.open_vault(self.store_path, refresh_session=False)
        with self._cache_lock:
            self._cached_vault = vault
            self._cached_sig = sig
            self._cached_at = time.monotonic()
        return vault

    def _invalidate_vault_cache(self) -> None:
        with self._cache_lock:
            self._cached_vault = None
            self._cached_sig = None

    def _match_context_cached(self, ctx: dict) -> dict:
        vault = self._get_vault_cached()
        if vault["locked"]:
            return {"ok": True, "locked": True, "vaultMode": vault["mode"], "matches": []}
        matches = auth.match_accounts(vault["accounts"], ctx, for_autofill=True)
        return {"ok": True, "locked": False, "vaultMode": vault["mode"], "matches": matches}

    def _handle_otp_context(self, request_id: object, safe_ctx: dict) -> None:
        is_active = bool(safe_ctx.get("isActiveTab", True) and safe_ctx.get("active", True) and safe_ctx.get("windowFocused", True))
        tab_id = safe_ctx.get("tabId")
        frame_id = safe_ctx.get("frameId", 0)
        if isinstance(tab_id, int):
            with self._cache_lock:
                prev = self._contexts_by_tab.get(tab_id)
                if frame_id == 0 or safe_ctx["hasOtpField"] or prev is None:
                    self._contexts_by_tab[tab_id] = safe_ctx
                if len(self._contexts_by_tab) > 64:
                    oldest_key = next(iter(self._contexts_by_tab))
                    self._contexts_by_tab.pop(oldest_key, None)
        if is_active:
            auth.write_runtime_json(auth.browser_context_path(), safe_ctx)
        try:
            res = self._match_context_cached(safe_ctx)
        except auth.AuthError as exc:
            res = auth.error_payload(exc)
        self.write_native({**res, "type": "response", "requestId": request_id})

    def _handle_worker_message(self, msg: dict) -> None:
        msg_type = str(msg.get("type") or "")
        request_id = msg.get("requestId")

        if msg_type == "otp-context":
            ctx = msg.get("context") if isinstance(msg.get("context"), dict) else msg
            safe_ctx = {
                "tabId": ctx.get("tabId"),
                "windowId": ctx.get("windowId"),
                "frameId": ctx.get("frameId", 0) if isinstance(ctx.get("frameId"), int) else 0,
                "active": bool(ctx.get("active", True)),
                "windowFocused": bool(ctx.get("windowFocused", True)),
                "isActiveTab": bool(ctx.get("isActiveTab", True)),
                "url": str(ctx.get("url") or "")[:2048],
                "origin": str(ctx.get("origin") or "")[:512],
                "hostname": str(ctx.get("hostname") or "")[:255],
                "title": str(ctx.get("title") or "")[:256],
                "usernameHint": str(ctx.get("usernameHint") or "")[:120],
                "digits": ctx.get("digits"),
                "hasOtpField": bool(ctx.get("hasOtpField", False)),
                "hasFocusedOtp": bool(ctx.get("hasFocusedOtp", False)),
                "browser": self.browser,
                "updatedAt": time.time(),
            }
            self._handle_otp_context(request_id, safe_ctx)
            return

        if msg_type == "get-code":
            if msg.get("userTriggered") is not True:
                self.write_native({
                    "type": "response",
                    "requestId": request_id,
                    **auth.error_payload(auth.AuthError("invalid_input")),
                })
                return
            try:
                req = dict(msg)
                req.setdefault("advance", True)
                res = auth.code_for_id_payload(req, self.store_path)
                self._invalidate_vault_cache()
            except auth.AuthError as exc:
                res = auth.error_payload(exc)
            self.write_native({**res, "type": "response", "requestId": request_id})
            return

        if msg_type == "add-hint":
            try:
                res = auth.add_hint_account(msg, self.store_path)
                self._invalidate_vault_cache()
            except auth.AuthError as exc:
                res = auth.error_payload(exc)
            self.write_native({**res, "type": "response", "requestId": request_id})
            return

        if msg_type == "open-popup":
            ctx = dict(msg.get("context")) if isinstance(msg.get("context"), dict) else {}
            ctx["browser"] = self.browser
            auth.write_runtime_json(auth.pending_autofill_path(), {"context": ctx, "createdAt": time.time()})
            auth._summon_plugin_with_context(ctx)
            self.write_native({"type": "response", "requestId": request_id, "ok": True})
            return

    def handle_native_message(self, msg: dict) -> None:
        msg_type = str(msg.get("type") or "")
        request_id = msg.get("requestId")

        if msg_type == "bridge-response":
            bridge_id = str(msg.get("bridgeId") or "")
            with self._pending_lock:
                slot = self._pending.get(bridge_id)
                if slot is not None:
                    slot["response"] = msg.get("data") if isinstance(msg.get("data"), dict) else {"ok": False}
                    slot["event"].set()
            return

        if msg_type == "ping":
            self.write_native({"type": "response", "requestId": request_id, "ok": True})
            return

        if msg_type in ("otp-context", "get-code", "add-hint", "open-popup"):
            self._executor.submit(self._handle_worker_message, msg)
            return

        self.write_native({
            "type": "response",
            "requestId": request_id,
            **auth.error_payload(auth.AuthError("unknown_command")),
        })

    def _serve_socket(self) -> None:
        auth.ensure_runtime_dir()
        sock_path = auth.browser_bridge_socket_path(self.browser)
        try:
            if sock_path.exists() and not sock_path.is_symlink():
                sock_path.unlink()
        except OSError:
            return

        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            server.listen(8)
            server.settimeout(0.5)
            while not self._stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(1.0)
                    try:
                        raw = conn.recv(65536).decode("utf-8", errors="replace").strip()
                        req = json.loads(raw.splitlines()[0]) if raw else {}
                    except (OSError, ValueError):
                        req = {}
                    if not isinstance(req, dict):
                        req = {}
                    rtype = str(req.get("type") or "")
                    if rtype == "ping":
                        reply = {"ok": True}
                    elif rtype == "query-active-tab":
                        resp = self.call_browser({"type": "query-active-tab"}, timeout=0.4)
                        reply = resp if isinstance(resp, dict) else {"ok": False}
                    elif rtype == "fill-tab":
                        resp = self.call_browser(
                            {"type": "fill-tab", "tabId": req.get("tabId"), "code": req.get("code")},
                            timeout=0.55,
                        )
                        reply = resp if isinstance(resp, dict) else {"ok": False, "filled": False}
                    else:
                        reply = {"ok": False, "error": "unknown_command"}
                    try:
                        conn.sendall((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
                    except OSError:
                        pass
        finally:
            try:
                server.close()
            except OSError:
                pass
            try:
                if sock_path.exists() and not sock_path.is_symlink():
                    sock_path.unlink()
            except OSError:
                pass

    def run(self) -> int:
        thread = threading.Thread(target=self._serve_socket, daemon=True)
        thread.start()
        try:
            while True:
                msg = self.read_native()
                if msg is None:
                    break
                self.handle_native_message(msg)
        finally:
            self._executor.shutdown(wait=True)
            self._stop.set()
            thread.join(timeout=1.0)
        return 0


def main() -> int:
    return NativeBridge().run()


if __name__ == "__main__":
    sys.exit(main())
