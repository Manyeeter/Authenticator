#!/usr/bin/env python3
"""Offscreen checks for the authenticator widget and its QML safety rules.

The widget under test is the real BarWidget.qml / PopupContent.qml, with the
layer-shell KeyboardPanel replaced by a plain Item and the clipboard commands
replaced by logging stubs. The Python helper is real and uses a temp store.
"""

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHELL = Path(os.environ.get("OMARCHY_SHELL", "/usr/share/omarchy/shell"))
sys.path.insert(0, str(ROOT))

import authenticator as auth  # noqa: E402


def text_blocks(source: str):
    for match in re.finditer(r"(?m)^\s*Text\s*\{", source):
        start = match.end() - 1
        depth = 0
        index = start
        while index < len(source):
            char = source[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    yield source[start:index + 1]
                    break
            index += 1


def check_qml_safety_and_strings():
    qml_files = [ROOT / "BarWidget.qml", ROOT / "PopupContent.qml"]
    text_count = 0
    literal_keys = set()
    for path in qml_files:
        source = path.read_text(encoding="utf-8")
        for key in re.findall(r'strings\.t(?:n)?\("([^"]+)"', source):
            literal_keys.add(key)
        for block in text_blocks(source):
            text_count += 1
            assert "textFormat: Text.PlainText" in block, f"{path.name}: Text without PlainText:\n{block}"
    assert text_count >= 10, f"expected the popup's Text elements, found {text_count}"

    catalog = json.loads((ROOT / "i18n/en.json").read_text(encoding="utf-8"))
    for key, value in catalog.items():
        if isinstance(value, dict):
            assert isinstance(value.get("one"), str) and value.get("one"), key
            assert isinstance(value.get("other"), str) and value.get("other"), key
        else:
            assert isinstance(value, str) and value, key
    for key in literal_keys:
        assert key in catalog, f"QML string missing from en.json: {key}"
    for code in auth.ERROR_MESSAGES:
        assert "error." + code in catalog, f"helper error missing from en.json: {code}"
    for code in ("helper_failed", "bad_response", "generic"):
        assert "error." + code in catalog, f"plugin error missing from en.json: {code}"
    return text_count


def run_harness():
    if shutil.which("quickshell") is None:
        raise SystemExit("quickshell is not installed; the widget's QML cannot be checked")
    if not SHELL.is_dir():
        raise SystemExit(f"Omarchy's shell modules are not at {SHELL}; set OMARCHY_SHELL")
    if not (ROOT / "tests/qml/shell.qml").is_file():
        raise SystemExit("missing tests/qml/shell.qml")

    with tempfile.TemporaryDirectory(prefix="auth-qml-") as directory:
        harness = Path(directory)
        for name in ("PopupContent.qml", "Model.js", "authenticator.py"):
            shutil.copy2(ROOT / name, harness / name)
        fixture = ROOT / "tests/fixtures/google-export.png"
        qr_image = harness / "qr.png"
        if fixture.is_file():
            shutil.copy2(fixture, qr_image)
        else:
            qr_image.write_bytes(b"")
        # Under this name it cannot shadow qs.Ui's BarWidget base type.
        shutil.copy2(ROOT / "BarWidget.qml", harness / "AuthWidget.qml")
        shutil.copytree(ROOT / "i18n", harness / "i18n")
        shutil.copytree(SHELL / "Ui", harness / "Ui", symlinks=True)
        shutil.copy2(ROOT / "tests/qml/KeyboardPanel.qml", harness / "Ui/KeyboardPanel.qml")
        (harness / "Commons").symlink_to(SHELL / "Commons")
        shutil.copy2(ROOT / "tests/qml/shell.qml", harness / "shell.qml")

        store = harness / "store/accounts.json"
        store.parent.mkdir(mode=0o700)
        clip_log = harness / "clip.log"
        clip_log.write_text("", encoding="utf-8")
        clip_last = harness / "clip.last"
        clip_last.write_text("", encoding="utf-8")
        stub_bin = harness / "bin"
        stub_bin.mkdir()
        wl_copy = stub_bin / "wl-copy"
        wl_copy.write_text(
            "#!/bin/bash\n"
            "val=$(cat)\n"
            "printf '%s' \"$val\" > \"$AUTH_CLIP_LAST\"\n"
            "printf 'argv=%s stdin=%s\\n' \"$*\" \"$val\" >> \"$AUTH_CLIP_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        wl_copy.chmod(0o755)
        wl_paste = stub_bin / "wl-paste"
        wl_paste.write_text(
            "#!/bin/bash\n"
            "if [[ \" $* \" == *\" --list-types \"* ]]; then printf 'image/png\\n'; exit 0; fi\n"
            "if [[ \" $* \" == *\" --type image/png \"* ]]; then cat \"$AUTH_QR_IMAGE\"; exit 0; fi\n"
            "if [[ \" $* \" == *\" --no-newline \"* ]]; then cat \"$AUTH_CLIP_LAST\" 2>/dev/null; fi\n",
            encoding="utf-8",
        )
        wl_paste.chmod(0o755)
        runtime = harness / "runtime"
        runtime.mkdir(mode=0o700)

        env = dict(
            os.environ,
            QT_QPA_PLATFORM="offscreen",
            QT_QUICK_BACKEND="software",
            QT_QPA_PLATFORMTHEME="",
            QT_STYLE_OVERRIDE="",
            OMARCHY_AUTHENTICATOR_STORE=str(store),
            OMARCHY_AUTHENTICATOR_NOW="59",
            AUTH_CLIP_LOG=str(clip_log),
            AUTH_CLIP_LAST=str(clip_last),
            AUTH_QR_IMAGE=str(qr_image),
            PATH=str(stub_bin) + os.pathsep + os.environ.get("PATH", ""),
            XDG_RUNTIME_DIR=str(runtime),
        )
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("DISPLAY", None)

        shell = subprocess.Popen(
            ["quickshell", "-p", str(harness), "--no-color"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        timer = threading.Timer(45, shell.kill)
        timer.start()
        lines = []
        for line in shell.stdout:
            lines.append(line)
            plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
            if re.search(r"qml:\s+(ALL OK|\d+ FAILED)", plain):
                break
        timer.cancel()
        shell.kill()
        shell.wait()
        output = "".join(lines)

        plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
        checks = re.findall(r"qml:\s+(ok|FAIL)\s+(.*?)\s*$", plain, re.MULTILINE)
        failed = [name for state, name in checks if state == "FAIL"]
        try:
            assert checks, "the harness produced no checks:\n" + plain[-3000:]
            assert not failed, "failed: " + "; ".join(failed)
            assert "ALL OK" in plain, "harness did not finish:\n" + plain[-3000:]
            assert len(checks) >= 40, f"expected more checks, got {len(checks)}"
            for error_marker in ("ReferenceError", "TypeError:", "Unable to assign", "Cannot assign"):
                assert error_marker not in plain, f"QML error in harness output:\n{plain[-3000:]}"

            valid_store = Path(str(store) + ".valid")
            saved = json.loads(valid_store.read_text(encoding="utf-8"))
            assert store.read_text(encoding="utf-8") == "{broken"
            assert len(saved["accounts"]) == 5, saved
            by_issuer = {account["issuer"]: account for account in saved["accounts"]}
            account = by_issuer["ACME Co"]
            assert account["label"] == '<img src="https://example.invalid/tracker">', account
            assert account["algorithm"] == "SHA256", account
            assert account["digits"] == 8 and account["period"] == 60, account
            assert account["secret"] == "JBSWY3DPEHPK3PXP", account
            assert by_issuer["Bulk One"]["label"] == "alice@example.com", saved
            assert by_issuer["Bulk Two"]["label"] == "bob@example.com", saved
            assert by_issuer["GitHub"]["label"] == "alice@example.com", saved
            assert by_issuer["Cloudflare"]["label"] == "ops@example.com", saved
            assert by_issuer["Cloudflare"]["algorithm"] == "SHA256", saved
            assert by_issuer["Cloudflare"]["digits"] == 8, saved
            assert stat.S_IMODE(valid_store.stat().st_mode) == 0o600

            clip = clip_log.read_text(encoding="utf-8")
            assert "argv=--sensitive stdin=287082" in clip, clip
            assert "argv=--sensitive -- 287082" not in clip, clip
            assert "JBSWY3DPEHPK3PXP" not in clip, clip
            assert "GEZDGNBVGY3TQOJQ" not in clip, clip
        except AssertionError:
            print(plain[-5000:], file=sys.stderr)
            raise
        return len(checks)


def main():
    text_count = check_qml_safety_and_strings()
    qml_checks = run_harness()
    print(json.dumps({"text_elements_plain": text_count, "qml_logic_checks": qml_checks, "failed": 0}))


if __name__ == "__main__":
    main()
