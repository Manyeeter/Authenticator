#!/usr/bin/env python3
"""Render one popup state to a PNG for visual review.

This runs the real PopupContent.qml inside a temporary floating Quickshell
window and captures that window with `omarchy agent look app`. It does not
touch the running bar or the real account store.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHELL = Path(os.environ.get("OMARCHY_SHELL", "/usr/share/omarchy/shell"))

STATES = {
    "list": {
        "page": "list",
        "nowSec": 45,
        "accounts": [
            {
                "id": "0123456789abcdef",
                "issuer": "GitHub",
                "label": "manyeeter@example.com",
                "code": "287082",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
            },
            {
                "id": "fedcba9876543210",
                "issuer": "Cloudflare",
                "label": "ops@example.com",
                "code": "996554",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
            },
        ],
        "formErrorCode": "",
        "listErrorCode": "",
        "loading": False,
    },
    "empty": {
        "page": "list",
        "nowSec": 45,
        "accounts": [],
        "formErrorCode": "",
        "listErrorCode": "",
        "loading": False,
    },
    "add": {
        "page": "add",
        "nowSec": 45,
        "accounts": [],
        "formErrorCode": "",
        "listErrorCode": "",
        "loading": False,
    },
    "import": {
        "page": "import",
        "nowSec": 45,
        "accounts": [],
        "formErrorCode": "",
        "listErrorCode": "",
        "loading": False,
    },
    "importResult": {
        "page": "import",
        "nowSec": 45,
        "accounts": [],
        "formErrorCode": "",
        "listErrorCode": "",
        "loading": False,
        "importDone": True,
        "importAdded": 2,
        "importDuplicates": 1,
        "importFailed": 1,
        "importFirstErrorCode": "invalid_secret",
        "importBatchIndex": 0,
        "importBatchSize": 2,
    },
    "importError": {
        "page": "import",
        "nowSec": 45,
        "accounts": [],
        "formErrorCode": "",
        "listErrorCode": "",
        "loading": False,
        "importErrorCode": "no_clipboard_image",
    },
    "error": {
        "page": "add",
        "nowSec": 45,
        "accounts": [],
        "formErrorCode": "invalid_secret",
        "listErrorCode": "",
        "loading": False,
    },
}


def qml_literal(value) -> str:
    import json

    return json.dumps(value)


def render(state_name: str, out_path: Path) -> None:
    if shutil.which("quickshell") is None:
        raise SystemExit("quickshell is not installed; cannot render the preview")
    if shutil.which("omarchy") is None:
        raise SystemExit("omarchy is not installed; cannot capture the preview")
    if not SHELL.is_dir():
        raise SystemExit(f"Omarchy's shell modules are not at {SHELL}; set OMARCHY_SHELL")
    state = STATES[state_name]

    with tempfile.TemporaryDirectory(prefix="auth-preview-") as directory:
        harness = Path(directory)
        for name in ("PopupContent.qml", "Model.js"):
            shutil.copy2(ROOT / name, harness / name)
        shutil.copytree(ROOT / "i18n", harness / "i18n")
        (harness / "Commons").symlink_to(SHELL / "Commons")
        (harness / "Ui").symlink_to(SHELL / "Ui")

        account_lines = ",\n".join("          " + qml_literal(account) for account in state["accounts"])
        (harness / "shell.qml").write_text(
            f"""import QtQuick
import Quickshell
import qs.Commons
import qs.Commons as Commons

ShellRoot {{
  FloatingWindow {{
    id: win
    implicitWidth: 380
    implicitHeight: Math.round(shot.height + 32)
    color: Commons.Color.background

    Rectangle {{
      id: shot
      anchors.centerIn: parent
      width: 340
      height: Math.round(popup.implicitHeight + 28)
      color: Commons.Color.popups.background
      border.width: 1
      border.color: Commons.Color.popups.border
      radius: Style.cornerRadius

      PopupContent {{
        id: popup
        x: 14; y: 14; width: 340 - 28
        height: implicitHeight
        page: {qml_literal(state["page"])}
        nowSec: {state["nowSec"]}
        accounts: [
{account_lines}
        ]
        formErrorCode: {qml_literal(state["formErrorCode"])}
        listErrorCode: {qml_literal(state["listErrorCode"])}
        loading: {qml_literal(state["loading"])}
        importErrorCode: {qml_literal(state.get("importErrorCode", ""))}
        importDone: {qml_literal(state.get("importDone", False))}
        importAdded: {state.get("importAdded", 0)}
        importDuplicates: {state.get("importDuplicates", 0)}
        importFailed: {state.get("importFailed", 0)}
        importFirstErrorCode: {qml_literal(state.get("importFirstErrorCode", ""))}
        importBatchIndex: {state.get("importBatchIndex", 0)}
        importBatchSize: {state.get("importBatchSize", 0)}
      }}
    }}
  }}
}}
""",
            encoding="utf-8",
        )
        wrapper = harness / "show-preview"
        wrapper.write_text(
            "#!/bin/bash\nexec quickshell -p " + str(harness) + " --no-color\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            [
                "omarchy",
                "agent",
                "look",
                "app",
                "--after",
                "2",
                "--size",
                "420x700",
                "--out",
                str(out_path),
                "--",
                str(wrapper),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0 or not out_path.is_file():
            sys.stderr.write(result.stdout)
            sys.stderr.write(result.stderr)
            raise SystemExit(f"preview capture failed for state {state_name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", choices=sorted(STATES) + ["all"], default="list")
    parser.add_argument("--out", default="", help="PNG path (or prefix when --state all)")
    args = parser.parse_args()

    if args.state == "all":
        base = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "authenticator-preview"
        for state in ("list", "empty", "add", "import", "importResult", "importError", "error"):
            target = base.with_name(base.name + "-" + state + ".png")
            render(state, target)
            print(target)
        return

    target = Path(args.out) if args.out else Path(tempfile.gettempdir()) / f"authenticator-preview-{args.state}.png"
    render(args.state, target)
    print(target)


if __name__ == "__main__":
    main()
