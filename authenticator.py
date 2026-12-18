#!/usr/bin/env python3
"""TOTP helper and CLI for the Omarchy authenticator bar widget.

JSON stdin commands (for the QML widget & native messaging):
  codes, add, import, import-qr, remove, update, toggle-pin, reorder,
  reveal, qr, export, import-backup, status, unlock, lock, vault-setup,
  settings, set-settings, context, match, code-for-id, fill-context,
  add-hint, install-browser-host

User-facing CLI subcommands:
  list [--json]
  code <query>
  copy <query>
  type <query>
  type-id <id> [window_address]
  autofill [--no-popup]
  watch-windows
  install-browser-host
  export [--format uri|encrypted] [--passphrase ...] [--out ...]

The account file lives at $XDG_DATA_HOME/omarchy-authenticator/accounts.json
(or ~/.local/share/omarchy-authenticator/accounts.json). Secrets never leave
this helper except to compute a code or when explicitly revealed/exported.
"""

from __future__ import annotations

import base64
import binascii
import csv
import fcntl
import functools
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

_CRYPTO_CACHE: tuple | None = None


def _load_crypto():
    """Lazy-load cryptography primitives only when encrypted vaults/backups are used."""
    global _CRYPTO_CACHE
    if _CRYPTO_CACHE is not None:
        return _CRYPTO_CACHE
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise AuthError("crypto_unavailable") from exc
    _CRYPTO_CACHE = (AESGCM, InvalidTag)
    return _CRYPTO_CACHE

# GF(256) tables with primitive polynomial 0x11d.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


@functools.lru_cache(maxsize=None)
def _rs_gen_poly(degree: int) -> tuple[int, ...]:
    poly = [1]
    exp = _EXP
    log = _LOG
    for i in range(degree):
        b = exp[i]
        nxt = [0] * (len(poly) + 1)
        for j, a in enumerate(poly):
            nxt[j] ^= a
            if a != 0 and b != 0:
                nxt[j + 1] ^= exp[log[a] + log[b]]
        poly = nxt
    return tuple(poly)


def _rs_remainder(data: list[int], degree: int) -> list[int]:
    gen = _rs_gen_poly(degree)
    res = list(data) + [0] * degree
    exp = _EXP
    log = _LOG
    gen_len = len(gen)
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            log_coef = log[coef]
            for j in range(1, gen_len):
                g = gen[j]
                if g != 0:
                    res[i + j] ^= exp[log[g] + log_coef]
    return res[len(data):]


# Version table for ECC Level M:
# version: (total_data_codewords, ec_per_block, g1_blocks, g1_data, g2_blocks, g2_data)
_VERSIONS_M = {
    1:  (16,  10, 1, 16, 0, 0),
    2:  (28,  16, 1, 28, 0, 0),
    3:  (44,  26, 1, 44, 0, 0),
    4:  (64,  18, 2, 32, 0, 0),
    5:  (86,  24, 2, 43, 0, 0),
    6:  (108, 16, 4, 27, 0, 0),
    7:  (124, 18, 4, 31, 0, 0),
    8:  (154, 22, 2, 38, 2, 39),
    9:  (182, 22, 3, 36, 2, 37),
    10: (216, 26, 4, 43, 1, 44),
    11: (254, 30, 1, 50, 4, 51),
    12: (290, 22, 6, 36, 2, 37),
    13: (334, 22, 8, 37, 1, 38),
    14: (365, 24, 4, 40, 5, 41),
    15: (415, 24, 5, 41, 5, 42),
}

_ALIGNMENT_POS = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
    11: [6, 30, 54],
    12: [6, 32, 58],
    13: [6, 34, 62],
    14: [6, 26, 46, 66],
    15: [6, 26, 48, 70],
}

_REMAINDER_BITS = {
    1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7,
    7: 0, 8: 0, 9: 0, 10: 0, 11: 0, 12: 0, 13: 0,
    14: 3, 15: 3,
}


def _choose_version(byte_len: int) -> int:
    for version in range(1, 16):
        data_cw = _VERSIONS_M[version][0]
        count_bits = 8 if version <= 9 else 16
        # 4 bits mode + count_bits + 8*byte_len <= data_cw * 8
        if 4 + count_bits + 8 * byte_len <= data_cw * 8:
            return version
    raise ValueError("Data too long for QR Version 1-15")


def _encode_data(data: bytes, version: int) -> list[int]:
    data_cw, ec_per_block, g1_b, g1_d, g2_b, g2_d = _VERSIONS_M[version]
    count_bits = 8 if version <= 9 else 16
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for s in range(width - 1, -1, -1):
            bits.append((val >> s) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(data), count_bits)
    for b in data:
        push(b, 8)
    cap_bits = data_cw * 8
    term = min(4, cap_bits - len(bits))
    push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        codewords.append(val)
    pad = (0xEC, 0x11)
    idx = 0
    while len(codewords) < data_cw:
        codewords.append(pad[idx % 2])
        idx += 1

    # Split into blocks and compute RS ECC
    blocks: list[list[int]] = []
    eccs: list[list[int]] = []
    pos = 0
    for _ in range(g1_b):
        blk = codewords[pos:pos + g1_d]
        pos += g1_d
        blocks.append(blk)
        eccs.append(_rs_remainder(blk, ec_per_block))
    for _ in range(g2_b):
        blk = codewords[pos:pos + g2_d]
        pos += g2_d
        blocks.append(blk)
        eccs.append(_rs_remainder(blk, ec_per_block))

    out: list[int] = []
    max_data = max(len(b) for b in blocks)
    for col in range(max_data):
        for blk in blocks:
            if col < len(blk):
                out.append(blk[col])
    for col in range(ec_per_block):
        for ec in eccs:
            out.append(ec[col])
    return out


def _bch_format(mask_id: int) -> int:
    # ECC Level M = 0b00
    fmt = (0b00 << 3) | mask_id
    d = fmt << 10
    gen = 0b10100110111
    for i in range(14, 9, -1):
        if (d >> i) & 1:
            d ^= gen << (i - 10)
    return ((fmt << 10) | d) ^ 0b101010000010010


def _bch_version(version: int) -> int:
    d = version << 12
    gen = 0b1111100100101
    for i in range(17, 11, -1):
        if (d >> i) & 1:
            d ^= gen << (i - 12)
    return (version << 12) | d


def _build_matrix(version: int, final_codewords: list[int]) -> list[list[int]]:
    size = 17 + 4 * version
    grid = [[0] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        grid[r][c] = val
        func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    if 0 <= dr <= 6 and 0 <= dc <= 6:
                        on = (
                            dr in (0, 6)
                            or dc in (0, 6)
                            or (2 <= dr <= 4 and 2 <= dc <= 4)
                        )
                        set_func(r, c, 1 if on else 0)
                    else:
                        set_func(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Alignment patterns
    centers = _ALIGNMENT_POS[version]
    for r0 in centers:
        for c0 in centers:
            if func[r0][c0]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    on = abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)
                    set_func(r0 + dr, c0 + dc, 1 if on else 0)

    # Timing patterns
    for i in range(8, size - 8):
        val = 1 if i % 2 == 0 else 0
        if not func[6][i]:
            set_func(6, i, val)
        if not func[i][6]:
            set_func(i, 6, val)

    # Dark module
    set_func(4 * version + 9, 8, 1)

    # Reserve format info areas
    for i in range(9):
        if not func[8][i]:
            set_func(8, i, 0)
        if not func[i][8]:
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
        if i < 7:
            set_func(size - 1 - i, 8, 0)

    # Version info for V >= 7
    if version >= 7:
        vbits = _bch_version(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    # Bit stream
    all_bits: list[int] = []
    for cw in final_codewords:
        for s in range(7, -1, -1):
            all_bits.append((cw >> s) & 1)
    all_bits.extend([0] * _REMAINDER_BITS[version])

    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows_iter = range(size - 1, -1, -1) if upward else range(size)
        for r in rows_iter:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c]:
                    grid[r][c] = all_bits[bit_idx] if bit_idx < len(all_bits) else 0
                    bit_idx += 1
        upward = not upward
        col -= 2

    # Try 8 masks
    best_grid = None
    best_penalty = 10**9
    for mask_id in range(8):
        cand = [row[:] for row in grid]
        for r in range(size):
            for c in range(size):
                if func[r][c]:
                    continue
                if mask_id == 0:
                    inv = (r + c) % 2 == 0
                elif mask_id == 1:
                    inv = r % 2 == 0
                elif mask_id == 2:
                    inv = c % 3 == 0
                elif mask_id == 3:
                    inv = (r + c) % 3 == 0
                elif mask_id == 4:
                    inv = (r // 2 + c // 3) % 2 == 0
                elif mask_id == 5:
                    inv = ((r * c) % 2 + (r * c) % 3) == 0
                elif mask_id == 6:
                    inv = (((r * c) % 2 + (r * c) % 3) % 2) == 0
                else:
                    inv = (((r + c) % 2 + (r * c) % 3) % 2) == 0
                if inv:
                    cand[r][c] ^= 1

        # Write format info (bit 14 at (8,0)/(size-1,8), bit 0 at (0,8)/(8,size-1))
        fbits = _bch_format(mask_id)
        for i in range(6):
            bit = (fbits >> (14 - i)) & 1
            cand[8][i] = bit
            cand[size - 1 - i][8] = bit
        cand[8][7] = (fbits >> 8) & 1
        cand[size - 7][8] = (fbits >> 8) & 1
        cand[8][8] = (fbits >> 7) & 1
        cand[8][size - 8] = (fbits >> 7) & 1
        cand[7][8] = (fbits >> 6) & 1
        cand[8][size - 7] = (fbits >> 6) & 1
        for i in range(9, 15):
            bit = (fbits >> (14 - i)) & 1
            cand[14 - i][8] = bit
            cand[8][size - 15 + i] = bit

        pen = _penalty(cand)
        if pen < best_penalty:
            best_penalty = pen
            best_grid = cand
    assert best_grid is not None
    return best_grid


def _penalty(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0
    # Rule 1: 5+ consecutive same-color modules
    for r in range(size):
        run = 1
        for c in range(1, size):
            if grid[r][c] == grid[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(size):
        run = 1
        for r in range(1, size):
            if grid[r][c] == grid[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3
    # Rule 3: finder-like patterns
    p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for r in range(size):
        row = grid[r]
        for c in range(size - 10):
            seg = row[c:c + 11]
            if seg == p1 or seg == p2:
                score += 40
    for c in range(size):
        for r in range(size - 10):
            seg = [grid[r + k][c] for k in range(11)]
            if seg == p1 or seg == p2:
                score += 40
    # Rule 4: dark ratio
    dark = sum(sum(row) for row in grid)
    total = size * size
    pct = (dark * 100) // total
    prev5 = abs(pct - (pct % 5) - 50) // 5
    next5 = abs(pct - (pct % 5) + 5 - 50) // 5
    score += min(prev5, next5) * 10
    return score


def encode_qr(text: str) -> dict:
    data = text.encode("utf-8")
    version = _choose_version(len(data))
    codewords = _encode_data(data, version)
    grid = _build_matrix(version, codewords)
    return {
        "version": version,
        "size": len(grid),
        "rows": ["".join("1" if cell else "0" for cell in row) for row in grid],
    }


def render_qr_png(rows: list[str], scale: int = 6, border: int = 4) -> bytes:
    n = len(rows)
    img_size = (n + 2 * border) * scale
    raw_lines = bytearray()
    for py in range(img_size):
        raw_lines.append(0)  # filter type 0
        mr = py // scale - border
        for px in range(img_size):
            mc = px // scale - border
            dark = 0 <= mr < n and 0 <= mc < n and rows[mr][mc] == "1"
            raw_lines.append(0 if dark else 255)

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", img_size, img_size, 8, 0, 0, 0, 0)
    idat = zlib.compress(bytes(raw_lines), 6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )

STORE_VERSION = 1
ENCRYPTED_VERSION = 2
PBKDF2_ITERATIONS = 600_000
VAULT_AAD = b"omarchy-authenticator-v2"
BACKUP_AAD = b"omarchy-authenticator-backup-v2"

MAX_ACCOUNTS = 100
MAX_LABEL = 120
MAX_ISSUER = 80
MAX_SECRET_CHARS = 512
MAX_SECRET_BYTES = 320
MAX_URI_CHARS = 2048
MAX_MIGRATION_URI_CHARS = 25_000
MAX_MIGRATION_BYTES = 32_768
MAX_MIGRATION_ITEM_BYTES = 4096
MAX_IMPORT_TEXT = 65_536
MAX_IMPORT_LINES = 500
MAX_QR_IMAGE_BYTES = 20 * 1024 * 1024
MAX_QR_OUTPUT_BYTES = 256 * 1024
MAX_REQUEST_BYTES = 262_144
MAX_STORE_BYTES = 2_000_000
MAX_PERIOD = 300
MAX_MATCH_HINTS = 12
MAX_HINT_LEN = 80
MAX_TAGS = 8
MAX_TAG_LEN = 32
MAX_NOTES = 200
MAX_COUNTER = 2_147_483_647
SUPPORTED_DIGITS = (6, 8)
SUPPORTED_TYPES = ("totp", "hotp")
AUTO_LOCK_CHOICES = (0, 5, 15, 60)
CLIPBOARD_CLEAR_CHOICES = (15, 30, 60, 120)
CHROME_EXTENSION_ID = "bijlpklikhhmoopgdiojdlhimpalhcoj"
FIREFOX_EXTENSION_ID = "omarchy-authenticator@manyeeter"
NATIVE_HOST_NAME = "com.manyeeter.authenticator"
PLUGIN_ID = "manyeeter.authenticator"

CHROMIUM_CLASSES = {
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "chromium-browser",
    "brave-browser",
    "microsoft-edge",
    "vivaldi-stable",
}

GECKO_BROWSER_CLASSES = {
    "firefox",
    "firefox-developer-edition",
    "zen",
    "zen-browser",
    "librewolf",
}

BROWSER_CLASSES = CHROMIUM_CLASSES | GECKO_BROWSER_CLASSES

IGNORED_WATCH_CLASSES = {
    "org.omarchy.agent",
    "org.omarchy.freebuff",
    "org.omarchy.opencode",
    "org.omarchy.copilot",
    "code",
    "cursor",
    "zed",
}

OTP_WINDOW_TITLE_RE = re.compile(
    r"(?:\b2fa\b|\bmfa\b|\btotp\b|\botp\b|two[- ]factor|authenticator|one[- ]time|"
    r"verification code|security code|steam guard|passcode|enter (?:the )?code|"
    r"auth(?:entication)? code|login code)",
    re.IGNORECASE,
)

BROWSER_TITLE_SUFFIX_RE = re.compile(
    r"\s*(?:-|—|\|)\s*(?:Google Chrome|Chromium|Brave|Mozilla Firefox|Microsoft Edge|Vivaldi|Zen Browser)(?:\s*\(.*\))?\s*$",
    re.IGNORECASE,
)

SERVICE_DOMAIN_ALIASES = {
    "google": ("google.com", "accounts.google.com", "myaccount.google.com", "gmail.com", "youtube.com"),
    "gmail": ("gmail.com", "google.com", "accounts.google.com"),
    "youtube": ("youtube.com", "google.com", "accounts.google.com"),
    "github": ("github.com", "gist.github.com"),
    "gitlab": ("gitlab.com",),
    "aws": ("aws.amazon.com", "signin.aws.amazon.com", "console.aws.amazon.com", "amazon.com"),
    "amazon": ("amazon.com", "aws.amazon.com", "signin.aws.amazon.com"),
    "cloudflare": ("cloudflare.com", "dash.cloudflare.com"),
    "discord": ("discord.com", "discordapp.com"),
    "proton": ("proton.me", "account.proton.me", "protonmail.com"),
    "bitwarden": ("bitwarden.com", "vault.bitwarden.com"),
    "1password": ("1password.com", "my.1password.com"),
    "steam": ("steampowered.com", "steamcommunity.com", "store.steampowered.com"),
    "microsoft": ("microsoft.com", "login.microsoftonline.com", "login.live.com", "account.live.com", "azure.com", "portal.azure.com", "office.com"),
    "azure": ("portal.azure.com", "azure.com", "login.microsoftonline.com", "microsoft.com"),
    "outlook": ("outlook.com", "outlook.live.com", "login.live.com", "login.microsoftonline.com"),
    "office": ("office.com", "login.microsoftonline.com"),
    "tailscale": ("tailscale.com", "login.tailscale.com"),
    "apple": ("apple.com", "appleid.apple.com", "idmsa.apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com", "idmsa.apple.com"),
    "dropbox": ("dropbox.com",),
    "slack": ("slack.com",),
    "reddit": ("reddit.com",),
    "twitch": ("twitch.tv", "id.twitch.tv"),
    "docker": ("docker.com", "hub.docker.com", "login.docker.com"),
    "npm": ("npmjs.com",),
    "stripe": ("stripe.com", "dashboard.stripe.com"),
    "digitalocean": ("digitalocean.com", "cloud.digitalocean.com"),
    "x": ("x.com", "twitter.com"),
    "twitter": ("twitter.com", "x.com"),
}
ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}
ID_RE = re.compile(r"^[0-9a-f]{16}$")
BASE32_RE = re.compile(r"^[A-Z2-7]+$")

ERROR_MESSAGES = {
    "missing_name": "Enter an account name.",
    "missing_secret": "Enter a setup key.",
    "invalid_secret": "That setup key is not valid Base32.",
    "invalid_uri": "That otpauth link is not valid.",
    "invalid_line": "Use an otpauth:// link, or Name | setup key.",
    "empty_import": "Paste at least one account or link to import.",
    "import_too_large": "That import text is too large.",
    "no_clipboard_image": "The clipboard does not hold an image.",
    "qr_tool_missing": "QR scanning needs wl-paste and zbarimg.",
    "qr_not_found": "No QR code was found in the image.",
    "qr_invalid": "That QR code is not an authenticator account or Google Authenticator export.",
    "qr_failed": "The QR code could not be read.",
    "qr_cancelled": "Screen QR capture was cancelled.",
    "unsupported_type": "Only TOTP and HOTP links are supported.",
    "invalid_digits": "Digits must be 6 or 8.",
    "invalid_period": "The time step must be between 1 and 300 seconds.",
    "invalid_counter": "Counter must be a non-negative integer.",
    "invalid_algorithm": "Use SHA1, SHA256, or SHA512.",
    "name_too_long": "That name is too long.",
    "already_exists": "This account is already in the list.",
    "too_many_accounts": "The list is full (100 accounts).",
    "not_found": "The account was not found.",
    "ambiguous_query": "Multiple accounts match that query.",
    "invalid_input": "Check the account details and try again.",
    "store_corrupt": "The saved account file is damaged.",
    "store_unreadable": "The saved account file could not be read.",
    "store_invalid": "The saved account file is not safe to use.",
    "store_write_failed": "The account file could not be saved.",
    "store_busy": "The account file is busy. Try again.",
    "wrong_passphrase": "Incorrect vault passphrase.",
    "vault_locked": "The vault is locked. Unlock it first.",
    "vault_tampered": "The encrypted vault failed verification.",
    "missing_passphrase": "Enter a vault passphrase.",
    "keyring_unavailable": "System keyring is not available.",
    "crypto_unavailable": "Encryption requires python-cryptography installed.",
    "export_failed": "Could not save the export file.",
    "encrypted_import_unsupported": "Encrypted Aegis/2FAS exports are not supported; export as plaintext first.",
    "auto_type_unavailable": "Auto-type needs wtype installed.",
    "fill_failed": "Could not auto-fill the code into the target field.",
    "unknown_command": "Unknown helper command.",
    "internal_error": "Something went wrong.",
}


def limits_info() -> dict:
    return {
        "MAX_ACCOUNTS": MAX_ACCOUNTS,
        "MAX_LABEL": MAX_LABEL,
        "MAX_ISSUER": MAX_ISSUER,
        "MAX_PERIOD": MAX_PERIOD,
        "MAX_IMPORT_TEXT": MAX_IMPORT_TEXT,
        "MAX_MATCH_HINTS": MAX_MATCH_HINTS,
        "MAX_HINT_LEN": MAX_HINT_LEN,
        "MAX_TAGS": MAX_TAGS,
        "MAX_TAG_LEN": MAX_TAG_LEN,
        "MAX_NOTES": MAX_NOTES,
        "AUTO_LOCK_CHOICES": list(AUTO_LOCK_CHOICES),
        "CLIPBOARD_CLEAR_CHOICES": list(CLIPBOARD_CLEAR_CHOICES),
    }


class AuthError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def error_payload(exc: AuthError) -> dict:
    message = ERROR_MESSAGES.get(exc.code, ERROR_MESSAGES["internal_error"])
    if exc.detail:
        message = message + " (" + exc.detail + ")"
    return {"ok": False, "error": {"code": exc.code, "message": message}}


def default_store_path() -> Path:
    override = os.environ.get("OMARCHY_AUTHENTICATOR_STORE", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg and os.path.isabs(xdg) else Path.home() / ".local/share"
    return base / "omarchy-authenticator" / "accounts.json"


def uses_default_store() -> bool:
    return os.environ.get("OMARCHY_AUTHENTICATOR_STORE", "").strip() == ""


def current_time() -> float:
    raw = os.environ.get("OMARCHY_AUTHENTICATOR_NOW", "").strip()
    if raw:
        try:
            value = float(raw)
        except ValueError:
            value = math.nan
        if math.isfinite(value) and value >= 0:
            return value
    return time.time()


def settings_path_for(store_path: Path) -> Path:
    return store_path.with_name(store_path.stem + ".settings.json")


def load_settings(store_path: Path) -> dict:
    defaults = {
        "autoLockMinutes": 15,
        "lockOnSleep": True,
        "closeOnCopy": False,
        "promptOnOtpWindow": True,
        "clipboardClearSeconds": 60,
    }
    path = settings_path_for(store_path)
    try:
        if path.is_symlink() or not path.exists() or not path.is_file():
            return defaults
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return defaults
    except (OSError, ValueError, TypeError):
        return defaults
    auto_lock = data.get("autoLockMinutes", 15)
    if isinstance(auto_lock, bool) or not isinstance(auto_lock, int) or auto_lock not in AUTO_LOCK_CHOICES:
        auto_lock = 15
    lock_on_sleep = data.get("lockOnSleep", True)
    if not isinstance(lock_on_sleep, bool):
        lock_on_sleep = True
    close_on_copy = data.get("closeOnCopy", False)
    if not isinstance(close_on_copy, bool):
        close_on_copy = False
    prompt_on_otp = data.get("promptOnOtpWindow", True)
    if not isinstance(prompt_on_otp, bool):
        prompt_on_otp = True
    clear_sec = data.get("clipboardClearSeconds", 60)
    if isinstance(clear_sec, bool) or not isinstance(clear_sec, int) or clear_sec not in CLIPBOARD_CLEAR_CHOICES:
        clear_sec = 60
    return {
        "autoLockMinutes": auto_lock,
        "lockOnSleep": lock_on_sleep,
        "closeOnCopy": close_on_copy,
        "promptOnOtpWindow": prompt_on_otp,
        "clipboardClearSeconds": clear_sec,
    }


def save_settings(store_path: Path, settings: dict) -> dict:
    if not isinstance(settings, dict):
        raise AuthError("invalid_input")
    with store_lock(store_path):
        current = load_settings(store_path)
        if "autoLockMinutes" in settings:
            val = settings["autoLockMinutes"]
            if isinstance(val, bool) or not isinstance(val, int) or val not in AUTO_LOCK_CHOICES:
                raise AuthError("invalid_input")
            current["autoLockMinutes"] = val
        if "lockOnSleep" in settings:
            if not isinstance(settings["lockOnSleep"], bool):
                raise AuthError("invalid_input")
            current["lockOnSleep"] = settings["lockOnSleep"]
        if "closeOnCopy" in settings:
            if not isinstance(settings["closeOnCopy"], bool):
                raise AuthError("invalid_input")
            current["closeOnCopy"] = settings["closeOnCopy"]
        if "promptOnOtpWindow" in settings:
            if not isinstance(settings["promptOnOtpWindow"], bool):
                raise AuthError("invalid_input")
            current["promptOnOtpWindow"] = settings["promptOnOtpWindow"]
        if "clipboardClearSeconds" in settings:
            val = settings["clipboardClearSeconds"]
            if isinstance(val, bool) or not isinstance(val, int) or val not in CLIPBOARD_CLEAR_CHOICES:
                raise AuthError("invalid_input")
            current["clipboardClearSeconds"] = val

        path = settings_path_for(store_path)
        if path.is_symlink():
            raise AuthError("store_invalid")
        atomic_write_text(path, json.dumps(current, ensure_ascii=False, indent=2) + "\n", store_path)
        return current


def runtime_dir() -> Path:
    override = os.environ.get("OMARCHY_AUTHENTICATOR_RUNTIME", "").strip()
    if override:
        return Path(override).expanduser()
    runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if runtime and os.path.isabs(runtime):
        return Path(runtime) / "omarchy-authenticator"
    return Path(tempfile.gettempdir()) / f"omarchy-authenticator-{os.getuid()}"


def browser_context_path() -> Path:
    return runtime_dir() / "browser-context.json"


def _browser_family(browser: str) -> str:
    return "firefox" if str(browser or "").lower() in ("firefox", "gecko") else "chromium"


def browser_bridge_socket_path(browser: str = "chromium") -> Path:
    if _browser_family(browser) == "firefox":
        return runtime_dir() / "browser-bridge-firefox.sock"
    return runtime_dir() / "browser-bridge.sock"


def helper_socket_path() -> Path:
    return runtime_dir() / "helper.sock"


def pending_autofill_path() -> Path:
    return runtime_dir() / "pending-autofill.json"


def ensure_runtime_dir() -> Path:
    base = runtime_dir()
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    return base


def write_runtime_json(path: Path, data: dict) -> None:
    if path.is_symlink():
        return
    try:
        ensure_runtime_dir()
        fd, temp_name = tempfile.mkstemp(prefix=".rt-", dir=str(path.parent))
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
    except OSError:
        pass


def read_runtime_json(path: Path) -> dict | None:
    try:
        if path.is_symlink() or not path.exists() or not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def native_host_script_path() -> Path:
    return Path(__file__).resolve().with_name("native_host.py")


def chrome_extension_dir() -> Path:
    return Path(__file__).resolve().with_name("browser-extension")


def firefox_extension_dir() -> Path:
    return Path(__file__).resolve().with_name("browser-extension-firefox")


def firefox_native_host_manifest_path() -> Path:
    return Path.home() / ".mozilla" / "native-messaging-hosts" / f"{NATIVE_HOST_NAME}.json"


def browser_host_dirs() -> list[Path]:
    config_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    cfg = Path(config_home).expanduser() if config_home and os.path.isabs(config_home) else Path.home() / ".config"
    return [
        cfg / "google-chrome",
        cfg / "chromium",
        cfg / "google-chrome-beta",
        cfg / "google-chrome-unstable",
        cfg / "BraveSoftware" / "Brave-Browser",
        cfg / "microsoft-edge",
    ]


_BROWSER_HOST_CACHE: bool | None = None
_STATIC_CAPS_CACHE: dict | None = None


def invalidate_capabilities_cache() -> None:
    global _BROWSER_HOST_CACHE, _STATIC_CAPS_CACHE
    _BROWSER_HOST_CACHE = None
    _STATIC_CAPS_CACHE = None


def browser_host_installed() -> bool:
    global _BROWSER_HOST_CACHE
    if _BROWSER_HOST_CACHE is not None:
        return _BROWSER_HOST_CACHE
    host_script = str(native_host_script_path())
    found = False
    manifests = [base / "NativeMessagingHosts" / f"{NATIVE_HOST_NAME}.json" for base in browser_host_dirs()[:2]]
    manifests.append(firefox_native_host_manifest_path())
    for manifest in manifests:
        try:
            if manifest.is_file() and not manifest.is_symlink():
                data = json.loads(manifest.read_text(encoding="utf-8"))
                if data.get("path") == host_script:
                    found = True
                    break
        except (OSError, ValueError, TypeError):
            continue
    _BROWSER_HOST_CACHE = found
    return found


def send_bridge_command(payload: dict, timeout: float = 0.35, browser: str = "chromium") -> dict | None:
    sock_path = browser_bridge_socket_path(browser)
    if not sock_path.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(sock_path))
            client.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
            chunks = []
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            if not raw:
                return None
            line = raw.splitlines()[0]
            data = json.loads(line)
            return data if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def browser_bridge_connected(browser: str | None = None) -> bool:
    browsers = [browser] if browser is not None else ["chromium", "firefox"]
    for name in browsers:
        res = send_bridge_command({"type": "ping"}, timeout=0.15, browser=_browser_family(str(name)))
        if res and res.get("ok") is True:
            return True
    return False


def discover_hyprland_signature() -> str:
    sig = os.environ.get("HYPRLAND_INSTANCE_SIGNATURE", "").strip()
    if sig:
        return sig
    rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if not rt:
        return ""
    hypr_root = Path(rt) / "hypr"
    if not hypr_root.is_dir():
        return ""
    candidates = []
    try:
        for entry in hypr_root.iterdir():
            sock = entry / ".socket2.sock"
            if entry.is_dir() and sock.exists():
                candidates.append((sock.stat().st_mtime, entry.name))
    except OSError:
        return ""
    if not candidates:
        return ""
    candidates.sort(reverse=True)
    return candidates[0][1]


def hyprland_env() -> dict[str, str]:
    env = dict(os.environ)
    sig = discover_hyprland_signature()
    if sig:
        env["HYPRLAND_INSTANCE_SIGNATURE"] = sig
    return env


def static_capabilities() -> dict:
    global _STATIC_CAPS_CACHE
    if _STATIC_CAPS_CACHE is not None:
        return dict(_STATIC_CAPS_CACHE)
    zbar = shutil.which("zbarimg")
    caps = {
        "screenQr": bool(zbar and shutil.which("grim") and shutil.which("slurp")),
        "clipboardQr": bool(zbar and shutil.which("wl-paste")),
        "autoType": bool(shutil.which("wtype")),
        "keyring": bool(shutil.which("secret-tool")),
        "hyprland": bool(shutil.which("hyprctl") and discover_hyprland_signature()),
        "browserHostInstalled": browser_host_installed(),
    }
    _STATIC_CAPS_CACHE = caps
    return dict(caps)


def capabilities_info(include_bridge: bool = True) -> dict:
    caps = static_capabilities()
    if include_bridge:
        caps["browserBridgeConnected"] = browser_bridge_connected()
    return caps


def session_file_for(store_path: Path) -> Path:
    digest = hashlib.sha256(str(store_path.resolve()).encode("utf-8")).hexdigest()[:16]
    if uses_default_store():
        runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if runtime and os.path.isabs(runtime):
            base = Path(runtime) / "omarchy-authenticator"
            return base / f"session-{digest}.json"
    return store_path.parent / f".session-{digest}.json"


def clear_session(store_path: Path) -> None:
    path = session_file_for(store_path)
    try:
        if path.exists() and not path.is_symlink():
            path.unlink()
    except OSError:
        pass


def save_session_key(store_path: Path, key: bytes, settings: dict) -> None:
    path = session_file_for(store_path)
    if path.is_symlink():
        return
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
    except OSError:
        return
    minutes = settings.get("autoLockMinutes", 15)
    expires_at = 0.0 if minutes == 0 else current_time() + minutes * 60.0
    payload = json.dumps(
        {
            "key": base64.b64encode(key).decode("ascii"),
            "expiresAt": expires_at,
        }
    )
    try:
        fd, temp_name = tempfile.mkstemp(prefix=".sess-", dir=str(path.parent))
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_session_key(store_path: Path, settings: dict, *, refresh_session: bool = False) -> bytes | None:
    path = session_file_for(store_path)
    try:
        if path.is_symlink() or not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        expires_at = float(data.get("expiresAt", 0))
        now = current_time()
        if expires_at > 0 and now >= expires_at:
            clear_session(store_path)
            return None
        key = base64.b64decode(data.get("key", ""), validate=True)
        if len(key) != 32:
            return None
        minutes = settings.get("autoLockMinutes", 15)
        if refresh_session and minutes > 0:
            target_expires = now + minutes * 60.0
            if expires_at <= 0 or (target_expires - expires_at) >= 60.0:
                save_session_key(store_path, key, settings)
        return key
    except (OSError, ValueError, TypeError, binascii.Error):
        return None


def keyring_lookup(store_path: Path) -> bytes | None:
    secret_tool = shutil.which("secret-tool")
    if not secret_tool:
        raise AuthError("keyring_unavailable")
    digest = hashlib.sha256(str(store_path.resolve()).encode("utf-8")).hexdigest()[:16]
    try:
        res = subprocess.run(
            [secret_tool, "lookup", "service", "omarchy-authenticator", "vault", digest],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        raise AuthError("keyring_unavailable")
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        key = base64.b64decode(res.stdout.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise AuthError("vault_tampered")
    if len(key) != 32:
        raise AuthError("vault_tampered")
    return key


def keyring_store(store_path: Path, key: bytes) -> None:
    secret_tool = shutil.which("secret-tool")
    if not secret_tool:
        raise AuthError("keyring_unavailable")
    digest = hashlib.sha256(str(store_path.resolve()).encode("utf-8")).hexdigest()[:16]
    encoded = base64.b64encode(key).decode("ascii")
    try:
        res = subprocess.run(
            [
                secret_tool,
                "store",
                "--label=Omarchy Authenticator Vault Key",
                "service",
                "omarchy-authenticator",
                "vault",
                digest,
            ],
            input=encoded,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        raise AuthError("keyring_unavailable")
    if res.returncode != 0:
        raise AuthError("keyring_unavailable")


def keyring_clear(store_path: Path) -> None:
    secret_tool = shutil.which("secret-tool")
    if not secret_tool:
        return
    digest = hashlib.sha256(str(store_path.resolve()).encode("utf-8")).hexdigest()[:16]
    try:
        subprocess.run(
            [secret_tool, "clear", "service", "omarchy-authenticator", "vault", digest],
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def derive_key(passphrase: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise AuthError("missing_passphrase")
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)


def encrypt_envelope(
    plaintext: bytes,
    key: bytes,
    mode: str,
    salt: bytes | None = None,
    iterations: int = PBKDF2_ITERATIONS,
    aad: bytes = VAULT_AAD,
    extra: dict | None = None,
) -> dict:
    AESGCM, _ = _load_crypto()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    env = {
        "version": ENCRYPTED_VERSION,
        "mode": mode,
        "kdf": "pbkdf2-sha256" if mode == "passphrase" else "keyring",
        "iterations": iterations if mode == "passphrase" else 0,
        "salt": base64.b64encode(salt).decode("ascii") if salt else "",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }
    if extra:
        env.update(extra)
    return env


def decrypt_envelope(
    data: dict,
    key: bytes,
    aad: bytes = VAULT_AAD,
    wrong_key_code: str = "wrong_passphrase",
) -> bytes:
    AESGCM, InvalidTag = _load_crypto()
    try:
        nonce = base64.b64decode(data.get("nonce", ""), validate=True)
        ct = base64.b64decode(data.get("ciphertext", ""), validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise AuthError("store_corrupt")
    if len(nonce) != 12 or len(ct) < 16:
        raise AuthError("store_corrupt")
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise AuthError(wrong_key_code)


def _atomic_write_bytes(target: Path, payload: bytes, store_path: Path | None = None) -> None:
    if target.is_symlink():
        raise AuthError("store_invalid")
    parent = target.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if store_path is None or uses_default_store():
            os.chmod(parent, 0o700)
    except OSError as exc:
        raise AuthError("store_write_failed", type(exc).__name__)
    temp_name = ""
    try:
        fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}-", dir=str(parent))
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        os.chmod(target, 0o600)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        raise AuthError("store_write_failed", type(exc).__name__)


def atomic_write_bytes(target: Path, payload: bytes, store_path: Path | None = None) -> None:
    _atomic_write_bytes(target, payload, store_path)


def atomic_write_text(target: Path, payload: str, store_path: Path | None = None) -> None:
    _atomic_write_bytes(target, payload.encode("utf-8"), store_path)


_STORE_LOCK_LOCAL = threading.local()


def lock_file_for(store_path: Path) -> Path:
    if uses_default_store():
        digest = hashlib.sha256(str(store_path.resolve()).encode("utf-8")).hexdigest()[:16]
        return runtime_dir() / f"lock-{digest}.lock"
    return store_path.with_name(f".{store_path.name}.lock")


@contextmanager
def store_lock(store_path: Path, timeout: float = 3.0):
    lock_path = lock_file_for(store_path)
    key = str(lock_path)
    held: dict[str, int] = getattr(_STORE_LOCK_LOCAL, "held", None)
    if held is None:
        held = {}
        _STORE_LOCK_LOCAL.held = held
    depth = held.get(key, 0)
    if depth > 0:
        held[key] = depth + 1
        try:
            yield
        finally:
            held[key] -= 1
        return

    if lock_path.is_symlink():
        raise AuthError("store_invalid")
    try:
        lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if uses_default_store():
            os.chmod(lock_path.parent, 0o700)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.fchmod(fd, 0o600)
    except OSError as exc:
        raise AuthError("store_write_failed", type(exc).__name__)

    deadline = time.monotonic() + max(0.05, timeout)
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise AuthError("store_busy")
                time.sleep(0.015)
        held[key] = 1
        try:
            yield
        finally:
            held[key] = 0
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def clean_text(value: object, limit: int, error_code: str = "name_too_long") -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise AuthError(error_code)
    text = " ".join(value.split())
    if len(text) > limit:
        raise AuthError(error_code)
    return text


@functools.lru_cache(maxsize=512)
def _normalize_secret_str(raw: str) -> str:
    secret = re.sub(r"[\s-]", "", raw).upper().rstrip("=")
    if not secret:
        raise AuthError("missing_secret")
    if len(secret) > MAX_SECRET_CHARS or not BASE32_RE.fullmatch(secret):
        raise AuthError("invalid_secret")
    padded = secret + ("=" * ((-len(secret)) % 8))
    try:
        decoded = base64.b32decode(padded, casefold=False)
    except (binascii.Error, ValueError):
        raise AuthError("invalid_secret")
    if len(decoded) < 5:
        raise AuthError("invalid_secret")
    return secret


def normalize_secret(raw: object) -> str:
    if raw is None:
        raise AuthError("missing_secret")
    if not isinstance(raw, str):
        raise AuthError("invalid_secret")
    return _normalize_secret_str(raw)


@functools.lru_cache(maxsize=512)
def _decode_normalized_secret(normalized: str) -> bytes:
    padded = normalized + ("=" * ((-len(normalized)) % 8))
    return base64.b32decode(padded, casefold=False)


def decode_secret(secret: str) -> bytes:
    return _decode_normalized_secret(normalize_secret(secret))


def normalize_algorithm(value: object) -> str:
    if value is None:
        return "SHA1"
    if not isinstance(value, str):
        raise AuthError("invalid_algorithm")
    algorithm = value.strip().upper().replace("-", "")
    if algorithm == "":
        return "SHA1"
    if algorithm not in ALGORITHMS:
        raise AuthError("invalid_algorithm")
    return algorithm


def parse_int_value(value: object, default: int, error_code: str, max_digits: int = 4) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise AuthError(error_code)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit() and 1 <= len(stripped) <= max_digits:
            return int(stripped)
    raise AuthError(error_code)


def validate_options(algorithm: str, digits: int, period: int, otp_type: str = "totp", counter: int = 0) -> None:
    if otp_type not in SUPPORTED_TYPES:
        raise AuthError("unsupported_type")
    if algorithm not in ALGORITHMS:
        raise AuthError("invalid_algorithm")
    if digits not in SUPPORTED_DIGITS:
        raise AuthError("invalid_digits")
    if period < 1 or period > MAX_PERIOD:
        raise AuthError("invalid_period")
    if isinstance(counter, bool) or not isinstance(counter, int) or counter < 0 or counter > MAX_COUNTER:
        raise AuthError("invalid_counter")


def hotp_from_key(key: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    message = counter.to_bytes(8, "big")
    digest = hmac.new(key, message, ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    return str(binary % (10 ** digits)).zfill(digits)


def totp_from_key(key: bytes, timestamp: float, digits: int = 6, period: int = 30, algorithm: str = "SHA1") -> str:
    counter = int(math.floor(timestamp)) // period
    return hotp_from_key(key, counter, digits, algorithm)


def hotp_code(secret: str, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    algorithm = normalize_algorithm(algorithm)
    validate_options(algorithm, digits, 30, "hotp", counter)
    key = decode_secret(secret)
    return hotp_from_key(key, counter, digits, algorithm)


def totp_code(secret: str, timestamp: float, digits: int = 6, period: int = 30, algorithm: str = "SHA1") -> str:
    algorithm = normalize_algorithm(algorithm)
    validate_options(algorithm, digits, period)
    if not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp) or timestamp < 0:
        raise AuthError("invalid_input")
    key = decode_secret(secret)
    return totp_from_key(key, timestamp, digits, period, algorithm)


def normalize_tags(raw: object) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = re.split(r"[,;\n]+", raw)
    elif isinstance(raw, list):
        items = [str(item) for item in raw if isinstance(item, (str, int, float))]
    else:
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in items:
        token = " ".join(item.strip().lower().split())
        token = token.lstrip("#").strip()
        if not token:
            continue
        if len(token) > MAX_TAG_LEN:
            token = token[:MAX_TAG_LEN].strip()
        if token and token not in seen:
            seen.add(token)
            cleaned.append(token)
        if len(cleaned) >= MAX_TAGS:
            break
    return cleaned


def normalize_color(value: object) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        return ""
    c = value.strip()
    if re.fullmatch(r"#[0-9a-fA-F]{6}", c):
        return c.lower()
    return ""


def build_otpauth_uri(account: dict) -> str:
    issuer = account.get("issuer", "")
    label = account.get("label", "")
    otp_type = account.get("type", "totp")
    if otp_type not in SUPPORTED_TYPES:
        otp_type = "totp"
    if issuer and label:
        path_part = f"{quote(issuer, safe='')}:{quote(label, safe='')}"
    elif issuer:
        path_part = quote(issuer, safe="")
    else:
        path_part = quote(label, safe="")
    params = [f"secret={account['secret']}"]
    if issuer:
        params.append(f"issuer={quote(issuer, safe='')}")
    params.append(f"algorithm={account['algorithm']}")
    params.append(f"digits={account['digits']}")
    if otp_type == "hotp":
        params.append(f"counter={int(account.get('counter', 0))}")
    else:
        params.append(f"period={account['period']}")
    return f"otpauth://{otp_type}/{path_part}?" + "&".join(params)


def parse_otpauth(uri: object) -> dict:
    if not isinstance(uri, str):
        raise AuthError("invalid_uri")
    raw = uri.strip()
    if not raw or len(raw) > MAX_URI_CHARS:
        raise AuthError("invalid_uri")
    try:
        parts = urlsplit(raw)
    except ValueError:
        raise AuthError("invalid_uri")
    if parts.scheme.lower() != "otpauth":
        raise AuthError("invalid_uri")
    otp_type = parts.netloc.lower()
    if otp_type not in SUPPORTED_TYPES:
        raise AuthError("unsupported_type")

    decoded_path = unquote(parts.path).lstrip("/").strip()
    if not decoded_path:
        raise AuthError("missing_name")
    if ":" in decoded_path:
        prefix, rest = decoded_path.split(":", 1)
        label_issuer = clean_text(prefix, MAX_ISSUER)
        label = clean_text(rest, MAX_LABEL)
    else:
        label_issuer = ""
        label = clean_text(decoded_path, MAX_LABEL)

    query = parse_qs(parts.query, keep_blank_values=True)

    def first(name: str) -> str:
        values = query.get(name)
        return values[0] if values else ""

    issuer = clean_text(first("issuer"), MAX_ISSUER) or label_issuer
    if not label and not issuer:
        raise AuthError("missing_name")
    secret = normalize_secret(first("secret"))
    algorithm = normalize_algorithm(first("algorithm"))
    digits = parse_int_value(first("digits"), 6, "invalid_digits")
    period = parse_int_value(first("period"), 30, "invalid_period")
    counter = parse_int_value(first("counter"), 0, "invalid_counter", max_digits=10) if otp_type == "hotp" else 0
    validate_options(algorithm, digits, period, otp_type, counter)
    return {
        "type": otp_type,
        "counter": counter,
        "issuer": issuer,
        "label": label,
        "secret": secret,
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
    }


def parse_manual(payload: dict) -> dict:
    otp_type = str(payload.get("type") or "totp").strip().lower()
    if otp_type not in SUPPORTED_TYPES:
        raise AuthError("unsupported_type")
    issuer = clean_text(payload.get("issuer"), MAX_ISSUER)
    label = clean_text(payload.get("label"), MAX_LABEL)
    if not label and not issuer:
        raise AuthError("missing_name")
    if not label:
        label = issuer
    if not issuer and ":" in label and "://" not in label:
        prefix, rest = label.split(":", 1)
        prefix = prefix.strip()
        rest = rest.strip()
        if prefix and rest and not any(char in prefix for char in '<>"\''):
            issuer = clean_text(prefix, MAX_ISSUER)
            label = clean_text(rest, MAX_LABEL)
    if not label and not issuer:
        raise AuthError("missing_name")
    secret = normalize_secret(payload.get("secret"))
    algorithm = normalize_algorithm(payload.get("algorithm", "SHA1"))
    digits = parse_int_value(payload.get("digits"), 6, "invalid_digits")
    period = parse_int_value(payload.get("period"), 30, "invalid_period")
    counter = parse_int_value(payload.get("counter"), 0, "invalid_counter", max_digits=10) if otp_type == "hotp" else 0
    validate_options(algorithm, digits, period, otp_type, counter)
    out = {
        "type": otp_type,
        "counter": counter,
        "issuer": issuer,
        "label": label,
        "secret": secret,
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
    }
    if "tags" in payload:
        out["tags"] = normalize_tags(payload.get("tags"))
    if "matchHints" in payload:
        out["matchHints"] = normalize_match_hints(payload.get("matchHints"))
    if "pinned" in payload:
        out["pinned"] = bool(payload.get("pinned", False))
    if "noAutofill" in payload:
        out["noAutofill"] = bool(payload.get("noAutofill", False))
    if "notes" in payload:
        out["notes"] = clean_text(payload.get("notes"), MAX_NOTES, "invalid_input")
    if "color" in payload:
        out["color"] = normalize_color(payload.get("color"))
    return out


class ProtoReader:
    """Small bounded protobuf reader for Google Authenticator exports."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def eof(self) -> bool:
        return self.pos >= len(self.data)

    def advance(self, count: int) -> None:
        if count < 0 or self.pos + count > len(self.data):
            raise AuthError("invalid_uri")
        self.pos += count

    def varint(self) -> int:
        result = 0
        for shift in range(0, 70, 7):
            if self.pos >= len(self.data):
                raise AuthError("invalid_uri")
            byte = self.data[self.pos]
            self.pos += 1
            result |= (byte & 0x7F) << shift
            if byte < 0x80:
                return result
        raise AuthError("invalid_uri")

    def length_delimited(self, max_len: int) -> bytes:
        length = self.varint()
        if length > max_len or self.pos + length > len(self.data):
            raise AuthError("invalid_uri")
        chunk = self.data[self.pos:self.pos + length]
        self.pos += length
        return chunk

    def skip(self, wire_type: int) -> None:
        if wire_type == 0:
            self.varint()
        elif wire_type == 1:
            self.advance(8)
        elif wire_type == 2:
            self.length_delimited(len(self.data))
        elif wire_type == 5:
            self.advance(4)
        else:
            raise AuthError("invalid_uri")


def proto_utf8(raw: bytes | None) -> str:
    if raw is None:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise AuthError("invalid_uri")


def parse_otp_parameters(chunk: bytes) -> dict:
    if not chunk:
        raise AuthError("invalid_uri")
    reader = ProtoReader(chunk)
    secret_raw: bytes | None = None
    name_raw: bytes | None = None
    issuer_raw: bytes | None = None
    algorithm_value = 0
    digits_value = 0
    type_value = 0
    counter_value = 0
    while not reader.eof():
        tag = reader.varint()
        field = tag >> 3
        wire = tag & 7
        if field == 0:
            raise AuthError("invalid_uri")
        if field == 1 and wire == 2:
            secret_raw = reader.length_delimited(MAX_SECRET_BYTES)
        elif field == 2 and wire == 2:
            name_raw = reader.length_delimited(MAX_LABEL * 4)
        elif field == 3 and wire == 2:
            issuer_raw = reader.length_delimited(MAX_ISSUER * 4)
        elif field in (4, 5, 6, 7) and wire == 0:
            value = reader.varint()
            if field == 4:
                algorithm_value = value
            elif field == 5:
                digits_value = value
            elif field == 6:
                type_value = value
            elif field == 7:
                counter_value = value
        else:
            reader.skip(wire)

    if not secret_raw:
        raise AuthError("missing_secret")
    if type_value == 1:
        otp_type = "hotp"
    elif type_value in (0, 2):
        otp_type = "totp"
    else:
        raise AuthError("unsupported_type")
    if otp_type == "hotp" and (counter_value < 0 or counter_value > MAX_COUNTER):
        raise AuthError("invalid_counter")
    algorithm = {0: "SHA1", 1: "SHA1", 2: "SHA256", 3: "SHA512"}.get(algorithm_value)
    if algorithm is None:
        raise AuthError("invalid_algorithm")
    if digits_value in (0, 1):
        digits = 6
    elif digits_value == 2:
        digits = 8
    else:
        raise AuthError("invalid_digits")

    secret = base64.b32encode(secret_raw).decode("ascii").rstrip("=")
    secret = normalize_secret(secret)
    issuer = clean_text(proto_utf8(issuer_raw), MAX_ISSUER)
    label = clean_text(proto_utf8(name_raw), MAX_LABEL)
    if issuer and label.casefold().startswith(issuer.casefold() + ":"):
        label = clean_text(label[len(issuer) + 1:], MAX_LABEL)
    if not label:
        label = issuer
    if not label:
        raise AuthError("missing_name")
    return parse_manual(
        {
            "type": otp_type,
            "counter": counter_value,
            "issuer": issuer,
            "label": label,
            "secret": secret,
            "algorithm": algorithm,
            "digits": digits,
            "period": 30,
        }
    )


def migration_data(uri: str) -> str:
    raw = uri.strip()
    if not raw or len(raw) > MAX_MIGRATION_URI_CHARS:
        raise AuthError("invalid_uri")
    try:
        parts = urlsplit(raw)
    except ValueError:
        raise AuthError("invalid_uri")
    if parts.scheme.lower() != "otpauth-migration" or parts.netloc.lower() != "offline":
        raise AuthError("invalid_uri")
    for pair in parts.query.split("&"):
        key, separator, value = pair.partition("=")
        if separator and unquote(key) == "data":
            data = re.sub(r"\s+", "", unquote(value))
            if data:
                return data
    raise AuthError("invalid_uri")


def decode_migration_uri(uri: str) -> tuple[list, dict]:
    data = migration_data(uri)
    if len(data) > MAX_MIGRATION_URI_CHARS:
        raise AuthError("invalid_uri")
    padded = data + ("=" * ((-len(data)) % 4))
    try:
        payload = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise AuthError("invalid_uri")
    if not payload or len(payload) > MAX_MIGRATION_BYTES:
        raise AuthError("invalid_uri")

    reader = ProtoReader(payload)
    items: list = []
    batch_size = 1
    batch_index = 0
    while not reader.eof():
        tag = reader.varint()
        field = tag >> 3
        wire = tag & 7
        if field == 0:
            raise AuthError("invalid_uri")
        if field == 1 and wire == 2:
            chunk = reader.length_delimited(MAX_MIGRATION_ITEM_BYTES)
            try:
                items.append(parse_otp_parameters(chunk))
            except AuthError as exc:
                items.append(exc)
        elif field == 2 and wire == 0:
            reader.varint()
        elif field == 3 and wire == 0:
            batch_size = reader.varint()
        elif field == 4 and wire == 0:
            batch_index = reader.varint()
        elif field == 5 and wire == 0:
            reader.varint()
        else:
            reader.skip(wire)
    if not items:
        raise AuthError("invalid_uri")
    if len(items) > MAX_ACCOUNTS:
        raise AuthError("too_many_accounts")
    if batch_size < 1 or batch_size > 1000:
        batch_size = 1
    if batch_index >= batch_size:
        batch_index = 0
    return items, {"index": batch_index, "size": batch_size}


def parse_bulk_line(line: str) -> dict:
    separator = "|" if "|" in line else ("\t" if "\t" in line else "")
    if not separator:
        raise AuthError("invalid_line")
    name, secret = line.split(separator, 1)
    name = name.strip()
    secret = secret.strip()
    if not name:
        raise AuthError("missing_name")
    if not secret:
        raise AuthError("missing_secret")
    return parse_manual({"label": name, "secret": secret})


def _parse_json_import(doc: object) -> tuple[list, list]:
    candidates: list = []
    failures: list = []

    if isinstance(doc, dict) and isinstance(doc.get("db"), str):
        raise AuthError("encrypted_import_unsupported")

    entries: list | None = None
    fmt = "generic"
    if isinstance(doc, dict) and isinstance(doc.get("db"), dict) and isinstance(doc["db"].get("entries"), list):
        entries = doc["db"]["entries"]
        fmt = "aegis"
    elif isinstance(doc, dict) and isinstance(doc.get("services"), list):
        entries = doc["services"]
        fmt = "2fas"
    elif isinstance(doc, dict) and isinstance(doc.get("accounts"), list):
        entries = doc["accounts"]
    elif isinstance(doc, list):
        entries = doc
    else:
        raise AuthError("invalid_input")

    if len(entries) > MAX_IMPORT_LINES:
        raise AuthError("import_too_large")

    for idx, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            failures.append({"line": idx, "code": "invalid_input"})
            continue
        try:
            if fmt == "aegis":
                etype = str(entry.get("type") or "totp").strip().lower()
                if etype not in SUPPORTED_TYPES:
                    raise AuthError("unsupported_type")
                info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
                issuer = entry.get("issuer") or info.get("issuer") or ""
                label = entry.get("name") or info.get("alias") or entry.get("label") or ""
                payload = {
                    "type": etype,
                    "issuer": issuer,
                    "label": label,
                    "secret": info.get("secret") or entry.get("secret"),
                    "algorithm": info.get("algo") or info.get("algorithm") or "SHA1",
                    "digits": info.get("digits", 6),
                    "period": info.get("period", 30),
                    "counter": info.get("counter", 0),
                }
                if entry.get("group"):
                    payload["tags"] = [str(entry["group"])]
                candidates.append(parse_manual(payload))
            elif fmt == "2fas":
                otp = entry.get("otp") if isinstance(entry.get("otp"), dict) else {}
                link = otp.get("link") or entry.get("otpauth")
                if isinstance(link, str) and link.strip().lower().startswith("otpauth://"):
                    cand = parse_otpauth(link.strip())
                    if entry.get("name") and not cand["issuer"]:
                        cand["issuer"] = clean_text(str(entry["name"]), MAX_ISSUER)
                    candidates.append(cand)
                else:
                    tok_type = str(otp.get("tokenType") or entry.get("type") or "totp").strip().lower()
                    if tok_type not in SUPPORTED_TYPES:
                        raise AuthError("unsupported_type")
                    candidates.append(parse_manual({
                        "type": tok_type,
                        "issuer": otp.get("issuer") or entry.get("name") or "",
                        "label": otp.get("account") or otp.get("label") or entry.get("name") or "",
                        "secret": entry.get("secret") or otp.get("secret"),
                        "algorithm": otp.get("algorithm") or "SHA1",
                        "digits": otp.get("digits", 6),
                        "period": otp.get("period", 30),
                        "counter": otp.get("counter", 0),
                    }))
            else:
                uri = entry.get("uri") or entry.get("otpauth")
                if isinstance(uri, str) and uri.strip().lower().startswith("otpauth://"):
                    cand = parse_otpauth(uri.strip())
                    if "tags" in entry:
                        cand["tags"] = normalize_tags(entry.get("tags"))
                    if "matchHints" in entry:
                        cand["matchHints"] = normalize_match_hints(entry.get("matchHints"))
                    if "pinned" in entry:
                        cand["pinned"] = bool(entry.get("pinned", False))
                    candidates.append(cand)
                else:
                    payload = dict(entry)
                    if not payload.get("label") and payload.get("name"):
                        payload["label"] = payload["name"]
                    if not payload.get("label") and payload.get("account"):
                        payload["label"] = payload["account"]
                    candidates.append(parse_manual(payload))
        except AuthError as exc:
            failures.append({"line": idx, "code": exc.code})
    return candidates, failures


def _looks_like_csv_header(line: str) -> bool:
    if "," not in line or "://" in line or "|" in line or "\t" in line:
        return False
    cols = [c.strip().lower() for c in next(csv.reader([line]))]
    col_set = set(cols)
    return ("secret" in col_set or "otpauth" in col_set or "uri" in col_set) and bool(
        col_set & {"name", "label", "issuer", "account", "service", "otpauth", "uri"}
    )


def _parse_csv_import(text: str) -> tuple[list, list]:
    candidates: list = []
    failures: list = []
    non_empty_lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not non_empty_lines:
        raise AuthError("empty_import")
    reader = csv.DictReader(io.StringIO("\n".join(non_empty_lines)))
    if not reader.fieldnames:
        raise AuthError("invalid_input")
    field_map = {name.strip().lower(): name for name in reader.fieldnames if isinstance(name, str)}
    for row_idx, row in enumerate(reader, 2):
        def get_col(*names: str) -> str:
            for n in names:
                orig = field_map.get(n)
                if orig and row.get(orig):
                    return str(row[orig]).strip()
            return ""
        try:
            uri = get_col("otpauth", "uri")
            if uri.lower().startswith("otpauth://"):
                cand = parse_otpauth(uri)
            else:
                payload = {
                    "type": get_col("type") or "totp",
                    "issuer": get_col("issuer", "service"),
                    "label": get_col("label", "name", "account"),
                    "secret": get_col("secret"),
                    "algorithm": get_col("algorithm", "algo") or "SHA1",
                    "digits": get_col("digits") or None,
                    "period": get_col("period") or None,
                    "counter": get_col("counter") or None,
                }
                tags_raw = get_col("tags", "group")
                if tags_raw:
                    payload["tags"] = tags_raw
                cand = parse_manual(payload)
            candidates.append(cand)
        except AuthError as exc:
            failures.append({"line": row_idx, "code": exc.code})
    return candidates, failures


def parse_import_text(text: object) -> tuple[list, list, dict | None]:
    if not isinstance(text, str) or not text.strip():
        raise AuthError("empty_import")
    if len(text) > MAX_IMPORT_TEXT:
        raise AuthError("import_too_large")
    stripped_all = text.strip()
    if stripped_all.startswith("{") or stripped_all.startswith("["):
        try:
            doc = json.loads(stripped_all)
        except (ValueError, TypeError):
            doc = None
        if doc is not None:
            candidates, failures = _parse_json_import(doc)
            if not candidates and not failures:
                raise AuthError("empty_import")
            return candidates, failures, None

    lines = text.splitlines()
    if len(lines) > MAX_IMPORT_LINES:
        raise AuthError("import_too_large")
    first_non_empty = next((ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")), "")
    if first_non_empty and _looks_like_csv_header(first_non_empty):
        candidates, failures = _parse_csv_import(text)
        if not candidates and not failures:
            raise AuthError("empty_import")
        return candidates, failures, None

    candidates = []
    failures = []
    batch: dict | None = None
    migration_lines = 0
    other_lines = 0
    for line_number, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            lower = stripped.lower()
            if lower.startswith("otpauth-migration://"):
                migration_lines += 1
                items, batch_info = decode_migration_uri(stripped)
                if migration_lines == 1:
                    batch = batch_info
                for item in items:
                    if isinstance(item, AuthError):
                        failures.append({"line": line_number, "code": item.code})
                    else:
                        candidates.append(item)
            elif lower.startswith("otpauth://"):
                other_lines += 1
                candidates.append(parse_otpauth(stripped))
            else:
                other_lines += 1
                candidates.append(parse_bulk_line(stripped))
        except AuthError as exc:
            failures.append({"line": line_number, "code": exc.code})
    if not candidates and not failures:
        raise AuthError("empty_import")
    if migration_lines != 1 or other_lines != 0:
        batch = None
    return candidates, failures, batch


def commit_import(
    candidates: list,
    failures: list,
    store_path: Path,
    batch: dict | None = None,
    *,
    allow_partial: bool = False,
    replace: bool = False,
) -> dict:
    with store_lock(store_path):
        vault = open_vault(store_path)
        if vault["locked"]:
            raise AuthError("vault_locked")
        existing_accounts = vault["accounts"]
        if replace:
            raw_existing = read_raw_store(store_path)
            if raw_existing is not None:
                bak_path = store_path.with_name(store_path.name + ".pre-replace.bak")
                atomic_write_text(bak_path, json.dumps(raw_existing, ensure_ascii=False, indent=2) + "\n", store_path)
            accounts: list = []
        else:
            accounts = list(existing_accounts)

        seen = {
            (account["secret"], account["issuer"].casefold(), account["label"].casefold(), account.get("type", "totp"))
            for account in accounts
        }
        accepted = []
        duplicates = 0
        all_failures = list(failures)
        for idx, candidate in enumerate(candidates, 1):
            key = (
                candidate["secret"],
                candidate["issuer"].casefold(),
                candidate["label"].casefold(),
                candidate.get("type", "totp"),
            )
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            accepted.append((idx, candidate))

        capacity = max(0, MAX_ACCOUNTS - len(accounts))
        partial = False
        if len(accepted) > capacity:
            if not allow_partial:
                raise AuthError("too_many_accounts")
            overflow = accepted[capacity:]
            accepted = accepted[:capacity]
            partial = True
            for orig_idx, _ in overflow:
                all_failures.append({"line": orig_idx, "code": "too_many_accounts"})

        existing_ids = {account["id"] for account in accounts}
        next_order = (max((acc["order"] for acc in accounts), default=-1) + 1)
        new_accounts = []
        for _orig_idx, candidate in accepted:
            account_id = secrets.token_hex(8)
            while account_id in existing_ids:
                account_id = secrets.token_hex(8)
            existing_ids.add(account_id)
            acc_obj = {
                "id": account_id,
                "type": candidate.get("type", "totp"),
                "counter": int(candidate.get("counter", 0)),
                "issuer": candidate["issuer"],
                "label": candidate["label"],
                "secret": candidate["secret"],
                "algorithm": candidate["algorithm"],
                "digits": candidate["digits"],
                "period": candidate["period"],
                "pinned": bool(candidate.get("pinned", False)),
                "order": next_order,
                "matchHints": normalize_match_hints(candidate.get("matchHints")),
                "tags": normalize_tags(candidate.get("tags")),
                "noAutofill": bool(candidate.get("noAutofill", False)),
                "notes": clean_text(candidate.get("notes", ""), MAX_NOTES, "invalid_input"),
                "color": normalize_color(candidate.get("color", "")),
            }
            new_accounts.append(acc_obj)
            next_order += 1
        if new_accounts or replace:
            accounts.extend(new_accounts)
            save_accounts(store_path, accounts)

        errors = []
        for failure in all_failures[:20]:
            line = failure.get("line")
            if isinstance(line, bool) or not isinstance(line, int) or line < 0:
                line = 0
            code = failure.get("code")
            if not isinstance(code, str) or code not in ERROR_MESSAGES:
                code = "invalid_input"
            errors.append({"line": line, "code": code})
        result = {
            "ok": True,
            "added": len(new_accounts),
            "duplicates": duplicates,
            "failed": len(all_failures),
            "remaining": max(0, MAX_ACCOUNTS - len(accounts)),
            "partial": partial,
            "replaced": replace,
            "errors": errors,
        }
        if batch and batch.get("size", 1) > 1:
            result["batchIndex"] = batch["index"]
            result["batchSize"] = batch["size"]
        return result


def import_payload(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    candidates, failures, batch = parse_import_text(payload.get("text"))
    return commit_import(candidates, failures, store_path, batch)


QR_MIMES = (
    ("image/png", ".png"),
    ("image/jpeg", ".jpg"),
    ("image/webp", ".webp"),
    ("image/bmp", ".bmp"),
)


def parse_zbar_output(stdout: bytes) -> str:
    if len(stdout) > MAX_QR_OUTPUT_BYTES:
        raise AuthError("qr_failed")
    if not stdout.strip():
        raise AuthError("qr_not_found")
    try:
        decoded = stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise AuthError("qr_invalid")
    lines = []
    for raw_line in decoded.splitlines():
        line = raw_line.strip()
        lower = line.lower()
        if lower.startswith("otpauth-migration://") or lower.startswith("otpauth://"):
            lines.append(line)
    if not lines:
        raise AuthError("qr_invalid")
    joined = "\n".join(lines)
    if len(joined) > MAX_IMPORT_TEXT:
        raise AuthError("import_too_large")
    return joined


def scan_qr_image(image_path: Path, zbar_bin: str | None = None) -> str:
    image_path = Path(image_path)
    try:
        if not image_path.is_file() or image_path.stat().st_size > MAX_QR_IMAGE_BYTES:
            raise AuthError("qr_failed")
    except OSError:
        raise AuthError("qr_failed")
    zbar = zbar_bin or shutil.which("zbarimg")
    if not zbar:
        raise AuthError("qr_tool_missing")
    try:
        result = subprocess.run(
            [zbar, "-q", "--raw", str(image_path)],
            capture_output=True,
            timeout=15,
        )
    except FileNotFoundError:
        raise AuthError("qr_tool_missing")
    except (OSError, subprocess.SubprocessError):
        raise AuthError("qr_failed")
    if result.returncode != 0 or not result.stdout.strip():
        raise AuthError("qr_not_found")
    return parse_zbar_output(result.stdout)


def scan_clipboard_qr() -> str:
    wl_paste = shutil.which("wl-paste")
    if not wl_paste:
        raise AuthError("qr_tool_missing")
    if not shutil.which("zbarimg"):
        raise AuthError("qr_tool_missing")
    try:
        listed = subprocess.run(
            [wl_paste, "--list-types"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        raise AuthError("qr_failed")
    if listed.returncode != 0:
        raise AuthError("no_clipboard_image")
    available = {line.strip().lower() for line in listed.stdout.splitlines() if line.strip()}
    mime = ""
    suffix = ""
    for candidate_mime, candidate_suffix in QR_MIMES:
        if candidate_mime in available:
            mime = candidate_mime
            suffix = candidate_suffix
            break
    if not mime:
        raise AuthError("no_clipboard_image")
    try:
        with tempfile.TemporaryDirectory(prefix="omarchy-auth-qr-") as directory:
            image_path = Path(directory) / ("clipboard" + suffix)
            with image_path.open("wb") as handle:
                try:
                    result = subprocess.run(
                        [wl_paste, "--type", mime, "--no-newline"],
                        stdout=handle,
                        stderr=subprocess.DEVNULL,
                        timeout=10,
                    )
                except (OSError, subprocess.SubprocessError):
                    raise AuthError("qr_failed")
            if result.returncode != 0:
                raise AuthError("qr_failed")
            try:
                size = image_path.stat().st_size
            except OSError:
                raise AuthError("qr_failed")
            if size <= 0:
                raise AuthError("no_clipboard_image")
            if size > MAX_QR_IMAGE_BYTES:
                raise AuthError("qr_failed")
            return scan_qr_image(image_path)
    except AuthError:
        raise
    except OSError:
        raise AuthError("qr_failed")


def scan_screen_qr() -> str:
    grim = shutil.which("grim")
    slurp = shutil.which("slurp")
    zbar = shutil.which("zbarimg")
    if not grim or not slurp or not zbar:
        raise AuthError("qr_tool_missing")
    try:
        sel = subprocess.run([slurp], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        raise AuthError("qr_failed")
    geom = sel.stdout.strip()
    if sel.returncode != 0 or not geom:
        raise AuthError("qr_cancelled")
    try:
        shot = subprocess.run([grim, "-g", geom, "-"], capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        raise AuthError("qr_failed")
    if shot.returncode != 0 or not shot.stdout or len(shot.stdout) > MAX_QR_IMAGE_BYTES:
        raise AuthError("qr_failed")
    try:
        decoded = subprocess.run(
            [zbar, "-q", "--raw", "-"],
            input=shot.stdout,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        raise AuthError("qr_failed")
    if decoded.returncode != 0 or not decoded.stdout.strip():
        raise AuthError("qr_not_found")
    return parse_zbar_output(decoded.stdout)


def resolve_local_path(raw_path: object) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise AuthError("invalid_input")
    raw = raw_path.strip()
    if raw.lower().startswith("file://"):
        parsed = urlsplit(raw)
        raw = unquote(parsed.path)
    return Path(raw).expanduser()


def import_qr_payload(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    source = payload.get("source", "clipboard")
    if source == "clipboard":
        text = scan_clipboard_qr()
    elif source == "screen":
        text = scan_screen_qr()
    elif source == "file":
        path = resolve_local_path(payload.get("path"))
        text = scan_qr_image(path)
    else:
        raise AuthError("invalid_input")
    candidates, failures, batch = parse_import_text(text)
    return commit_import(candidates, failures, store_path, batch)


def normalize_match_hints(raw: object) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = re.split(r"[\s,;]+", raw)
    elif isinstance(raw, list):
        items = [str(item) for item in raw if isinstance(item, (str, int, float))]
    else:
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in items:
        token = item.strip().lower()
        if not token:
            continue
        if "://" in token:
            try:
                parsed = urlsplit(token)
                if parsed.hostname:
                    token = parsed.hostname.lower()
            except ValueError:
                pass
        else:
            token = token.split("/", 1)[0]
        token = token.lstrip(".").rstrip(".")
        if not token:
            continue
        if len(token) > MAX_HINT_LEN:
            token = token[:MAX_HINT_LEN]
        if token not in seen:
            seen.add(token)
            cleaned.append(token)
        if len(cleaned) >= MAX_MATCH_HINTS:
            break
    return cleaned


def public_account(account: dict) -> dict:
    return {
        "id": account["id"],
        "type": account.get("type", "totp"),
        "counter": int(account.get("counter", 0)),
        "issuer": account["issuer"],
        "label": account["label"],
        "algorithm": account["algorithm"],
        "digits": account["digits"],
        "period": account["period"],
        "pinned": bool(account.get("pinned", False)),
        "order": int(account.get("order", 0)),
        "matchHints": list(account.get("matchHints", [])),
        "tags": list(account.get("tags", [])),
        "noAutofill": bool(account.get("noAutofill", False)),
        "notes": str(account.get("notes", "")),
        "color": str(account.get("color", "")),
    }


def normalize_stored_account(item: object, default_order: int = 0) -> dict:
    if not isinstance(item, dict):
        raise AuthError("store_corrupt")
    account_id = item.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("store_corrupt")
    otp_type = item.get("type", "totp")
    if not isinstance(otp_type, str) or otp_type not in SUPPORTED_TYPES:
        raise AuthError("store_corrupt")
    counter = item.get("counter", 0)
    if isinstance(counter, bool) or not isinstance(counter, int) or counter < 0 or counter > MAX_COUNTER:
        raise AuthError("store_corrupt")
    try:
        issuer = clean_text(item.get("issuer", ""), MAX_ISSUER)
        label = clean_text(item.get("label", ""), MAX_LABEL)
        secret = normalize_secret(item.get("secret"))
        algorithm = normalize_algorithm(item.get("algorithm", "SHA1"))
    except AuthError as exc:
        raise AuthError("store_corrupt", exc.code)
    digits = item.get("digits", 6)
    period = item.get("period", 30)
    if isinstance(digits, bool) or not isinstance(digits, int) or digits not in SUPPORTED_DIGITS:
        raise AuthError("store_corrupt")
    if isinstance(period, bool) or not isinstance(period, int) or period < 1 or period > MAX_PERIOD:
        raise AuthError("store_corrupt")
    if not label and not issuer:
        raise AuthError("store_corrupt")
    pinned = item.get("pinned", False)
    if not isinstance(pinned, bool):
        raise AuthError("store_corrupt")
    order = item.get("order", default_order)
    if isinstance(order, bool) or not isinstance(order, int) or order < 0:
        order = default_order
    match_hints = normalize_match_hints(item.get("matchHints"))
    tags = normalize_tags(item.get("tags"))
    no_autofill = bool(item.get("noAutofill", False))
    try:
        notes = clean_text(item.get("notes", ""), MAX_NOTES, "store_corrupt")
    except AuthError:
        notes = ""
    color = normalize_color(item.get("color", ""))
    return {
        "id": account_id,
        "type": otp_type,
        "counter": counter,
        "issuer": issuer,
        "label": label,
        "secret": secret,
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
        "pinned": pinned,
        "order": order,
        "matchHints": match_hints,
        "tags": tags,
        "noAutofill": no_autofill,
        "notes": notes,
        "color": color,
    }


def sort_accounts(accounts: list) -> list:
    indexed = list(enumerate(accounts))
    indexed.sort(key=lambda pair: (0 if pair[1].get("pinned") else 1, pair[1].get("order", pair[0]), pair[0]))
    sorted_list = []
    for idx, acc in enumerate(indexed):
        copy = dict(acc[1])
        copy["order"] = idx
        sorted_list.append(copy)
    return sorted_list


def parse_accounts_document(data: object) -> list:
    if not isinstance(data, dict) or data.get("version") != STORE_VERSION or not isinstance(data.get("accounts"), list):
        raise AuthError("store_corrupt")
    if len(data["accounts"]) > MAX_ACCOUNTS:
        raise AuthError("store_corrupt")
    accounts = []
    seen = set()
    for idx, item in enumerate(data["accounts"]):
        account = normalize_stored_account(item, default_order=idx)
        if account["id"] in seen:
            raise AuthError("store_corrupt")
        seen.add(account["id"])
        accounts.append(account)
    return sort_accounts(accounts)


def read_raw_store(store_path: Path) -> dict | None:
    try:
        if store_path.is_symlink():
            raise AuthError("store_invalid")
        if not store_path.exists():
            return None
        if not store_path.is_file():
            raise AuthError("store_unreadable")
        if store_path.stat().st_size > MAX_STORE_BYTES:
            raise AuthError("store_corrupt")
        raw = store_path.read_text(encoding="utf-8")
    except AuthError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise AuthError("store_unreadable", type(exc).__name__)
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        raise AuthError("store_corrupt")
    if not isinstance(data, dict):
        raise AuthError("store_corrupt")
    return data


def store_meta(store_path: Path) -> dict:
    data = read_raw_store(store_path)
    if data is None:
        return {"version": STORE_VERSION, "mode": "none", "locked": False}
    version = data.get("version")
    if version == STORE_VERSION:
        return {"version": STORE_VERSION, "mode": "none", "locked": False}
    if version == ENCRYPTED_VERSION:
        mode = data.get("mode")
        if mode not in ("passphrase", "keyring"):
            raise AuthError("store_corrupt")
        settings = load_settings(store_path)
        if mode == "keyring":
            try:
                key = keyring_lookup(store_path)
            except AuthError:
                key = None
            return {"version": ENCRYPTED_VERSION, "mode": mode, "locked": key is None, "key": key, "envelope": data}
        key = load_session_key(store_path, settings, refresh_session=False)
        return {"version": ENCRYPTED_VERSION, "mode": mode, "locked": key is None, "key": key, "envelope": data}
    raise AuthError("store_corrupt")


def _resolve_vault_key_with_source(
    store_path: Path,
    data: dict,
    passphrase: str | None = None,
    *,
    allow_env_passphrase: bool = False,
    refresh_session: bool = False,
) -> tuple[bytes, str]:
    mode = data.get("mode")
    settings = load_settings(store_path)
    if mode == "keyring":
        key = keyring_lookup(store_path)
        if key is None:
            raise AuthError("vault_locked")
        return key, "keyring"
    if mode == "passphrase":
        if passphrase is None and allow_env_passphrase:
            env_pass = os.environ.get("OMARCHY_AUTHENTICATOR_PASSPHRASE")
            if env_pass is not None and env_pass != "":
                passphrase = env_pass
        if passphrase is not None:
            try:
                salt = base64.b64decode(data.get("salt", ""), validate=True)
            except (binascii.Error, ValueError, TypeError):
                raise AuthError("store_corrupt")
            iterations = data.get("iterations", PBKDF2_ITERATIONS)
            if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 10_000 or iterations > 2_000_000:
                raise AuthError("store_corrupt")
            key = derive_key(passphrase, salt, iterations)
            return key, "passphrase"
        key = load_session_key(store_path, settings, refresh_session=refresh_session)
        if key is None:
            raise AuthError("vault_locked")
        return key, "session"
    raise AuthError("store_corrupt")


def resolve_vault_key(
    store_path: Path,
    data: dict,
    passphrase: str | None = None,
    *,
    allow_env_passphrase: bool = False,
    refresh_session: bool = False,
) -> bytes:
    key, _ = _resolve_vault_key_with_source(
        store_path,
        data,
        passphrase=passphrase,
        allow_env_passphrase=allow_env_passphrase,
        refresh_session=refresh_session,
    )
    return key


def open_vault(
    store_path: Path,
    passphrase: str | None = None,
    *,
    allow_env_passphrase: bool = False,
    refresh_session: bool = False,
) -> dict:
    """Read store, resolve vault key at most once, and decrypt/parse accounts if unlocked."""
    data = read_raw_store(store_path)
    if data is None:
        return {"version": STORE_VERSION, "mode": "none", "locked": False, "key": None, "accounts": [], "envelope": None}
    version = data.get("version")
    if version == STORE_VERSION:
        accounts = parse_accounts_document(data)
        return {"version": STORE_VERSION, "mode": "none", "locked": False, "key": None, "accounts": accounts, "envelope": None}
    if version == ENCRYPTED_VERSION:
        mode = data.get("mode")
        if mode not in ("passphrase", "keyring"):
            raise AuthError("store_corrupt")
        try:
            key, key_source = _resolve_vault_key_with_source(
                store_path,
                data,
                passphrase=passphrase,
                allow_env_passphrase=allow_env_passphrase,
                refresh_session=refresh_session,
            )
        except AuthError as exc:
            if exc.code == "vault_locked":
                return {"version": ENCRYPTED_VERSION, "mode": mode, "locked": True, "key": None, "accounts": [], "envelope": data}
            raise
        wrong_code = "wrong_passphrase" if key_source == "passphrase" else "vault_tampered"
        plaintext = decrypt_envelope(data, key, aad=VAULT_AAD, wrong_key_code=wrong_code)
        try:
            inner = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, TypeError):
            raise AuthError("vault_tampered")
        accounts = parse_accounts_document(inner)
        return {
            "version": ENCRYPTED_VERSION,
            "mode": mode,
            "locked": False,
            "key": key,
            "key_source": key_source,
            "accounts": accounts,
            "envelope": data,
        }
    raise AuthError("store_corrupt")


def load_accounts(
    store_path: Path,
    passphrase: str | None = None,
    *,
    allow_env_passphrase: bool = False,
    refresh_session: bool = False,
) -> list:
    data = read_raw_store(store_path)
    if data is None:
        return []
    version = data.get("version")
    if version == STORE_VERSION:
        return parse_accounts_document(data)
    if version == ENCRYPTED_VERSION:
        key, key_source = _resolve_vault_key_with_source(
            store_path,
            data,
            passphrase=passphrase,
            allow_env_passphrase=allow_env_passphrase,
            refresh_session=refresh_session,
        )
        wrong_code = "wrong_passphrase" if key_source == "passphrase" else "vault_tampered"
        plaintext = decrypt_envelope(data, key, aad=VAULT_AAD, wrong_key_code=wrong_code)
        try:
            inner = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, TypeError):
            raise AuthError("vault_tampered")
        return parse_accounts_document(inner)
    raise AuthError("store_corrupt")


def save_accounts(
    store_path: Path,
    accounts: list,
    key_override: tuple[str, bytes, bytes | None, int] | None = None,
    *,
    allow_env_passphrase: bool = False,
) -> None:
    if store_path.is_symlink():
        raise AuthError("store_invalid")
    sorted_accounts = sort_accounts(accounts)
    inner_bytes = (json.dumps({"version": STORE_VERSION, "accounts": sorted_accounts}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    if key_override is not None:
        mode, key, salt, iterations = key_override
        env = encrypt_envelope(inner_bytes, key, mode=mode, salt=salt, iterations=iterations, aad=VAULT_AAD)
        payload = json.dumps(env, ensure_ascii=False, indent=2) + "\n"
        atomic_write_text(store_path, payload, store_path)
        return

    existing = read_raw_store(store_path)
    if existing is not None and existing.get("version") == ENCRYPTED_VERSION:
        mode = existing.get("mode")
        key = resolve_vault_key(store_path, existing, allow_env_passphrase=allow_env_passphrase)
        salt = base64.b64decode(existing.get("salt", "")) if existing.get("salt") else None
        iterations = existing.get("iterations", PBKDF2_ITERATIONS)
        env = encrypt_envelope(inner_bytes, key, mode=mode, salt=salt, iterations=iterations, aad=VAULT_AAD)
        payload = json.dumps(env, ensure_ascii=False, indent=2) + "\n"
        atomic_write_text(store_path, payload, store_path)
        return

    payload = inner_bytes.decode("utf-8")
    atomic_write_text(store_path, payload, store_path)


def _compute_coded_accounts(accounts: list, timestamp: float) -> list[dict]:
    coded = []
    ts_int = int(math.floor(timestamp))
    for account in accounts:
        item = public_account(account)
        key = decode_secret(account["secret"])
        if account.get("type") == "hotp":
            item["code"] = hotp_from_key(
                key,
                account.get("counter", 0),
                account["digits"],
                account["algorithm"],
            )
            item["next_code"] = ""
        else:
            period = account["period"]
            item["code"] = totp_from_key(
                key,
                timestamp,
                account["digits"],
                period,
                account["algorithm"],
            )
            remaining = period - (ts_int % period)
            if remaining <= 6:
                item["next_code"] = totp_from_key(
                    key,
                    timestamp + period,
                    account["digits"],
                    period,
                    account["algorithm"],
                )
            else:
                item["next_code"] = ""
        coded.append(item)
    return coded


def codes_payload(store_path: Path, now: float | None = None, *, refresh_session: bool = False) -> dict:
    timestamp = current_time() if now is None else now
    settings = load_settings(store_path)
    caps = capabilities_info(include_bridge=False)
    vault = open_vault(store_path, refresh_session=refresh_session)
    if vault["locked"]:
        return {
            "ok": True,
            "status": "locked",
            "vaultMode": vault["mode"],
            "locked": True,
            "now": timestamp,
            "accounts": [],
            "settings": settings,
            "capabilities": caps,
            "limits": limits_info(),
        }
    coded = _compute_coded_accounts(vault["accounts"], timestamp)
    return {
        "ok": True,
        "status": "unlocked",
        "vaultMode": vault["mode"],
        "locked": False,
        "now": timestamp,
        "accounts": coded,
        "settings": settings,
        "capabilities": caps,
        "limits": limits_info(),
    }


def session_payload(store_path: Path, explicit_context: dict | None = None, now: float | None = None) -> dict:
    """Combined popup-open payload (codes + settings + capabilities + context) in a single call."""
    timestamp = current_time() if now is None else now
    settings = load_settings(store_path)
    if isinstance(explicit_context, dict) and explicit_context:
        ctx = explicit_context
    else:
        ctx = _consume_pending_context() or resolve_live_context(prefer_bridge=True)
    caps = capabilities_info(include_bridge=False)
    if ctx.get("browserConnected"):
        caps["browserBridgeConnected"] = True
    elif _is_chromium_class(str(ctx.get("appClass") or "")):
        caps["browserBridgeConnected"] = browser_bridge_connected()
    else:
        caps["browserBridgeConnected"] = browser_bridge_connected()

    vault = open_vault(store_path, refresh_session=True)
    if vault["locked"]:
        return {
            "ok": True,
            "status": "locked",
            "vaultMode": vault["mode"],
            "locked": True,
            "now": timestamp,
            "accounts": [],
            "settings": settings,
            "capabilities": caps,
            "limits": limits_info(),
            "context": ctx,
            "matches": [],
        }
    accounts = vault["accounts"]
    coded = _compute_coded_accounts(accounts, timestamp)
    matches = match_accounts(accounts, ctx)
    return {
        "ok": True,
        "status": "unlocked",
        "vaultMode": vault["mode"],
        "locked": False,
        "now": timestamp,
        "accounts": coded,
        "settings": settings,
        "capabilities": caps,
        "limits": limits_info(),
        "context": ctx,
        "matches": matches,
    }


def add_account(payload: dict, store_path: Path) -> dict:
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        if len(accounts) >= MAX_ACCOUNTS:
            raise AuthError("too_many_accounts")
        uri = payload.get("uri")
        if isinstance(uri, str) and uri.strip():
            candidate = parse_otpauth(uri)
        else:
            candidate = parse_manual(payload)
        for existing in accounts:
            if (
                existing["secret"] == candidate["secret"]
                and existing["issuer"].casefold() == candidate["issuer"].casefold()
                and existing["label"].casefold() == candidate["label"].casefold()
                and existing.get("type", "totp") == candidate.get("type", "totp")
            ):
                raise AuthError("already_exists")
        existing_ids = {account["id"] for account in accounts}
        account_id = secrets.token_hex(8)
        while account_id in existing_ids:
            account_id = secrets.token_hex(8)
        raw_order = payload.get("order")
        if isinstance(raw_order, int) and not isinstance(raw_order, bool) and raw_order >= 0:
            order_val = raw_order
        else:
            order_val = max((acc["order"] for acc in accounts), default=-1) + 1
        account = {
            "id": account_id,
            "type": candidate.get("type", "totp"),
            "counter": int(candidate.get("counter", 0)),
            "issuer": candidate["issuer"],
            "label": candidate["label"],
            "secret": candidate["secret"],
            "algorithm": candidate["algorithm"],
            "digits": candidate["digits"],
            "period": candidate["period"],
            "pinned": bool(payload.get("pinned", candidate.get("pinned", False))),
            "order": order_val,
            "matchHints": normalize_match_hints(payload.get("matchHints", candidate.get("matchHints"))),
            "tags": normalize_tags(payload.get("tags", candidate.get("tags"))),
            "noAutofill": bool(payload.get("noAutofill", candidate.get("noAutofill", False))),
            "notes": clean_text(payload.get("notes", candidate.get("notes", "")), MAX_NOTES, "invalid_input"),
            "color": normalize_color(payload.get("color", candidate.get("color", ""))),
        }
        accounts.append(account)
        save_accounts(store_path, accounts)
        return {"ok": True, "id": account_id, "account": public_account(account)}


def remove_account(payload: dict, store_path: Path) -> dict:
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    include_undo = bool(payload.get("includeUndo", False))
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        removed_acc = None
        remaining = []
        for account in accounts:
            if account["id"] == account_id and removed_acc is None:
                removed_acc = account
            else:
                remaining.append(account)
        if removed_acc is None:
            raise AuthError("not_found")
        save_accounts(store_path, remaining)
    result: dict = {"ok": True, "id": account_id}
    if include_undo:
        result["undo"] = {
            "uri": build_otpauth_uri(removed_acc),
            "pinned": bool(removed_acc.get("pinned", False)),
            "order": int(removed_acc.get("order", 0)),
            "matchHints": list(removed_acc.get("matchHints", [])),
            "tags": list(removed_acc.get("tags", [])),
            "noAutofill": bool(removed_acc.get("noAutofill", False)),
            "notes": str(removed_acc.get("notes", "")),
            "color": str(removed_acc.get("color", "")),
            "issuer": removed_acc["issuer"],
            "label": removed_acc["label"],
        }
    return result


def update_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    issuer = clean_text(payload.get("issuer", ""), MAX_ISSUER)
    label = clean_text(payload.get("label", ""), MAX_LABEL)
    if not issuer and not label:
        raise AuthError("missing_name")
    has_hints = "matchHints" in payload
    new_hints = normalize_match_hints(payload.get("matchHints")) if has_hints else []
    has_tags = "tags" in payload
    new_tags = normalize_tags(payload.get("tags")) if has_tags else []
    has_no_autofill = "noAutofill" in payload
    has_notes = "notes" in payload
    new_notes = clean_text(payload.get("notes", ""), MAX_NOTES, "invalid_input") if has_notes else ""
    has_color = "color" in payload
    new_color = normalize_color(payload.get("color", "")) if has_color else ""
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        updated = None
        for account in accounts:
            if account["id"] == account_id:
                account["issuer"] = issuer
                account["label"] = label
                if has_hints:
                    account["matchHints"] = new_hints
                if has_tags:
                    account["tags"] = new_tags
                if has_no_autofill:
                    account["noAutofill"] = bool(payload.get("noAutofill", False))
                if has_notes:
                    account["notes"] = new_notes
                if has_color:
                    account["color"] = new_color
                updated = account
                break
        if updated is None:
            raise AuthError("not_found")
        save_accounts(store_path, accounts)
        return {"ok": True, "id": account_id, "account": public_account(updated)}


def add_hint_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    additions = normalize_match_hints(payload.get("hint") or payload.get("matchHints"))
    if not additions:
        raise AuthError("invalid_input")
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        updated = None
        for account in accounts:
            if account["id"] == account_id:
                merged = normalize_match_hints(list(account.get("matchHints", [])) + additions)
                account["matchHints"] = merged
                updated = account
                break
        if updated is None:
            raise AuthError("not_found")
        save_accounts(store_path, accounts)
        return {"ok": True, "id": account_id, "account": public_account(updated)}


def toggle_pin_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        target = None
        for account in accounts:
            if account["id"] == account_id:
                account["pinned"] = not bool(account.get("pinned", False))
                target = account
                break
        if target is None:
            raise AuthError("not_found")
        save_accounts(store_path, accounts)
        return {"ok": True, "id": account_id, "pinned": target["pinned"]}


def reorder_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    direction = payload.get("direction")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    if direction not in ("up", "down"):
        raise AuthError("invalid_input")
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        idx = next((i for i, acc in enumerate(accounts) if acc["id"] == account_id), -1)
        if idx < 0:
            raise AuthError("not_found")
        swap_idx = idx - 1 if direction == "up" else idx + 1
        if 0 <= swap_idx < len(accounts) and bool(accounts[swap_idx]["pinned"]) == bool(accounts[idx]["pinned"]):
            accounts[idx]["order"], accounts[swap_idx]["order"] = accounts[swap_idx]["order"], accounts[idx]["order"]
            save_accounts(store_path, accounts)
        return {"ok": True, "id": account_id}


def advance_hotp_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    with store_lock(store_path):
        accounts = load_accounts(store_path, refresh_session=True)
        target = next((acc for acc in accounts if acc["id"] == account_id), None)
        if target is None:
            raise AuthError("not_found")
        if target.get("type", "totp") != "hotp":
            raise AuthError("invalid_input")
        new_counter = int(target.get("counter", 0)) + 1
        if new_counter > MAX_COUNTER:
            raise AuthError("invalid_counter")
        target["counter"] = new_counter
        save_accounts(store_path, accounts)
    code = hotp_code(target["secret"], new_counter, target["digits"], target["algorithm"])
    return {"ok": True, "id": account_id, "counter": new_counter, "code": code}


def reveal_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    accounts = load_accounts(store_path, refresh_session=True)
    for account in accounts:
        if account["id"] == account_id:
            return {"ok": True, "id": account_id, "uri": build_otpauth_uri(account)}
    raise AuthError("not_found")


def qr_account(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    fmt = str(payload.get("format") or "matrix").strip().lower()
    if fmt not in ("matrix", "png"):
        raise AuthError("invalid_input")
    accounts = load_accounts(store_path, refresh_session=True)
    for account in accounts:
        if account["id"] == account_id:
            uri = build_otpauth_uri(account)
            qr = encode_qr(uri)
            if fmt == "png" or payload.get("out_path") or payload.get("save"):
                png_bytes = render_qr_png(qr["rows"])
                out_raw = payload.get("out_path")
                if isinstance(out_raw, str) and out_raw.strip():
                    dest = resolve_local_path(out_raw)
                elif payload.get("save"):
                    slug_src = account["issuer"] or account["label"] or account["id"]
                    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", slug_src).strip("-")[:32] or account["id"]
                    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(current_time()))
                    dest = Path.home() / "Downloads" / f"omarchy-authenticator-{slug}-{stamp}.png"
                else:
                    return {
                        "ok": True,
                        "id": account_id,
                        "format": "png",
                        "size": qr["size"],
                        "pngBase64": base64.b64encode(png_bytes).decode("ascii"),
                    }
                try:
                    atomic_write_bytes(dest, png_bytes)
                except AuthError:
                    raise AuthError("export_failed")
                return {"ok": True, "id": account_id, "format": "png", "size": qr["size"], "path": str(dest)}
            return {"ok": True, "id": account_id, "size": qr["size"], "rows": qr["rows"]}
    raise AuthError("not_found")


def export_payload(payload: dict, store_path: Path, *, allow_env_passphrase: bool = False) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    fmt = payload.get("format", "uri")
    accounts = load_accounts(store_path, allow_env_passphrase=allow_env_passphrase, refresh_session=True)
    if fmt == "uri":
        uris = [build_otpauth_uri(acc) for acc in accounts]
        text = "\n".join(uris) + ("\n" if uris else "")
        out_raw = payload.get("out_path")
        saved_path = ""
        if isinstance(out_raw, str) and out_raw.strip():
            dest = resolve_local_path(out_raw)
            atomic_write_text(dest, text)
            saved_path = str(dest)
        return {"ok": True, "format": "uri", "count": len(uris), "uris": uris, "text": text, "path": saved_path}
    if fmt == "encrypted":
        passphrase = payload.get("passphrase", "")
        if not isinstance(passphrase, str) or not passphrase:
            raise AuthError("missing_passphrase")
        salt = secrets.token_bytes(16)
        key = derive_key(passphrase, salt, PBKDF2_ITERATIONS)
        inner = json.dumps({"version": STORE_VERSION, "accounts": accounts}, ensure_ascii=False, indent=2).encode("utf-8")
        env = encrypt_envelope(
            inner,
            key,
            mode="passphrase",
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
            aad=BACKUP_AAD,
            extra={"backup": True},
        )
        backup_json = json.dumps(env, ensure_ascii=False, indent=2) + "\n"
        out_raw = payload.get("out_path")
        if isinstance(out_raw, str) and out_raw.strip():
            dest = resolve_local_path(out_raw)
        else:
            stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(current_time()))
            dest = Path.home() / "Downloads" / f"omarchy-authenticator-backup-{stamp}.json.enc"
        try:
            atomic_write_text(dest, backup_json)
        except AuthError:
            raise AuthError("export_failed")
        return {"ok": True, "format": "encrypted", "count": len(accounts), "path": str(dest), "backupJson": backup_json}
    raise AuthError("invalid_input")


def import_backup_payload(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    passphrase = payload.get("passphrase", "")
    if not isinstance(passphrase, str) or not passphrase:
        raise AuthError("missing_passphrase")
    mode = str(payload.get("mode") or "merge").strip().lower()
    if mode not in ("merge", "replace"):
        raise AuthError("invalid_input")
    if mode == "replace" and payload.get("confirmReplace") is not True:
        raise AuthError("invalid_input")
    raw_text = payload.get("text")
    if not isinstance(raw_text, str) or not raw_text.strip():
        path = resolve_local_path(payload.get("path"))
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_STORE_BYTES:
                raise AuthError("store_unreadable")
            raw_text = path.read_text(encoding="utf-8")
        except AuthError:
            raise
        except (OSError, UnicodeDecodeError):
            raise AuthError("store_unreadable")
    try:
        env = json.loads(raw_text)
    except (ValueError, TypeError):
        raise AuthError("store_corrupt")
    if not isinstance(env, dict) or env.get("version") != ENCRYPTED_VERSION:
        raise AuthError("store_corrupt")
    try:
        salt = base64.b64decode(env.get("salt", ""), validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise AuthError("store_corrupt")
    if len(salt) < 8 or len(salt) > 64:
        raise AuthError("store_corrupt")
    iterations = env.get("iterations", PBKDF2_ITERATIONS)
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 10_000 or iterations > 2_000_000:
        raise AuthError("store_corrupt")
    key = derive_key(passphrase, salt, iterations)
    plaintext = decrypt_envelope(env, key, aad=BACKUP_AAD, wrong_key_code="wrong_passphrase")
    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise AuthError("store_corrupt")
    imported = parse_accounts_document(inner)
    return commit_import(imported, [], store_path, allow_partial=True, replace=(mode == "replace"))


def unlock_vault(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        payload = {}
    meta = store_meta(store_path)
    settings = load_settings(store_path)
    if meta["mode"] == "none":
        return {"ok": True, "status": "unlocked", "vaultMode": "none"}
    if meta["mode"] == "keyring":
        key = meta.get("key")
        if key is None:
            raise AuthError("vault_locked")
        env = meta["envelope"]
        plaintext = decrypt_envelope(env, key, aad=VAULT_AAD, wrong_key_code="vault_tampered")
        try:
            inner = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, TypeError):
            raise AuthError("vault_tampered")
        parse_accounts_document(inner)
        return {"ok": True, "status": "unlocked", "vaultMode": "keyring"}
    passphrase = payload.get("passphrase", "")
    if not isinstance(passphrase, str) or not passphrase:
        raise AuthError("missing_passphrase")
    env = meta["envelope"]
    key = resolve_vault_key(store_path, env, passphrase=passphrase)
    plaintext = decrypt_envelope(env, key, aad=VAULT_AAD, wrong_key_code="wrong_passphrase")
    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise AuthError("vault_tampered")
    parse_accounts_document(inner)
    save_session_key(store_path, key, settings)
    return {"ok": True, "status": "unlocked", "vaultMode": "passphrase"}


def lock_vault(store_path: Path) -> dict:
    clear_session(store_path)
    meta = store_meta(store_path)
    return {"ok": True, "status": "locked" if meta["mode"] != "none" else "unlocked", "vaultMode": meta["mode"]}


def setup_vault(payload: dict, store_path: Path) -> dict:
    if not isinstance(payload, dict):
        raise AuthError("invalid_input")
    target_mode = payload.get("mode", "none")
    if target_mode not in ("none", "passphrase", "keyring"):
        raise AuthError("invalid_input")
    with store_lock(store_path):
        current_pass = payload.get("currentPassphrase")
        if current_pass is not None and current_pass != "":
            accounts = load_accounts(store_path, passphrase=str(current_pass))
        else:
            accounts = load_accounts(store_path)

        existing_raw = read_raw_store(store_path)
        # Create an atomic v1 backup before upgrading plaintext v1 -> encrypted v2
        if existing_raw is not None and existing_raw.get("version") == STORE_VERSION and target_mode != "none":
            bak_path = store_path.with_name(store_path.name + ".v1.bak")
            atomic_write_text(bak_path, json.dumps(existing_raw, ensure_ascii=False, indent=2) + "\n", store_path)

        settings = load_settings(store_path)
        if target_mode == "none":
            clear_session(store_path)
            keyring_clear(store_path)
            payload_text = json.dumps({"version": STORE_VERSION, "accounts": sort_accounts(accounts)}, ensure_ascii=False, indent=2) + "\n"
            atomic_write_text(store_path, payload_text, store_path)
            return {"ok": True, "vaultMode": "none", "status": "unlocked"}

        if target_mode == "passphrase":
            new_pass = payload.get("passphrase", "")
            if not isinstance(new_pass, str) or not new_pass:
                raise AuthError("missing_passphrase")
            salt = secrets.token_bytes(16)
            key = derive_key(new_pass, salt, PBKDF2_ITERATIONS)
            keyring_clear(store_path)
            save_accounts(store_path, accounts, key_override=("passphrase", key, salt, PBKDF2_ITERATIONS))
            save_session_key(store_path, key, settings)
            return {"ok": True, "vaultMode": "passphrase", "status": "unlocked"}

        # target_mode == "keyring"
        key = secrets.token_bytes(32)
        keyring_store(store_path, key)
        clear_session(store_path)
        save_accounts(store_path, accounts, key_override=("keyring", key, None, 0))
        return {"ok": True, "vaultMode": "keyring", "status": "unlocked"}


def _clean_window_title(title: str) -> str:
    return BROWSER_TITLE_SUFFIX_RE.sub("", title or "").strip()


def _extract_hostname(context: dict) -> str:
    for key in ("hostname", "origin", "url"):
        raw = str(context.get(key) or "").strip()
        if not raw:
            continue
        if "://" in raw:
            try:
                parsed = urlsplit(raw)
                if parsed.hostname:
                    return parsed.hostname.lower().strip(".")
            except ValueError:
                continue
        else:
            host = raw.split("/", 1)[0].split(":", 1)[0].lower().strip(".")
            if host and "." in host or host == "localhost":
                return host
    app_class = str(context.get("appClass") or "").strip().lower()
    # Chrome PWAs use class like "chrome-github.com__-Default"
    m = re.match(r"^chrome-([a-z0-9.-]+?)__-", app_class)
    if m:
        return m.group(1).lower()
    return ""


def _host_tokens(hostname: str) -> set[str]:
    tokens: set[str] = set()
    if not hostname:
        return tokens
    parts = [p for p in hostname.split(".") if p]
    for i in range(len(parts)):
        tokens.add(".".join(parts[i:]))
    skip = {"www", "login", "auth", "accounts", "account", "signin", "sso", "id", "app", "portal", "dash", "console", "com", "org", "net", "io", "co", "uk", "nl", "de", "dev", "me", "tv", "ai"}
    for part in parts:
        if len(part) >= 2 and part not in skip:
            tokens.add(part)
    return tokens


def _word_tokens(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-z0-9]{2,}", (text or "").lower())}


def _alias_domains_for(name: str) -> tuple[str, ...]:
    tokens = _word_tokens(name)
    out: list[str] = []
    for tok in tokens:
        if tok in SERVICE_DOMAIN_ALIASES:
            out.extend(SERVICE_DOMAIN_ALIASES[tok])
    return tuple(out)


def match_accounts(accounts: list, context: dict | None, *, for_autofill: bool = False) -> list[dict]:
    ctx = context if isinstance(context, dict) else {}
    hostname = _extract_hostname(ctx)
    title_raw = str(ctx.get("title") or "")
    title_clean = _clean_window_title(title_raw)
    app_class = str(ctx.get("appClass") or "")
    cmdline = str(ctx.get("cmdline") or "")
    username_hint = str(ctx.get("usernameHint") or "").strip().lower()
    expected_digits = ctx.get("digits")
    if isinstance(expected_digits, bool) or expected_digits not in SUPPORTED_DIGITS:
        expected_digits = None

    host_tokens = _host_tokens(hostname)
    combined_text = f"{title_clean} {app_class} {cmdline}".strip().lower()
    text_tokens = _word_tokens(combined_text)

    scored: list[tuple[int, bool, int, dict, str]] = []
    for acc in accounts:
        if for_autofill and acc.get("noAutofill"):
            continue
        score = 0
        reasons: list[str] = []
        issuer = acc["issuer"]
        label = acc["label"]
        issuer_low = issuer.lower()
        label_low = label.lower()
        hints = acc.get("matchHints") or []

        # 1. Explicit user match hints (highest priority)
        hint_hit = 0
        for hint in hints:
            h = hint.lower()
            if hostname and (hostname == h or hostname.endswith("." + h)):
                hint_hit = max(hint_hit, 120)
            elif h and (h in combined_text or h in host_tokens):
                hint_hit = max(hint_hit, 90)
        if hint_hit > 0:
            score += hint_hit
            reasons.append("hint")

        # 2. Hostname / domain match
        if hostname:
            aliases = _alias_domains_for(f"{issuer} {label}")
            alias_hit = any(hostname == d or hostname.endswith("." + d) for d in aliases)
            issuer_words = _word_tokens(issuer)
            label_domain = label_low.split("@", 1)[1] if "@" in label_low else ""

            if label_domain and (hostname == label_domain or hostname.endswith("." + label_domain)):
                score += 85
                reasons.append("domain")
            elif issuer_low and issuer_low in host_tokens:
                score += 80
                reasons.append("domain")
            elif alias_hit:
                score += 70
                reasons.append("alias")
            elif any(w in host_tokens for w in issuer_words if len(w) >= 3):
                score += 60
                reasons.append("domain")
            elif any(len(w) >= 3 and w in hostname for w in issuer_words):
                score += 40
                reasons.append("domain")

        # 3. Window/page title or app class / terminal command match
        if combined_text:
            issuer_words = [w for w in _word_tokens(issuer) if len(w) >= 3]
            if issuer_low and len(issuer_low) >= 2 and re.search(rf"\b{re.escape(issuer_low)}\b", combined_text):
                score += 50
                reasons.append("title")
            elif issuer_words and all(w in text_tokens for w in issuer_words):
                score += 45
                reasons.append("title")
            elif issuer_low and len(issuer_low) >= 3 and issuer_low in combined_text:
                score += 30
                reasons.append("title")
            else:
                # Check alias keywords in title/class/cmdline (e.g. "Sign in - Google Accounts" or "ssh ...")
                for tok in _word_tokens(issuer):
                    for dom in SERVICE_DOMAIN_ALIASES.get(tok, ()):
                        dom_stem = dom.split(".")[0]
                        if len(dom_stem) >= 3 and dom_stem in text_tokens:
                            score += 40
                            reasons.append("title")
                            break
                    if "title" in reasons:
                        break

        # 4. Username / email hint disambiguation
        if username_hint and label_low and score > 0:
            if username_hint == label_low:
                score += 150
                reasons.append("user")
            elif username_hint in label_low or label_low.split("@", 1)[0] == username_hint.split("@", 1)[0]:
                score += 60
                reasons.append("user")

        # 5. Expected digit count preference when we already matched
        if expected_digits is not None and score > 0:
            if acc["digits"] == expected_digits:
                score += 10
            else:
                score -= 15

        if score <= 0:
            continue

        pinned = bool(acc.get("pinned", False))
        if pinned:
            score += 2

        scored.append((score, pinned, -int(acc.get("order", 0)), acc, "+".join(dict.fromkeys(reasons))))

    scored.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    results = []
    for score, _pinned, _neg_order, acc, reason in scored:
        pub = public_account(acc)
        pub["score"] = score
        pub["reason"] = reason
        pub["hostMatched"] = bool(hostname and any(tag in reasons_set for tag in ("hint", "domain", "alias") for reasons_set in (set(reason.split("+")),)))
        results.append(pub)
    return results


def _terminal_child_cmdline(pid: int) -> str:
    if pid <= 0:
        return ""
    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return ""
    try:
        children_file = proc_dir / str(pid) / "task" / str(pid) / "children"
        if not children_file.is_file():
            return ""
        child_pids = children_file.read_text(encoding="utf-8", errors="ignore").split()
        parts: list[str] = []
        for cpid in child_pids[:6]:
            cmd_file = proc_dir / cpid / "cmdline"
            if cmd_file.is_file():
                raw = cmd_file.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                if raw:
                    parts.append(raw[:160])
            # Also inspect one level deeper (e.g. shell -> ssh/aws)
            sub_children = proc_dir / cpid / "task" / cpid / "children"
            if sub_children.is_file():
                for gpid in sub_children.read_text(encoding="utf-8", errors="ignore").split()[:4]:
                    gcmd = proc_dir / gpid / "cmdline"
                    if gcmd.is_file():
                        graw = gcmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                        if graw:
                            parts.append(graw[:160])
        return " ".join(parts)
    except OSError:
        return ""


def get_active_window_context() -> dict:
    hyprctl = shutil.which("hyprctl")
    if not hyprctl or not discover_hyprland_signature():
        return {}
    try:
        res = subprocess.run([hyprctl, "activewindow", "-j"], capture_output=True, text=True, timeout=1.5, env=hyprland_env())
        if res.returncode != 0 or not res.stdout.strip():
            return {}
        data = json.loads(res.stdout)
        if not isinstance(data, dict) or not data.get("address"):
            return {}
        app_class = str(data.get("class") or data.get("initialClass") or "")
        title = str(data.get("title") or data.get("initialTitle") or "")
        pid = int(data.get("pid") or 0)
        cmdline = ""
        if app_class.lower() in {"foot", "kitty", "alacritty", "com.mitchellh.ghostty", "org.wezfurlong.wezterm"}:
            cmdline = _terminal_child_cmdline(pid)
        return {
            "windowAddress": str(data.get("address") or ""),
            "appClass": app_class,
            "title": title,
            "cmdline": cmdline,
            "source": "hyprland",
        }
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return {}


def _is_chromium_class(app_class: str) -> bool:
    low = (app_class or "").lower()
    return low in CHROMIUM_CLASSES or low.startswith("chrome-")


def _is_gecko_class(app_class: str) -> bool:
    low = (app_class or "").lower()
    return low in GECKO_BROWSER_CLASSES or low.startswith("librewolf-") or low.startswith("zen-")


def _cache_matches_window(ctx: dict, cached: dict) -> bool:
    if not ctx:
        return True
    c_addr = str(cached.get("windowAddress") or "")
    w_addr = str(ctx.get("windowAddress") or "")
    if c_addr and w_addr and c_addr != w_addr:
        return False
    w_title = _clean_window_title(str(ctx.get("title") or "")).lower()
    c_title = _clean_window_title(str(cached.get("title") or "")).lower()
    if w_title and c_title and c_title not in w_title and w_title not in c_title:
        return False
    return True


def resolve_live_context(prefer_bridge: bool = True) -> dict:
    ctx = get_active_window_context()
    app_class = str(ctx.get("appClass") or "")
    is_chromium = _is_chromium_class(app_class)
    is_gecko = _is_gecko_class(app_class)
    if prefer_bridge and (is_chromium or is_gecko or not ctx):
        if is_gecko:
            browsers = ["firefox"]
        elif is_chromium:
            browsers = ["chromium"]
        else:
            browsers = ["chromium", "firefox"]
        for browser in browsers:
            bridge = send_bridge_command({"type": "query-active-tab"}, timeout=0.4, browser=browser)
            if bridge and bridge.get("ok") is True and isinstance(bridge.get("tab"), dict):
                tab = bridge["tab"]
                merged = dict(ctx)
                for key in ("tabId", "windowId", "url", "origin", "hostname", "title", "usernameHint", "digits", "hasOtpField", "hasFocusedOtp"):
                    if key in tab and tab[key] is not None:
                        merged[key] = tab[key]
                merged["browser"] = browser
                merged["browserConnected"] = True
                merged["source"] = "browser-bridge"
                return merged
    if is_chromium or is_gecko:
        family = "firefox" if is_gecko else "chromium"
        cached = read_runtime_json(browser_context_path())
        cached_browser = str(cached.get("browser") or "").lower() if cached else ""
        if not cached_browser and cached and family == "chromium":
            cached_browser = "chromium"
        if cached and cached_browser == family and (time.time() - float(cached.get("updatedAt") or 0)) <= 20.0 and _cache_matches_window(ctx, cached):
            merged = dict(ctx)
            for key in ("tabId", "windowId", "url", "origin", "hostname", "title", "usernameHint", "digits", "hasOtpField", "hasFocusedOtp"):
                if key in cached and cached[key] is not None:
                    merged[key] = cached[key]
            merged["browser"] = family
            merged["source"] = "browser-cache"
            return merged
    return ctx


def _consume_pending_context() -> dict | None:
    path = pending_autofill_path()
    data = read_runtime_json(path)
    if not data:
        return None
    try:
        if path.exists() and not path.is_symlink():
            path.unlink()
    except OSError:
        pass
    if (time.time() - float(data.get("createdAt") or 0)) <= 15.0:
        ctx = data.get("context")
        if isinstance(ctx, dict) and ctx:
            return ctx
    return None


def context_payload(store_path: Path, explicit_context: dict | None = None) -> dict:
    if isinstance(explicit_context, dict) and explicit_context:
        ctx = explicit_context
    else:
        ctx = _consume_pending_context() or resolve_live_context()
    caps = capabilities_info(include_bridge=True)
    vault = open_vault(store_path, refresh_session=False)
    if vault["locked"]:
        return {
            "ok": True,
            "locked": True,
            "vaultMode": vault["mode"],
            "context": ctx,
            "matches": [],
            "capabilities": caps,
        }
    matches = match_accounts(vault["accounts"], ctx)
    return {
        "ok": True,
        "locked": False,
        "vaultMode": vault["mode"],
        "context": ctx,
        "matches": matches,
        "capabilities": caps,
    }


def match_payload(payload: dict, store_path: Path) -> dict:
    vault = open_vault(store_path, refresh_session=False)
    if vault["locked"]:
        return {"ok": True, "locked": True, "vaultMode": vault["mode"], "matches": []}
    matches = match_accounts(vault["accounts"], payload)
    return {"ok": True, "locked": False, "vaultMode": vault["mode"], "matches": matches}


def _code_for_account(acc: dict, now: float, use_next: bool) -> tuple[str, int]:
    if acc.get("type", "totp") == "hotp":
        code = hotp_code(acc["secret"], int(acc.get("counter", 0)), acc["digits"], acc["algorithm"])
        return code, 0
    target_ts = now + acc["period"] if use_next else now
    code = totp_code(acc["secret"], target_ts, acc["digits"], acc["period"], acc["algorithm"])
    remaining = acc["period"] - (int(now) % acc["period"])
    return code, remaining


def code_for_id_payload(payload: dict, store_path: Path) -> dict:
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    use_next = bool(payload.get("useNext", False))
    advance = bool(payload.get("advance", False))
    now = current_time()
    if advance:
        with store_lock(store_path):
            accounts = load_accounts(store_path, refresh_session=True)
            acc = next((a for a in accounts if a["id"] == account_id), None)
            if acc is None:
                raise AuthError("not_found")
            code, remaining = _code_for_account(acc, now, use_next)
            if acc.get("type", "totp") == "hotp":
                new_counter = int(acc.get("counter", 0)) + 1
                if new_counter <= MAX_COUNTER:
                    acc["counter"] = new_counter
                    save_accounts(store_path, accounts)
    else:
        accounts = load_accounts(store_path, refresh_session=True)
        acc = next((a for a in accounts if a["id"] == account_id), None)
        if acc is None:
            raise AuthError("not_found")
        code, remaining = _code_for_account(acc, now, use_next)
    return {
        "ok": True,
        "id": acc["id"],
        "type": acc.get("type", "totp"),
        "counter": int(acc.get("counter", 0)),
        "issuer": acc["issuer"],
        "label": acc["label"],
        "code": code,
        "digits": acc["digits"],
        "period": acc["period"],
        "remaining": remaining,
    }


def _focus_window_if_needed(window_address: str) -> None:
    if not window_address or not re.fullmatch(r"0x[0-9a-fA-F]+", window_address):
        return
    current = get_active_window_context()
    if current.get("windowAddress") == window_address:
        return
    hyprctl = shutil.which("hyprctl")
    if not hyprctl:
        return
    try:
        subprocess.run([hyprctl, "dispatch", "focuswindow", f"address:{window_address}"], capture_output=True, timeout=1.5, env=hyprland_env())
        time.sleep(0.14)
    except (OSError, subprocess.SubprocessError):
        pass


def _type_with_wtype(code: str) -> None:
    wtype = shutil.which("wtype")
    if not wtype:
        raise AuthError("auto_type_unavailable")
    res = subprocess.run([wtype, "-"], input=code, text=True, capture_output=True, timeout=5)
    if res.returncode != 0:
        raise AuthError("internal_error")


def _send_notification(headline: str, description: str = "", transient: bool = True, timeout_ms: int = 3500) -> None:
    sender = shutil.which("omarchy-notification-send")
    if not sender:
        return
    cmd = [sender]
    if transient:
        cmd.append("--transient")
    cmd.extend(["-t", str(timeout_ms), "-g", "󰯄", headline])
    if description:
        cmd.append(description)
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        pass


def _account_display_name(acc: dict) -> str:
    issuer = str(acc.get("issuer") or "").strip()
    label = str(acc.get("label") or "").strip()
    if issuer and label:
        return f"{issuer} ({label})"
    return issuer or label or "Authenticator"


def _summon_plugin_with_context(context: dict) -> None:
    if isinstance(context, dict) and context:
        write_runtime_json(pending_autofill_path(), {"context": context, "createdAt": time.time()})
    omarchy_shell = shutil.which("omarchy-shell")
    if not omarchy_shell:
        return
    try:
        subprocess.run([omarchy_shell, "shell", "summon", PLUGIN_ID, "{}"], capture_output=True, timeout=2)
    except (OSError, subprocess.SubprocessError):
        pass


def fill_context_payload(payload: dict, store_path: Path) -> dict:
    account_id = payload.get("id")
    if not isinstance(account_id, str) or not ID_RE.fullmatch(account_id):
        raise AuthError("not_found")
    use_next = bool(payload.get("useNext", False))
    allow_wtype_fallback = bool(payload.get("allowWtypeFallback", False))
    window_address = str(payload.get("windowAddress") or "")
    tab_id = payload.get("tabId")
    browser = str(payload.get("browser") or "").strip().lower()
    if browser not in ("chromium", "firefox"):
        browser = ""
    if not browser:
        live_app_class = str((get_active_window_context() or {}).get("appClass") or "")
        if _is_gecko_class(live_app_class):
            browser = "firefox"
        elif _is_chromium_class(live_app_class):
            browser = "chromium"
    if not browser:
        browser = "chromium"

    accounts = load_accounts(store_path, refresh_session=True)
    acc = next((a for a in accounts if a["id"] == account_id), None)
    if acc is None:
        raise AuthError("not_found")
    now = current_time()
    code, _ = _code_for_account(acc, now, use_next)

    method = "wtype"
    if isinstance(tab_id, int) and tab_id > 0:
        res = send_bridge_command({"type": "fill-tab", "tabId": tab_id, "code": code}, timeout=0.6, browser=browser)
        if res and res.get("ok") is True and res.get("filled") is True:
            method = "browser"
        elif not allow_wtype_fallback:
            raise AuthError("fill_failed")

    if method == "wtype":
        if window_address:
            _focus_window_if_needed(window_address)
            if discover_hyprland_signature():
                active = get_active_window_context()
                if active.get("windowAddress") != window_address:
                    raise AuthError("fill_failed")
        _type_with_wtype(code)

    if acc.get("type", "totp") == "hotp":
        with store_lock(store_path):
            fresh = load_accounts(store_path)
            target = next((a for a in fresh if a["id"] == account_id), None)
            if target is not None and int(target.get("counter", 0)) < MAX_COUNTER:
                target["counter"] = int(target.get("counter", 0)) + 1
                save_accounts(store_path, fresh)

    return {"ok": True, "method": method, "id": account_id, "issuer": acc["issuer"], "label": acc["label"]}


def type_account_by_id(account_id: str, store_path: Path, window_address: str = "") -> dict:
    return fill_context_payload({"id": account_id, "windowAddress": window_address}, store_path)


def autofill_action(store_path: Path, allow_popup: bool = True) -> dict:
    ctx = resolve_live_context(prefer_bridge=True)
    vault = open_vault(store_path, refresh_session=False)
    if vault["locked"]:
        write_runtime_json(pending_autofill_path(), {"context": ctx, "createdAt": time.time()})
        if allow_popup:
            _summon_plugin_with_context(ctx)
        return {"ok": True, "action": "unlock_required", "locked": True, "context": ctx}

    accounts = vault["accounts"]
    matches = match_accounts(accounts, ctx, for_autofill=True)
    top = matches[0] if matches else None
    second = matches[1] if len(matches) > 1 else None
    confident = bool(
        top is not None and (
            (len(matches) == 1 and top["score"] >= 35)
            or (second is not None and top["score"] >= 50 and (top["score"] - second["score"]) >= 20)
        )
    )
    if confident and top is not None:
        res = fill_context_payload(
            {
                "id": top["id"],
                "windowAddress": str(ctx.get("windowAddress") or ""),
                "tabId": ctx.get("tabId"),
            },
            store_path,
        )
        _send_notification("Auto-filled", _account_display_name(top))
        return {"ok": True, "action": "filled", "method": res["method"], "account": top}

    if allow_popup:
        _summon_plugin_with_context(ctx)
    return {"ok": True, "action": "prompt", "matches": matches, "context": ctx}


def _write_host_manifest(target_file: Path, encoded: str) -> bool:
    target_dir = target_file.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    if target_file.is_symlink():
        return False
    fd, temp_name = tempfile.mkstemp(prefix=".host-", dir=str(target_dir))
    os.fchmod(fd, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(encoded)
    os.replace(temp_name, target_file)
    return True


def install_browser_host() -> dict:
    host_script = str(native_host_script_path())
    chromium_manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "Omarchy Authenticator native messaging host",
        "path": host_script,
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{CHROME_EXTENSION_ID}/"],
    }
    firefox_manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "Omarchy Authenticator native messaging host",
        "path": host_script,
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    }
    chromium_encoded = json.dumps(chromium_manifest, ensure_ascii=False, indent=2) + "\n"
    firefox_encoded = json.dumps(firefox_manifest, ensure_ascii=False, indent=2) + "\n"
    installed: list[str] = []
    dirs = browser_host_dirs()
    for idx, base in enumerate(dirs):
        # Always install for Google Chrome and Chromium; install for others if profile dir exists.
        if idx >= 2 and not base.exists():
            continue
        target_file = base / "NativeMessagingHosts" / f"{NATIVE_HOST_NAME}.json"
        if _write_host_manifest(target_file, chromium_encoded):
            installed.append(str(target_file))
    firefox_target = firefox_native_host_manifest_path()
    if _write_host_manifest(firefox_target, firefox_encoded):
        installed.append(str(firefox_target))
    invalidate_capabilities_cache()
    return {
        "ok": True,
        "extensionId": CHROME_EXTENSION_ID,
        "extensionDir": str(chrome_extension_dir()),
        "firefoxExtensionId": FIREFOX_EXTENSION_ID,
        "firefoxExtensionDir": str(firefox_extension_dir()),
        "installed": installed,
    }


def _send_prompt_notification(store_path: Path, ctx: dict, matches: list[dict], locked: bool) -> None:
    sender = shutil.which("omarchy-notification-send")
    if not sender:
        return
    addr = str(ctx.get("windowAddress") or "")
    title = _clean_window_title(str(ctx.get("title") or ""))
    if locked:
        omarchy_shell = shutil.which("omarchy-shell")
        if not omarchy_shell:
            return
        ctx_json = json.dumps(ctx, ensure_ascii=False, separators=(",", ":"))
        cmd = [
            sender, "--transient", "-t", "10000", "-g", "󰌾",
            "Authenticator Locked", title or "Unlock to fill 2FA code",
            "--action", "Unlock", omarchy_shell, "shell", "call", PLUGIN_ID, "openWithContext",
            "--with", ctx_json,
        ]
    elif matches:
        top = matches[0]
        cmd = [
            sender, "--transient", "-t", "12000", "-g", "󰯄",
            "2FA Code Required", _account_display_name(top),
            "--action", "Fill", sys.executable, str(Path(__file__).resolve()), "type-id",
            "--with", top["id"], addr,
        ]
    else:
        return
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        pass


def _stat_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _prune_last_notified(last_notified: dict[str, float], now: float, max_age: float = 600.0) -> None:
    if len(last_notified) <= 64:
        return
    stale = [k for k, ts in last_notified.items() if now - ts >= max_age]
    for k in stale:
        del last_notified[k]
    if len(last_notified) > 128:
        oldest = sorted(last_notified.items(), key=lambda item: item[1])[: len(last_notified) - 64]
        for k, _ in oldest:
            last_notified.pop(k, None)


def _normalize_win_addr(raw: str) -> str:
    addr = raw.strip()
    if not addr:
        return ""
    if not addr.startswith("0x") and re.fullmatch(r"[0-9a-fA-F]+", addr):
        return "0x" + addr
    return addr


class SessionIdleMonitor:
    """Pure state helper for Hyprland lock/idle auto-lock decisions."""

    def __init__(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        self.last_active_at = ts
        self.idle_since: float | None = None

    def on_event(self, line: str, settings: dict, now: float | None = None) -> str | None:
        ts = time.monotonic() if now is None else now
        event, _, payload = line.strip().partition(">>")
        payload_low = payload.strip().lower()
        if event == "lock":
            if payload_low in ("", "1", "true") and settings.get("lockOnSleep", True):
                return "lock"
            if payload_low in ("0", "false"):
                self.last_active_at = ts
                self.idle_since = None
            return None
        if event == "idle":
            if payload_low in ("", "1", "true"):
                if self.idle_since is None:
                    self.idle_since = ts
            elif payload_low in ("0", "false"):
                self.idle_since = None
                self.last_active_at = ts
            return self.check_idle_timeout(settings, now=ts)
        if event in ("active", "activewindow", "activewindowv2", "workspace", "focusedmon"):
            self.idle_since = None
            self.last_active_at = ts
            return None
        return None

    def check_idle_timeout(self, settings: dict, now: float | None = None) -> str | None:
        minutes = settings.get("autoLockMinutes", 15)
        if not isinstance(minutes, int) or minutes <= 0:
            return None
        ts = time.monotonic() if now is None else now
        ref = self.idle_since if self.idle_since is not None else self.last_active_at
        if (ts - ref) >= minutes * 60.0:
            return "idle"
        return None


def watch_session(store_path: Path) -> int:
    """Watch Hyprland lock/idle events and auto-lock the vault cleanly."""
    rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if not rt:
        return 1
    monitor = SessionIdleMonitor()
    backoff = 1.0
    cached_settings: dict | None = None
    cached_settings_sig: tuple[int, int] | None = None

    def current_settings() -> dict:
        nonlocal cached_settings, cached_settings_sig
        spath = settings_path_for(store_path)
        sig = _stat_sig(spath)
        if cached_settings is None or sig != cached_settings_sig:
            cached_settings = load_settings(store_path)
            cached_settings_sig = sig
        return cached_settings

    def emit_locked(reason: str) -> None:
        res = lock_vault(store_path)
        if res.get("vaultMode") != "none":
            sys.stdout.write(json.dumps({"event": "locked", "reason": reason}, separators=(",", ":")) + "\n")
            sys.stdout.flush()

    while True:
        sig = discover_hyprland_signature()
        sock_path = Path(rt) / "hypr" / sig / ".socket2.sock" if sig else None
        if not sock_path or not sock_path.exists():
            time.sleep(backoff)
            backoff = min(8.0, backoff * 2)
            continue
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(15.0)
                conn.connect(str(sock_path))
                backoff = 1.0
                buf = ""
                while True:
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        reason = monitor.check_idle_timeout(current_settings())
                        if reason:
                            emit_locked(reason)
                        continue
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="ignore")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        reason = monitor.on_event(line, current_settings())
                        if reason:
                            emit_locked(reason)
        except OSError:
            time.sleep(backoff)
            backoff = min(8.0, backoff * 2)
    return 0


def watch_windows(store_path: Path) -> int:
    rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if not rt:
        return 1
    last_notified: dict[str, float] = {}
    cached_settings: dict | None = None
    cached_settings_sig: tuple[int, int] | None = None
    cached_vault: dict | None = None
    cached_vault_sig: tuple | None = None
    current_class = ""
    current_title = ""
    current_addr = ""
    last_handled_event: tuple[str, str] = ("", "")
    last_handled_at = 0.0
    backoff = 1.0

    def get_settings_cached() -> dict:
        nonlocal cached_settings, cached_settings_sig
        sig = _stat_sig(settings_path_for(store_path))
        if cached_settings is None or sig != cached_settings_sig:
            cached_settings = load_settings(store_path)
            cached_settings_sig = sig
        return cached_settings

    def get_vault_cached() -> dict:
        nonlocal cached_vault, cached_vault_sig
        s_sig = _stat_sig(store_path)
        sess_sig = _stat_sig(session_file_for(store_path))
        full_sig = (s_sig, sess_sig)
        if cached_vault is None or full_sig != cached_vault_sig:
            cached_vault = open_vault(store_path, refresh_session=False)
            cached_vault_sig = full_sig
        return cached_vault

    while True:
        sig = discover_hyprland_signature()
        sock_path = Path(rt) / "hypr" / sig / ".socket2.sock" if sig else None
        if not sock_path or not sock_path.exists():
            time.sleep(backoff)
            backoff = min(8.0, backoff * 2)
            continue
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.connect(str(sock_path))
                backoff = 1.0
                buf = ""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="ignore")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        event, _, payload = line.partition(">>")
                        if event == "activewindow":
                            cls, _, ttl = payload.partition(",")
                            current_class = cls.strip()
                            current_title = ttl
                        elif event == "activewindowv2":
                            current_addr = _normalize_win_addr(payload)
                            continue
                        elif event == "windowtitlev2":
                            waddr_raw, _, ttl = payload.partition(",")
                            waddr = _normalize_win_addr(waddr_raw)
                            if current_addr and waddr and waddr != current_addr:
                                continue
                            if waddr:
                                current_addr = waddr
                            current_title = ttl
                        else:
                            continue

                        app_low = current_class.lower()
                        if app_low in IGNORED_WATCH_CLASSES:
                            continue
                        if not OTP_WINDOW_TITLE_RE.search(current_title):
                            continue

                        now_mono = time.monotonic()
                        event_key = (current_addr, current_title)
                        if event_key == last_handled_event and (now_mono - last_handled_at) < 0.35:
                            continue
                        last_handled_event = event_key
                        last_handled_at = now_mono

                        settings = get_settings_cached()
                        if not settings.get("promptOnOtpWindow", True):
                            continue

                        # Only query hyprctl when needed (e.g., terminal child cmdline or missing addr/class)
                        if not current_addr or not current_class or app_low in {"foot", "kitty", "alacritty", "com.mitchellh.ghostty", "org.wezfurlong.wezterm"}:
                            ctx = get_active_window_context()
                            if not ctx:
                                continue
                            app_low = str(ctx.get("appClass") or "").lower()
                            if app_low in IGNORED_WATCH_CLASSES:
                                continue
                            if not OTP_WINDOW_TITLE_RE.search(str(ctx.get("title") or "")):
                                continue
                        else:
                            ctx = {
                                "windowAddress": current_addr,
                                "appClass": current_class,
                                "title": current_title,
                                "cmdline": "",
                                "source": "hyprland-event",
                            }

                        # If the browser extension recently handled this tab with its inline prompt, skip desktop notification.
                        if _is_chromium_class(app_low) or _is_gecko_class(app_low):
                            cached = read_runtime_json(browser_context_path())
                            if cached and (time.time() - float(cached.get("updatedAt") or 0)) <= 8.0 and cached.get("hasOtpField"):
                                continue
                        try:
                            vault = get_vault_cached()
                        except AuthError:
                            continue
                        matches: list[dict] = []
                        if not vault["locked"]:
                            matches = match_accounts(vault["accounts"], ctx, for_autofill=True)
                            if not matches or matches[0]["score"] < 35:
                                continue
                        key = f"{ctx.get('windowAddress')}:{matches[0]['id'] if matches else 'locked'}"
                        now = time.time()
                        _prune_last_notified(last_notified, now)
                        if now - last_notified.get(key, 0.0) < 30.0:
                            continue
                        last_notified[key] = now
                        _send_prompt_notification(store_path, ctx, matches, vault["locked"])
        except OSError:
            time.sleep(backoff)
            backoff = min(8.0, backoff * 2)
    return 0


def find_matching_account(accounts: list, query: str) -> dict:
    q = query.strip().casefold()
    if not q:
        raise AuthError("invalid_input")
    exact = [
        acc for acc in accounts
        if acc["issuer"].casefold() == q or acc["label"].casefold() == q
    ]
    if len(exact) == 1:
        return exact[0]
    partial = [
        acc for acc in accounts
        if q in acc["issuer"].casefold() or q in acc["label"].casefold() or q in f"{acc['issuer']} {acc['label']}".casefold()
    ]
    if not partial:
        raise AuthError("not_found")
    if len(partial) > 1:
        raise AuthError("ambiguous_query")
    return partial[0]


def launch_clipboard_clear_daemon(expected_code: str, delay_sec: int = 60) -> None:
    delay = max(1, min(300, int(delay_sec)))
    wl_paste = shutil.which("wl-paste")
    wl_copy = shutil.which("wl-copy")
    if not wl_paste or not wl_copy or not expected_code:
        return
    try:
        rt = ensure_runtime_dir()
        fd, token_path = tempfile.mkstemp(prefix=".clip-", dir=str(rt))
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(expected_code)
    except OSError:
        return
    script = (
        'sleep "$1"; '
        'if [ -f "$2" ]; then '
        'cur=$(wl-paste --no-newline 2>/dev/null || true); '
        'exp=$(cat "$2" 2>/dev/null || true); '
        'rm -f "$2"; '
        'if [ -n "$exp" ] && [ "$cur" = "$exp" ]; then wl-copy --clear 2>/dev/null || true; fi; '
        'fi'
    )
    subprocess.Popen(
        ["sh", "-c", script, "omarchy-clip-clear", str(delay), token_path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def run_clipboard_clear_worker(delay_sec: int) -> int:
    expected = sys.stdin.read()
    if not expected:
        return 0
    time.sleep(max(1, min(300, delay_sec)))
    wl_paste = shutil.which("wl-paste")
    wl_copy = shutil.which("wl-copy")
    if not wl_paste or not wl_copy:
        return 0
    try:
        res = subprocess.run([wl_paste, "--no-newline"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return 0
    if res.returncode == 0 and res.stdout == expected:
        try:
            subprocess.run([wl_copy, "--clear"], capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
    return 0


def read_request() -> dict:
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES or not raw.strip():
        raise AuthError("invalid_input")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AuthError("invalid_input")
    if not isinstance(data, dict):
        raise AuthError("invalid_input")
    return data


def respond(payload: dict, exit_code: int = 0) -> int:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return exit_code


def _extract_cli_passphrase_args(args: list[str]) -> tuple[list[str], str | None, bool]:
    """Parse --allow-env-passphrase, --passphrase-stdin, and --passphrase-file flags."""
    remaining: list[str] = []
    passphrase: str | None = None
    allow_env = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--allow-env-passphrase":
            allow_env = True
            i += 1
        elif arg == "--passphrase-stdin":
            passphrase = sys.stdin.read().rstrip("\r\n")
            i += 1
        elif arg == "--passphrase-file" and i + 1 < len(args):
            p = resolve_local_path(args[i + 1])
            try:
                if p.is_symlink() or not p.is_file():
                    raise AuthError("store_unreadable")
                passphrase = p.read_text(encoding="utf-8").rstrip("\r\n")
            except (OSError, UnicodeDecodeError):
                raise AuthError("store_unreadable")
            i += 2
        else:
            remaining.append(arg)
            i += 1
    return remaining, passphrase, allow_env


def handle_user_cli(argv: list, store_path: Path) -> int | None:
    cmd = argv[1]
    raw_args = argv[2:]
    args, cli_passphrase, allow_env = _extract_cli_passphrase_args(raw_args)
    if cmd == "list":
        as_json = "--json" in args
        accounts = load_accounts(store_path, passphrase=cli_passphrase, allow_env_passphrase=allow_env)
        now = current_time()
        rows = []
        for acc in accounts:
            code, _ = _code_for_account(acc, now, False)
            pub = public_account(acc)
            pub["code"] = code
            rows.append(pub)
        if as_json:
            return respond({"ok": True, "now": now, "accounts": rows})
        for pub in rows:
            pin_mark = "* " if pub["pinned"] else "  "
            name = f"{pub['issuer']}: {pub['label']}" if pub["issuer"] and pub["label"] else (pub["issuer"] or pub["label"])
            sys.stdout.write(f"{pin_mark}{pub['code']}  {name}\n")
        return 0

    if cmd in ("code", "copy", "type"):
        if not args:
            sys.stderr.write(f"usage: authenticator.py {cmd} <query>\n")
            return 2
        query = " ".join(args)
        accounts = load_accounts(store_path, passphrase=cli_passphrase, allow_env_passphrase=allow_env)
        acc = find_matching_account(accounts, query)
        now = current_time()
        code, _ = _code_for_account(acc, now, False)
        if cmd == "code":
            sys.stdout.write(code + "\n")
            return 0
        if cmd == "copy":
            wl_copy = shutil.which("wl-copy")
            if not wl_copy:
                raise AuthError("qr_tool_missing")
            res = subprocess.run([wl_copy, "--sensitive"], input=code, text=True, capture_output=True, timeout=5)
            if res.returncode != 0:
                raise AuthError("internal_error")
            settings = load_settings(store_path)
            launch_clipboard_clear_daemon(code, settings.get("clipboardClearSeconds", 60))
            if acc.get("type", "totp") == "hotp":
                with store_lock(store_path):
                    fresh = load_accounts(store_path, passphrase=cli_passphrase, allow_env_passphrase=allow_env)
                    target = next((a for a in fresh if a["id"] == acc["id"]), None)
                    if target is not None and int(target.get("counter", 0)) < MAX_COUNTER:
                        target["counter"] = int(target.get("counter", 0)) + 1
                        save_accounts(store_path, fresh, allow_env_passphrase=allow_env)
            return 0
        if cmd == "type":
            wtype = shutil.which("wtype")
            if not wtype:
                raise AuthError("auto_type_unavailable")
            res = subprocess.run([wtype, "-"], input=code, text=True, capture_output=True, timeout=5)
            if res.returncode != 0:
                raise AuthError("internal_error")
            if acc.get("type", "totp") == "hotp":
                with store_lock(store_path):
                    fresh = load_accounts(store_path, passphrase=cli_passphrase, allow_env_passphrase=allow_env)
                    target = next((a for a in fresh if a["id"] == acc["id"]), None)
                    if target is not None and int(target.get("counter", 0)) < MAX_COUNTER:
                        target["counter"] = int(target.get("counter", 0)) + 1
                        save_accounts(store_path, fresh, allow_env_passphrase=allow_env)
            return 0

    if cmd == "type-id":
        if not args:
            sys.stderr.write("usage: authenticator.py type-id <id> [window_address]\n")
            return 2
        account_id = args[0]
        win_addr = args[1] if len(args) > 1 else ""
        res = type_account_by_id(account_id, store_path, win_addr)
        _send_notification("Auto-filled", _account_display_name(res))
        return 0

    if cmd == "autofill":
        allow_popup = "--no-popup" not in args
        res = autofill_action(store_path, allow_popup=allow_popup)
        if "--json" in args:
            return respond(res)
        return 0

    if cmd == "watch-windows":
        return watch_windows(store_path)

    if cmd == "watch-session":
        return watch_session(store_path)

    return None


def read_optional_request() -> dict:
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        raise AuthError("invalid_input")
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AuthError("invalid_input")
    if not isinstance(data, dict):
        raise AuthError("invalid_input")
    return data


def dispatch_command(command: str, payload: dict, store_path: Path) -> dict:
    if command == "codes":
        return codes_payload(store_path)
    if command == "session":
        return session_payload(store_path, payload if payload else None)
    if command == "constants":
        return {"ok": True, "limits": limits_info()}
    if command == "context":
        return context_payload(store_path, payload if payload else None)
    if command == "match":
        return match_payload(payload, store_path)
    if command == "code-for-id":
        return code_for_id_payload(payload, store_path)
    if command == "fill-context":
        return fill_context_payload(payload, store_path)
    if command == "install-browser-host":
        return install_browser_host()
    if command == "status":
        meta = store_meta(store_path)
        return {
            "ok": True,
            "status": "locked" if meta["locked"] else "unlocked",
            "vaultMode": meta["mode"],
            "locked": meta["locked"],
            "settings": load_settings(store_path),
            "capabilities": capabilities_info(include_bridge=True),
            "limits": limits_info(),
        }
    if command == "unlock":
        return unlock_vault(payload, store_path)
    if command == "lock":
        return lock_vault(store_path)
    if command == "vault-setup":
        return setup_vault(payload, store_path)
    if command == "settings":
        return {"ok": True, "settings": load_settings(store_path)}
    if command == "set-settings":
        return {"ok": True, "settings": save_settings(store_path, payload)}
    if command == "add":
        return add_account(payload, store_path)
    if command == "import":
        return import_payload(payload, store_path)
    if command == "import-qr":
        return import_qr_payload(payload, store_path)
    if command == "import-backup":
        return import_backup_payload(payload, store_path)
    if command == "remove":
        return remove_account(payload, store_path)
    if command == "update":
        return update_account(payload, store_path)
    if command == "add-hint":
        return add_hint_account(payload, store_path)
    if command == "toggle-pin":
        return toggle_pin_account(payload, store_path)
    if command == "reorder":
        return reorder_account(payload, store_path)
    if command == "advance-hotp":
        return advance_hotp_account(payload, store_path)
    if command == "reveal":
        return reveal_account(payload, store_path)
    if command in ("qr", "qr-png"):
        req = dict(payload)
        if command == "qr-png":
            req.setdefault("format", "png")
            if not req.get("out_path"):
                req.setdefault("save", True)
        return qr_account(req, store_path)
    if command == "export":
        return export_payload(payload, store_path)
    raise AuthError("unknown_command")


def serve_helper_socket(store_path: Path, idle_timeout: float = 300.0) -> int:
    """Long-lived Unix socket helper for zero-spawn UI refreshes."""
    ensure_runtime_dir()
    sock_path = helper_socket_path()
    try:
        if sock_path.exists() and not sock_path.is_symlink():
            sock_path.unlink()
    except OSError:
        return 1

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        server.listen(8)
        server.settimeout(1.0)
        last_activity = time.monotonic()
        while (time.monotonic() - last_activity) < idle_timeout:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            last_activity = time.monotonic()
            with conn:
                try:
                    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    _pid, uid, _gid = struct.unpack("3i", cred)
                    if uid != os.getuid():
                        continue
                except OSError:
                    continue
                conn.settimeout(15.0)
                buf = b""
                while True:
                    try:
                        chunk = conn.recv(65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > MAX_REQUEST_BYTES:
                        break
                    while b"\n" in buf:
                        line_b, buf = buf.split(b"\n", 1)
                        last_activity = time.monotonic()
                        line = line_b.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        req_id = None
                        try:
                            msg = json.loads(line)
                            if not isinstance(msg, dict):
                                raise AuthError("invalid_input")
                            req_id = msg.get("requestId")
                            cmd = str(msg.get("command") or "")
                            payload = msg.get("payload")
                            if payload is None:
                                payload = {}
                            if not isinstance(payload, dict):
                                raise AuthError("invalid_input")
                            res = dispatch_command(cmd, payload, store_path)
                        except AuthError as exc:
                            res = error_payload(exc)
                        except (ValueError, TypeError):
                            res = error_payload(AuthError("invalid_input"))
                        except Exception as exc:
                            res = error_payload(AuthError("internal_error", type(exc).__name__))
                        if req_id is not None:
                            res["requestId"] = req_id
                        try:
                            conn.sendall((json.dumps(res, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                        except OSError:
                            break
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
    return 0


def main(argv: list) -> int:
    if len(argv) < 2:
        sys.stderr.write(
            "usage: authenticator.py <codes|session|constants|add|import|import-qr|remove|update|add-hint|toggle-pin|reorder|advance-hotp|reveal|qr|qr-png|export|import-backup|status|unlock|lock|vault-setup|settings|set-settings|context|match|code-for-id|fill-context|install-browser-host|serve|list|code|copy|type|type-id|autofill|watch-windows|watch-session>\n"
        )
        return 2
    command = argv[1]
    if command == "_clipboard-clear":
        delay = int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else 60
        return run_clipboard_clear_worker(delay)

    store_path = default_store_path()
    try:
        if command in ("list", "code", "copy", "type", "type-id", "autofill", "watch-windows", "watch-session"):
            try:
                rc = handle_user_cli(argv, store_path)
                if rc is not None:
                    return rc
            except AuthError as exc:
                sys.stderr.write(error_payload(exc)["error"]["message"] + "\n")
                return 1

        if command == "serve":
            return serve_helper_socket(store_path)

        if command == "qr-png" and len(argv) > 2:
            req: dict = {"format": "png"}
            i = 2
            while i < len(argv):
                if argv[i] == "--id" and i + 1 < len(argv):
                    req["id"] = argv[i + 1]
                    i += 2
                elif argv[i] == "--out" and i + 1 < len(argv):
                    req["out_path"] = argv[i + 1]
                    i += 2
                else:
                    i += 1
            return respond(qr_account(req, store_path))

        if command == "export" and len(argv) > 2:
            req = {"format": "uri"}
            allow_env = False
            i = 2
            while i < len(argv):
                if argv[i] == "--format" and i + 1 < len(argv):
                    req["format"] = argv[i + 1]
                    i += 2
                elif argv[i] == "--passphrase" and i + 1 < len(argv):
                    sys.stderr.write("Warning: --passphrase exposes the passphrase in process arguments; use --passphrase-stdin or --passphrase-file.\n")
                    req["passphrase"] = argv[i + 1]
                    i += 2
                elif argv[i] == "--passphrase-stdin":
                    req["passphrase"] = sys.stdin.read().rstrip("\r\n")
                    i += 1
                elif argv[i] == "--passphrase-file" and i + 1 < len(argv):
                    p = resolve_local_path(argv[i + 1])
                    if p.is_symlink() or not p.is_file():
                        raise AuthError("store_unreadable")
                    req["passphrase"] = p.read_text(encoding="utf-8").rstrip("\r\n")
                    i += 2
                elif argv[i] == "--allow-env-passphrase":
                    allow_env = True
                    i += 1
                elif argv[i] == "--out" and i + 1 < len(argv):
                    req["out_path"] = argv[i + 1]
                    i += 2
                else:
                    i += 1
            res = export_payload(req, store_path, allow_env_passphrase=allow_env)
            if res["format"] == "uri" and not req.get("out_path"):
                sys.stdout.write(res["text"])
                return 0
            return respond(res)

        if command in ("codes", "session", "constants", "status", "lock", "install-browser-host"):
            payload = read_optional_request() if command == "session" else {}
            return respond(dispatch_command(command, payload, store_path))
        if command == "context":
            return respond(dispatch_command(command, read_optional_request(), store_path))
        if command in (
            "match", "code-for-id", "fill-context", "unlock", "vault-setup",
            "settings", "set-settings", "add", "import", "import-qr", "import-backup",
            "remove", "update", "add-hint", "toggle-pin", "reorder", "advance-hotp",
            "reveal", "qr", "qr-png", "export",
        ):
            payload = read_optional_request() if command == "settings" else read_request()
            return respond(dispatch_command(command, payload, store_path))
        raise AuthError("unknown_command")
    except AuthError as exc:
        return respond(error_payload(exc), 0)
    except Exception as exc:  # Never leak a traceback or request data to stdout.
        return respond(error_payload(AuthError("internal_error", type(exc).__name__)), 1)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
