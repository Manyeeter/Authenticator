#!/usr/bin/env python3
"""Tests for the authenticator helper, with no shell or desktop needed."""

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import authenticator as auth  # noqa: E402


def b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def pb_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def pb_bytes(field: int, data: bytes) -> bytes:
    return pb_varint((field << 3) | 2) + pb_varint(len(data)) + data


def pb_number(field: int, value: int) -> bytes:
    return pb_varint((field << 3) | 0) + pb_varint(value)


def otp_param(secret: bytes, name: str, issuer: str = "", algorithm: int = 1, digits: int = 1, kind: int = 2) -> bytes:
    parts = [pb_bytes(1, secret)]
    if name is not None:
        parts.append(pb_bytes(2, name.encode("utf-8")))
    if issuer:
        parts.append(pb_bytes(3, issuer.encode("utf-8")))
    parts.append(pb_number(4, algorithm))
    parts.append(pb_number(5, digits))
    parts.append(pb_number(6, kind))
    return b"".join(parts)


def migration_uri(params: list, batch_size: int = 1, batch_index: int = 0, batch_id: int = 12345) -> str:
    payload = b"".join(pb_bytes(1, item) for item in params)
    payload += pb_number(2, 1) + pb_number(3, batch_size) + pb_number(4, batch_index) + pb_number(5, batch_id)
    data = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    return "otpauth-migration://offline?data=" + quote(data, safe="")


class TotpTests(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        secret = b32(b"12345678901234567890")
        vectors = [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ]
        for timestamp, expected in vectors:
            with self.subTest(timestamp=timestamp):
                self.assertEqual(auth.totp_code(secret, timestamp, 8, 30, "SHA1"), expected)

    def test_rfc6238_sha256_vectors(self):
        secret = b32(b"12345678901234567890123456789012")
        vectors = [
            (59, "46119246"),
            (1111111109, "68084774"),
            (1111111111, "67062674"),
            (1234567890, "91819424"),
            (2000000000, "90698825"),
            (20000000000, "77737706"),
        ]
        for timestamp, expected in vectors:
            with self.subTest(timestamp=timestamp):
                self.assertEqual(auth.totp_code(secret, timestamp, 8, 30, "SHA256"), expected)

    def test_rfc6238_sha512_vectors(self):
        secret = b32(b"1234567890123456789012345678901234567890123456789012345678901234")
        vectors = [
            (59, "90693936"),
            (1111111109, "25091201"),
            (1111111111, "99943326"),
            (1234567890, "93441116"),
            (2000000000, "38618901"),
            (20000000000, "47863826"),
        ]
        for timestamp, expected in vectors:
            with self.subTest(timestamp=timestamp):
                self.assertEqual(auth.totp_code(secret, timestamp, 8, 30, "SHA512"), expected)

    def test_six_digit_default(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(auth.totp_code(secret, 59), "287082")
        self.assertEqual(auth.totp_code(secret, 1111111109), "081804")

    def test_custom_period_and_leading_zero(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(auth.totp_code(secret, 60, 6, 60), auth.totp_code(secret, 119, 6, 60))
        self.assertNotEqual(auth.totp_code(secret, 119, 6, 60), auth.totp_code(secret, 120, 6, 60))
        self.assertEqual(auth.totp_code(secret, 1111111109), "081804")
        self.assertEqual(len(auth.totp_code(secret, 1111111111)), 6)

    def test_invalid_timestamp_and_options(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        with self.assertRaises(auth.AuthError) as ctx:
            auth.totp_code(secret, -1)
        self.assertEqual(ctx.exception.code, "invalid_input")
        for kwargs in ({"digits": 7}, {"period": 0}, {"period": 301}, {"algorithm": "MD5"}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(auth.AuthError):
                    auth.totp_code(secret, 59, **kwargs)


class SecretTests(unittest.TestCase):
    def test_normalizes_case_spaces_dashes_and_padding(self):
        self.assertEqual(auth.normalize_secret("jbsw y3dp-ehpk3pxp===="), "JBSWY3DPEHPK3PXP")

    def test_rejects_bad_secrets(self):
        for bad in ("", "   ", "ABC1", "ABC", "A", None, "!!!!", "AB=CD"):
            with self.subTest(bad=bad):
                with self.assertRaises(auth.AuthError):
                    auth.normalize_secret(bad)

    def test_rejects_too_long_secret(self):
        with self.assertRaises(auth.AuthError) as ctx:
            auth.normalize_secret("A" * 513)
        self.assertEqual(ctx.exception.code, "invalid_secret")


class OtpauthTests(unittest.TestCase):
    def test_full_uri(self):
        account = auth.parse_otpauth(
            "otpauth://totp/GitHub:me%40example.com?secret=jbswy3dpehpk3pxp"
            "&issuer=GitHub&algorithm=SHA256&digits=8&period=60"
        )
        self.assertEqual(account["issuer"], "GitHub")
        self.assertEqual(account["label"], "me@example.com")
        self.assertEqual(account["secret"], "JBSWY3DPEHPK3PXP")
        self.assertEqual(account["algorithm"], "SHA256")
        self.assertEqual(account["digits"], 8)
        self.assertEqual(account["period"], 60)

    def test_label_issuer_is_used_without_query_issuer(self):
        account = auth.parse_otpauth(
            "otpauth://totp/ACME%20Co:alice%40example.com?secret=JBSWY3DPEHPK3PXP"
        )
        self.assertEqual(account["issuer"], "ACME Co")
        self.assertEqual(account["label"], "alice@example.com")
        self.assertEqual(account["algorithm"], "SHA1")
        self.assertEqual(account["digits"], 6)
        self.assertEqual(account["period"], 30)

    def test_account_only_uri(self):
        account = auth.parse_otpauth("otpauth://totp/account?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual(account["issuer"], "")
        self.assertEqual(account["label"], "account")

    def test_secret_with_encoded_spaces_and_lowercase(self):
        account = auth.parse_otpauth(
            "otpauth://totp/Example?secret=jbsw%20y3dp%2Dehpk3pxp"
        )
        self.assertEqual(account["secret"], "JBSWY3DPEHPK3PXP")

    def test_bad_uris(self):
        cases = {
            "https://example.com": "invalid_uri",
            "otpauth://steam/account?secret=JBSWY3DPEHPK3PXP": "unsupported_type",
            "otpauth://totp/account": "missing_secret",
            "otpauth://totp/account?secret=ABC1": "invalid_secret",
            "otpauth://totp/account?secret=JBSWY3DPEHPK3PXP&digits=7": "invalid_digits",
            "otpauth://totp/account?secret=JBSWY3DPEHPK3PXP&period=0": "invalid_period",
            "otpauth://totp/account?secret=JBSWY3DPEHPK3PXP&algorithm=MD5": "invalid_algorithm",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP": "missing_name",
        }
        for uri, code in cases.items():
            with self.subTest(uri=uri):
                with self.assertRaises(auth.AuthError) as ctx:
                    auth.parse_otpauth(uri)
                self.assertEqual(ctx.exception.code, code)

    def test_hotp_uri_parsing(self):
        acc = auth.parse_otpauth("otpauth://hotp/Legacy:me%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7")
        self.assertEqual(acc["type"], "hotp")
        self.assertEqual(acc["counter"], 7)
        self.assertEqual(acc["issuer"], "Legacy")
        self.assertEqual(acc["label"], "me@example.com")

    def test_manual_name_splits_issuer(self):
        account = auth.parse_manual({"label": "GitHub: me@example.com", "secret": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(account["issuer"], "GitHub")
        self.assertEqual(account["label"], "me@example.com")

    def test_manual_rejects_missing_fields(self):
        with self.assertRaises(auth.AuthError) as ctx:
            auth.parse_manual({"secret": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(ctx.exception.code, "missing_name")
        with self.assertRaises(auth.AuthError) as ctx:
            auth.parse_manual({"label": "GitHub", "secret": ""})
        self.assertEqual(ctx.exception.code, "missing_secret")
        with self.assertRaises(auth.AuthError) as ctx:
            auth.parse_manual({"label": "GitHub", "secret": "JBSWY3DPEHPK3PXP", "digits": True})
        self.assertEqual(ctx.exception.code, "invalid_digits")


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-test-")
        self.store = Path(self.temp.name) / "accounts.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_add_codes_remove_and_no_secret_leak(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        added = auth.add_account(
            {"label": "GitHub: me@example.com", "secret": secret.lower()},
            self.store,
        )
        self.assertTrue(added["ok"])
        self.assertNotIn("secret", added["account"])
        self.assertRegex(added["account"]["id"], r"^[0-9a-f]{16}$")
        self.assertNotIn(secret, json.dumps(added))
        saved = json.loads(self.store.read_text())
        self.assertEqual(saved["version"], 1)
        self.assertEqual(saved["accounts"][0]["secret"], secret)

        codes = auth.codes_payload(self.store, 59)
        self.assertTrue(codes["ok"])
        self.assertEqual(codes["accounts"][0]["code"], "287082")
        self.assertNotIn("secret", codes["accounts"][0])
        self.assertNotIn(secret, json.dumps(codes))

        removed = auth.remove_account({"id": added["id"]}, self.store)
        self.assertTrue(removed["ok"])
        self.assertEqual(auth.codes_payload(self.store, 59)["accounts"], [])

    def test_duplicate_is_rejected(self):
        auth.add_account({"label": "GitHub: me@example.com", "secret": "JBSWY3DPEHPK3PXP"}, self.store)
        with self.assertRaises(auth.AuthError) as ctx:
            auth.add_account({"label": "github: ME@example.com", "secret": "jbswy3dpehpk3pxp"}, self.store)
        self.assertEqual(ctx.exception.code, "already_exists")

    def test_remove_missing_account(self):
        with self.assertRaises(auth.AuthError) as ctx:
            auth.remove_account({"id": "0123456789abcdef"}, self.store)
        self.assertEqual(ctx.exception.code, "not_found")
        with self.assertRaises(auth.AuthError) as ctx:
            auth.remove_account({"id": "../accounts"}, self.store)
        self.assertEqual(ctx.exception.code, "not_found")

    def test_private_modes(self):
        with tempfile.TemporaryDirectory(prefix="auth-home-") as home:
            data_home = Path(home) / "data"
            with mock.patch.dict(
                os.environ,
                {"XDG_DATA_HOME": str(data_home), "OMARCHY_AUTHENTICATOR_STORE": ""},
                clear=False,
            ):
                store = auth.default_store_path()
                auth.add_account({"label": "GitHub", "secret": "JBSWY3DPEHPK3PXP"}, store)
                self.assertEqual(stat.S_IMODE(store.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o600)
                self.assertEqual([p.name for p in store.parent.iterdir()], ["accounts.json"])

    def test_corrupt_store_is_not_overwritten(self):
        original = "{not json"
        self.store.write_text(original)
        with self.assertRaises(auth.AuthError) as ctx:
            auth.codes_payload(self.store, 59)
        self.assertEqual(ctx.exception.code, "store_corrupt")
        with self.assertRaises(auth.AuthError) as ctx:
            auth.add_account({"label": "GitHub", "secret": "JBSWY3DPEHPK3PXP"}, self.store)
        self.assertEqual(ctx.exception.code, "store_corrupt")
        self.assertEqual(self.store.read_text(), original)

    def test_symlink_store_is_rejected(self):
        target = Path(self.temp.name) / "target.json"
        target.write_text(json.dumps({"version": 1, "accounts": []}))
        self.store.symlink_to(target)
        with self.assertRaises(auth.AuthError) as ctx:
            auth.codes_payload(self.store, 59)
        self.assertEqual(ctx.exception.code, "store_invalid")

    def test_account_limit(self):
        accounts = []
        for index in range(auth.MAX_ACCOUNTS):
            accounts.append(
                {
                    "id": f"{index:016x}",
                    "issuer": "",
                    "label": f"account-{index}",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30,
                }
            )
        self.store.write_text(json.dumps({"version": 1, "accounts": accounts}))
        with self.assertRaises(auth.AuthError) as ctx:
            auth.add_account({"label": "one more", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        self.assertEqual(ctx.exception.code, "too_many_accounts")

    def test_markup_label_is_kept_literal_for_plain_text_rendering(self):
        label = '<img src="https://example.invalid/tracker">'
        added = auth.add_account({"label": label, "secret": "JBSWY3DPEHPK3PXP"}, self.store)
        self.assertEqual(added["account"]["label"], label)
        codes = auth.codes_payload(self.store, 59)
        self.assertEqual(codes["accounts"][0]["label"], label)


class MigrationTests(unittest.TestCase):
    def test_decodes_google_export_payload(self):
        uri = migration_uri(
            [
                otp_param(auth.decode_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), "me@example.com", "GitHub"),
                otp_param(
                    auth.decode_secret("JBSWY3DPEHPK3PXP"),
                    "GitHub: ops@example.com",
                    "GitHub",
                    algorithm=2,
                    digits=2,
                ),
            ],
            batch_size=2,
            batch_index=0,
        )
        items, batch = auth.decode_migration_uri(uri)
        self.assertEqual(len(items), 2)
        self.assertEqual(batch, {"index": 0, "size": 2})
        self.assertEqual(items[0]["issuer"], "GitHub")
        self.assertEqual(items[0]["label"], "me@example.com")
        self.assertEqual(items[0]["secret"], "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        self.assertEqual(items[0]["algorithm"], "SHA1")
        self.assertEqual(items[0]["digits"], 6)
        self.assertEqual(items[1]["issuer"], "GitHub")
        self.assertEqual(items[1]["label"], "ops@example.com")
        self.assertEqual(items[1]["algorithm"], "SHA256")
        self.assertEqual(items[1]["digits"], 8)

    def test_unpadded_and_percent_encoded_data_is_accepted(self):
        uri = migration_uri([otp_param(auth.decode_secret("JBSWY3DPEHPK3PXP"), "alice", "ACME")])
        self.assertNotIn("=", uri.split("data=", 1)[1])
        items, batch = auth.decode_migration_uri(uri)
        self.assertEqual(len(items), 1)
        self.assertEqual(batch, {"index": 0, "size": 1})

    def test_hotp_and_unknown_type_entries_in_migration(self):
        hotp_with_counter = otp_param(auth.decode_secret("JBSWY3DPEHPK3PXP"), "counter", "Legacy", kind=1) + pb_number(7, 42)
        uri = migration_uri(
            [
                hotp_with_counter,
                otp_param(auth.decode_secret("JBSWY3DPEHPK3PXP"), "unknown", "Future", kind=99),
                otp_param(auth.decode_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), "timer", "Modern"),
            ]
        )
        items, _ = auth.decode_migration_uri(uri)
        self.assertEqual(items[0]["type"], "hotp")
        self.assertEqual(items[0]["counter"], 42)
        self.assertEqual(items[0]["issuer"], "Legacy")
        self.assertIsInstance(items[1], auth.AuthError)
        self.assertEqual(items[1].code, "unsupported_type")
        self.assertEqual(items[2]["issuer"], "Modern")

    def test_bad_migration_links_are_rejected(self):
        for bad in (
            "https://example.com",
            "otpauth-migration://online?data=abc",
            "otpauth-migration://offline?data=***",
            "otpauth-migration://offline?data=",
            "otpauth-migration://offline?data=" + base64.urlsafe_b64encode(b"\xff").decode().rstrip("="),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(auth.AuthError) as ctx:
                    auth.decode_migration_uri(bad)
                self.assertEqual(ctx.exception.code, "invalid_uri")


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-import-")
        self.store = Path(self.temp.name) / "accounts.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_bulk_import_mixed_lines(self):
        secret_one = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        secret_two = "JBSWY3DPEHPK3PXP"
        text = "\n".join(
            [
                "# comment",
                "otpauth://totp/Bulk%20One:alice%40example.com?secret=" + secret_one,
                "Bulk Two: bob@example.com | " + secret_two,
                "otpauth://totp/Bulk%20One:alice%40example.com?secret=" + secret_one,
                "Broken | not-base32",
                "",
            ]
        )
        result = auth.import_payload({"text": text}, self.store)
        self.assertTrue(result["ok"])
        self.assertEqual(result["added"], 2)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["errors"][0]["code"], "invalid_secret")
        self.assertNotIn(secret_one, json.dumps(result))
        self.assertNotIn(secret_two, json.dumps(result))
        accounts = auth.load_accounts(self.store)
        self.assertEqual([account["issuer"] for account in accounts], ["Bulk One", "Bulk Two"])
        self.assertEqual(accounts[1]["label"], "bob@example.com")

    def test_google_export_import_and_batch_hint(self):
        uri = migration_uri(
            [
                otp_param(auth.decode_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), "alice", "ACME"),
                otp_param(auth.decode_secret("JBSWY3DPEHPK3PXP"), "bob", "ACME"),
            ],
            batch_size=2,
            batch_index=0,
        )
        result = auth.import_payload({"text": uri}, self.store)
        self.assertEqual(result["added"], 2)
        self.assertEqual(result["batchIndex"], 0)
        self.assertEqual(result["batchSize"], 2)
        codes = auth.codes_payload(self.store, 59)
        self.assertEqual(codes["accounts"][0]["code"], "287082")
        self.assertEqual(len(codes["accounts"]), 2)

    def test_import_rejects_too_many_without_saving(self):
        existing = []
        for index in range(auth.MAX_ACCOUNTS - 1):
            existing.append(
                {
                    "id": f"{index:016x}",
                    "issuer": "Existing",
                    "label": f"user-{index}",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30,
                }
            )
        self.store.write_text(json.dumps({"version": 1, "accounts": existing}))
        before = self.store.read_text()
        text = "New One | GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\nNew Two | GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        with self.assertRaises(auth.AuthError) as ctx:
            auth.import_payload({"text": text}, self.store)
        self.assertEqual(ctx.exception.code, "too_many_accounts")
        self.assertEqual(self.store.read_text(), before)

    def test_empty_and_malformed_import_lines(self):
        with self.assertRaises(auth.AuthError) as ctx:
            auth.import_payload({"text": "  \n# only a comment\n"}, self.store)
        self.assertEqual(ctx.exception.code, "empty_import")
        result = auth.import_payload({"text": "not a link\nNo separator here\n"}, self.store)
        self.assertEqual(result["added"], 0)
        self.assertEqual(result["failed"], 2)
        self.assertEqual(result["errors"][0]["code"], "invalid_line")
        self.assertFalse(self.store.exists())

    def test_markup_and_secret_are_not_returned(self):
        result = auth.import_payload(
            {"text": '<img src="https://example.invalid/tracker"> | JBSWY3DPEHPK3PXP'},
            self.store,
        )
        self.assertEqual(result["added"], 1)
        self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(result))
        accounts = auth.load_accounts(self.store)
        self.assertEqual(accounts[0]["label"], '<img src="https://example.invalid/tracker">')


class QrTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-qr-")
        self.dir = Path(self.temp.name)
        self.store = self.dir / "accounts.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_scans_google_export_fixture(self):
        fixture = ROOT / "tests/fixtures/google-export.png"
        if not fixture.is_file() or shutil.which("zbarimg") is None:
            self.skipTest("QR fixture or zbarimg is not available")
        text = auth.scan_qr_image(fixture)
        self.assertTrue(text.startswith("otpauth-migration://offline?data="))
        result = auth.import_payload({"text": text}, self.store)
        self.assertEqual(result["added"], 2)
        self.assertEqual(result["batchSize"], 2)

    def test_scans_plain_otpauth_qr_image(self):
        if shutil.which("qrencode") is None or shutil.which("zbarimg") is None:
            self.skipTest("qrencode or zbarimg is not available")
        image = self.dir / "single.png"
        subprocess.run(
            ["qrencode", "-o", str(image), "otpauth://totp/QR:me?secret=JBSWY3DPEHPK3PXP"],
            check=True,
            timeout=10,
        )
        text = auth.scan_qr_image(image)
        self.assertEqual(text, "otpauth://totp/QR:me?secret=JBSWY3DPEHPK3PXP")

    def test_non_authenticator_and_missing_qr_images(self):
        if shutil.which("qrencode") is None or shutil.which("zbarimg") is None:
            self.skipTest("qrencode or zbarimg is not available")
        image = self.dir / "plain.png"
        subprocess.run(["qrencode", "-o", str(image), "hello world"], check=True, timeout=10)
        with self.assertRaises(auth.AuthError) as ctx:
            auth.scan_qr_image(image)
        self.assertEqual(ctx.exception.code, "qr_invalid")

        blank = self.dir / "blank.png"
        if shutil.which("convert") is not None:
            subprocess.run(["convert", "-size", "64x64", "xc:white", str(blank)], check=True, timeout=10)
            with self.assertRaises(auth.AuthError) as ctx:
                auth.scan_qr_image(blank)
            self.assertEqual(ctx.exception.code, "qr_not_found")


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-cli-")
        self.store = Path(self.temp.name) / "accounts.json"
        self.runtime = Path(self.temp.name) / "runtime"
        self.env = dict(
            os.environ,
            OMARCHY_AUTHENTICATOR_STORE=str(self.store),
            OMARCHY_AUTHENTICATOR_NOW="59",
            OMARCHY_AUTHENTICATOR_RUNTIME=str(self.runtime),
        )

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, command, payload=None):
        result = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), command],
            input="" if payload is None else json.dumps(payload),
            capture_output=True,
            text=True,
            env=self.env,
            timeout=10,
        )
        return result, json.loads(result.stdout)

    def test_cli_round_trip(self):
        result, initial = self.run_cli("codes")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(initial["ok"])
        self.assertEqual(initial["now"], 59.0)
        self.assertEqual(initial["accounts"], [])
        self.assertEqual(initial["status"], "unlocked")

        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        result, added = self.run_cli(
            "add",
            {"uri": "otpauth://totp/GitHub:me%40example.com?secret=" + secret},
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(added["ok"])
        self.assertNotIn("secret", json.dumps(added))

        result, codes = self.run_cli("codes")
        self.assertEqual(codes["accounts"][0]["code"], "287082")
        self.assertEqual(codes["accounts"][0]["issuer"], "GitHub")
        self.assertNotIn(secret, result.stdout)

        duplicate, payload = self.run_cli(
            "add",
            {"label": "GitHub: me@example.com", "secret": secret},
        )
        self.assertEqual(duplicate.returncode, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "already_exists")

        result, removed = self.run_cli("remove", {"id": added["id"]})
        self.assertTrue(removed["ok"])
        _, codes = self.run_cli("codes")
        self.assertEqual(codes["accounts"], [])

    def test_cli_invalid_input_and_errors_exit_zero(self):
        result, payload = self.run_cli("add", {"label": "GitHub", "secret": "not base32"})
        self.assertEqual(result.returncode, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "invalid_secret")

        result = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "add"],
            input="{broken",
            capture_output=True,
            text=True,
            env=self.env,
            timeout=10,
        )
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "invalid_input")

        self.store.write_text("{broken")
        result, payload = self.run_cli("codes")
        self.assertEqual(result.returncode, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "store_corrupt")

    def test_cli_bulk_import(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        text = "One: alice | " + secret + "\nTwo: bob | JBSWY3DPEHPK3PXP\nBad line"
        result, payload = self.run_cli("import", {"text": text})
        self.assertEqual(result.returncode, 0)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["added"], 2)
        self.assertEqual(payload["failed"], 1)
        self.assertEqual(payload["errors"][0]["code"], "invalid_line")
        self.assertNotIn(secret, result.stdout)
        _, codes = self.run_cli("codes")
        self.assertEqual(len(codes["accounts"]), 2)

    def test_cli_clipboard_qr_import(self):
        fixture = ROOT / "tests/fixtures/google-export.png"
        if not fixture.is_file() or shutil.which("zbarimg") is None:
            self.skipTest("QR fixture or zbarimg is not available")
        stub_bin = Path(self.temp.name) / "bin"
        stub_bin.mkdir()
        wl_paste = stub_bin / "wl-paste"
        wl_paste.write_text(
            "#!/bin/bash\n"
            "if [[ \" $* \" == *\" --list-types \"* ]]; then\n"
            "  if [[ \"$AUTH_QR_HAS_IMAGE\" == \"1\" ]]; then printf 'image/png\\n'; else printf 'text/plain\\n'; fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \" $* \" == *\" --type image/png \"* ]]; then cat \"$AUTH_QR_FIXTURE\"; exit 0; fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        wl_paste.chmod(0o755)
        self.env["PATH"] = str(stub_bin) + os.pathsep + self.env.get("PATH", "")
        self.env["AUTH_QR_FIXTURE"] = str(fixture)
        self.env["AUTH_QR_HAS_IMAGE"] = "0"
        result, payload = self.run_cli("import-qr", {"source": "clipboard"})
        self.assertEqual(result.returncode, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "no_clipboard_image")

        self.env["AUTH_QR_HAS_IMAGE"] = "1"
        result, payload = self.run_cli("import-qr", {"source": "clipboard"})
        self.assertEqual(result.returncode, 0)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["added"], 2)
        self.assertEqual(payload["batchSize"], 2)
        _, codes = self.run_cli("codes")
        self.assertEqual(len(codes["accounts"]), 2)

    def test_cli_missing_command_exits_two(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py")],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)


class EncryptionAndManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-v2-")
        self.store = Path(self.temp.name) / "accounts.json"
        self.env = dict(
            os.environ,
            OMARCHY_AUTHENTICATOR_STORE=str(self.store),
            OMARCHY_AUTHENTICATOR_NOW="59",
        )

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, command: str, payload=None, extra_args=None):
        cmd = [sys.executable, str(ROOT / "authenticator.py"), command]
        if extra_args:
            cmd.extend(extra_args)
        result = subprocess.run(
            cmd,
            input="" if payload is None else json.dumps(payload),
            capture_output=True,
            text=True,
            env=self.env,
            timeout=15,
        )
        return result, json.loads(result.stdout) if result.stdout.strip().startswith("{") else result.stdout

    def test_v1_to_v2_encryption_lock_unlock_and_tamper(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        _, added = self.run_cli("add", {"label": "GitHub: alice@example.com", "secret": secret})
        self.assertTrue(added["ok"])

        # Migrate v1 -> v2 passphrase
        _, setup_res = self.run_cli("vault-setup", {"mode": "passphrase", "passphrase": "correct-horse-battery"})
        self.assertTrue(setup_res["ok"])
        self.assertEqual(setup_res["vaultMode"], "passphrase")
        self.assertTrue(self.store.with_name("accounts.json.v1.bak").is_file())
        raw_disk = self.store.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw_disk)
        self.assertEqual(json.loads(raw_disk)["version"], 2)

        # Lock -> codes returns status locked without secrets
        _, locked = self.run_cli("lock", {})
        self.assertEqual(locked["status"], "locked")
        _, locked_codes = self.run_cli("codes")
        self.assertEqual(locked_codes["status"], "locked")
        self.assertTrue(locked_codes["locked"])
        self.assertEqual(locked_codes["accounts"], [])

        # Wrong passphrase rejected
        _, bad_unlock = self.run_cli("unlock", {"passphrase": "wrong-passphrase"})
        self.assertFalse(bad_unlock["ok"])
        self.assertEqual(bad_unlock["error"]["code"], "wrong_passphrase")

        # Correct unlock restores access
        _, good_unlock = self.run_cli("unlock", {"passphrase": "correct-horse-battery"})
        self.assertTrue(good_unlock["ok"])
        _, codes = self.run_cli("codes")
        self.assertEqual(codes["accounts"][0]["code"], "287082")
        # Verify next_code at T + period (59 + 30 = 89 -> counter=2 -> RFC 6238 SHA1)
        expected_next = auth.totp_code(secret, 59 + 30, 6, 30, "SHA1")
        self.assertEqual(codes["accounts"][0]["next_code"], expected_next)

        # Tamper detection (flip a byte in ciphertext)
        self.run_cli("lock", {})
        env_data = json.loads(self.store.read_text(encoding="utf-8"))
        ct_bytes = bytearray(base64.b64decode(env_data["ciphertext"]))
        ct_bytes[0] ^= 0xFF
        env_data["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
        self.store.write_text(json.dumps(env_data), encoding="utf-8")
        _, tamper_unlock = self.run_cli("unlock", {"passphrase": "correct-horse-battery"})
        self.assertFalse(tamper_unlock["ok"])
        self.assertEqual(tamper_unlock["error"]["code"], "wrong_passphrase")

    def test_edit_pin_reorder_reveal_and_export_round_trip(self):
        s1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        s2 = "JBSWY3DPEHPK3PXP"
        _, a1 = self.run_cli("add", {"label": "GitHub: alice@example.com", "secret": s1})
        _, a2 = self.run_cli("add", {"uri": f"otpauth://totp/Cloudflare:ops@example.com?secret={s2}&algorithm=SHA256&digits=8&period=60"})

        # Edit metadata without changing id or secret
        _, upd = self.run_cli("update", {"id": a1["id"], "issuer": "GitHub Work", "label": "alice@corp.com"})
        self.assertTrue(upd["ok"])
        self.assertEqual(upd["account"]["issuer"], "GitHub Work")

        # Pin second account so it sorts above first
        _, pin = self.run_cli("toggle-pin", {"id": a2["id"]})
        self.assertTrue(pin["pinned"])
        _, codes = self.run_cli("codes")
        self.assertEqual([c["id"] for c in codes["accounts"]], [a2["id"], a1["id"]])

        # Reveal URI
        _, rev = self.run_cli("reveal", {"id": a1["id"]})
        self.assertIn(s1, rev["uri"])

        # Per-account QR verified with zbarimg
        if shutil.which("zbarimg"):
            _, qr = self.run_cli("qr", {"id": a2["id"]})
            self.assertTrue(qr["ok"])
            png = auth.render_qr_png(qr["rows"])
            qr_file = Path(self.temp.name) / "account.png"
            qr_file.write_bytes(png)
            decoded = subprocess.check_output(["zbarimg", "-q", "--raw", str(qr_file)], text=True).strip()
            self.assertIn("Cloudflare", decoded)
            self.assertIn(s2, decoded)

        # Export URIs & round-trip into fresh store
        _, exp = self.run_cli("export", {"format": "uri"})
        self.assertTrue(exp["ok"])
        self.assertEqual(exp["count"], 2)

        fresh_store = Path(self.temp.name) / "fresh.json"
        fresh_env = dict(self.env, OMARCHY_AUTHENTICATOR_STORE=str(fresh_store))
        imp = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "import"],
            input=json.dumps({"text": exp["text"]}),
            capture_output=True,
            text=True,
            env=fresh_env,
            timeout=10,
        )
        self.assertEqual(json.loads(imp.stdout)["added"], 2)

        # Encrypted backup export & restore into fresh2
        enc_path = Path(self.temp.name) / "backup.json.enc"
        _, enc_exp = self.run_cli("export", {"format": "encrypted", "passphrase": "backup-pass", "out_path": str(enc_path)})
        self.assertTrue(enc_exp["ok"])
        self.assertTrue(enc_path.is_file())
        self.assertNotIn(s1, enc_path.read_text(encoding="utf-8"))

        fresh2 = Path(self.temp.name) / "fresh2.json"
        fresh2_env = dict(self.env, OMARCHY_AUTHENTICATOR_STORE=str(fresh2))
        restored = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "import-backup"],
            input=json.dumps({"path": str(enc_path), "passphrase": "backup-pass"}),
            capture_output=True,
            text=True,
            env=fresh2_env,
            timeout=10,
        )
        self.assertEqual(json.loads(restored.stdout)["added"], 2)

    def test_screen_qr_cancel_and_user_cli_commands(self):
        s1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.run_cli("add", {"label": "GitHub: alice@example.com", "secret": s1})

        # User CLI: list & code
        lst = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "list"],
            capture_output=True, text=True, env=self.env, timeout=10,
        )
        self.assertEqual(lst.returncode, 0)
        self.assertIn("287082", lst.stdout)

        code_res = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "code", "github"],
            capture_output=True, text=True, env=self.env, timeout=10,
        )
        self.assertEqual(code_res.returncode, 0)
        self.assertEqual(code_res.stdout.strip(), "287082")

        missing_res = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "code", "nonexistent"],
            capture_output=True, text=True, env=self.env, timeout=10,
        )
        self.assertNotEqual(missing_res.returncode, 0)

        # Mock slurp cancel for screen QR
        if shutil.which("grim") and shutil.which("zbarimg"):
            stub_bin = Path(self.temp.name) / "bin"
            stub_bin.mkdir()
            slurp = stub_bin / "slurp"
            slurp.write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
            slurp.chmod(0o755)
            env_cancel = dict(self.env, PATH=str(stub_bin) + os.pathsep + self.env.get("PATH", ""))
            res = subprocess.run(
                [sys.executable, str(ROOT / "authenticator.py"), "import-qr"],
                input=json.dumps({"source": "screen"}),
                capture_output=True, text=True, env=env_cancel, timeout=10,
            )
            payload = json.loads(res.stdout)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["code"], "qr_cancelled")


class AutofillAndNativeHostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-autofill-")
        self.store = Path(self.temp.name) / "accounts.json"
        self.runtime = Path(self.temp.name) / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.env = dict(
            os.environ,
            OMARCHY_AUTHENTICATOR_STORE=str(self.store),
            OMARCHY_AUTHENTICATOR_RUNTIME=str(self.runtime),
            OMARCHY_AUTHENTICATOR_NOW="59",
            XDG_RUNTIME_DIR=str(self.runtime),
        )
        self.env.pop("HYPRLAND_INSTANCE_SIGNATURE", None)

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, command: str, payload=None, extra_args=None):
        cmd = [sys.executable, str(ROOT / "authenticator.py"), command]
        if extra_args:
            cmd.extend(extra_args)
        result = subprocess.run(
            cmd,
            input="" if payload is None else json.dumps(payload),
            capture_output=True,
            text=True,
            env=self.env,
            timeout=15,
        )
        return result, json.loads(result.stdout) if result.stdout.strip().startswith("{") else result.stdout

    def test_context_matching_hints_aliases_and_disambiguation(self):
        s1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        s2 = "JBSWY3DPEHPK3PXP"
        _, gh_work = self.run_cli("add", {"label": "GitHub: work@acme.com", "secret": s1})
        _, gh_pers = self.run_cli("add", {"label": "GitHub: alice@personal.me", "secret": s2})
        _, aws = self.run_cli("add", {"label": "AWS: devops@acme.com", "secret": s1, "matchHints": ["sso.acme.internal"]})

        # Update hints cleanly and confirm non-hint update preserves them
        _, upd = self.run_cli("update", {
            "id": gh_work["id"],
            "issuer": "GitHub",
            "label": "work@acme.com",
            "matchHints": "https://github.com/login, enterprise.github.com",
        })
        self.assertTrue(upd["ok"])
        self.assertEqual(upd["account"]["matchHints"], ["github.com", "enterprise.github.com"])

        _, upd_keep = self.run_cli("update", {"id": gh_work["id"], "issuer": "GitHub", "label": "work@acme.com"})
        self.assertEqual(upd_keep["account"]["matchHints"], ["github.com", "enterprise.github.com"])

        # Username hint disambiguates personal vs work GitHub account
        _, matched = self.run_cli("match", {
            "hostname": "github.com",
            "title": "Two-factor authentication · GitHub",
            "usernameHint": "alice@personal.me",
        })
        self.assertTrue(matched["ok"])
        self.assertEqual(matched["matches"][0]["id"], gh_pers["id"])
        self.assertNotIn("code", json.dumps(matched))
        self.assertNotIn(s1, json.dumps(matched))

        # Explicit hint matches custom SSO domain
        _, sso_match = self.run_cli("match", {"hostname": "sso.acme.internal", "title": "Company Login"})
        self.assertEqual(sso_match["matches"][0]["id"], aws["id"])

        # Alias matches Google / AWS domains
        _, aws_alias = self.run_cli("match", {"hostname": "signin.aws.amazon.com", "title": "Amazon Web Services Sign-In"})
        self.assertEqual(aws_alias["matches"][0]["id"], aws["id"])

        # WebApp class matching
        _, webapp_match = self.run_cli("match", {"appClass": "chrome-github.com__-Default", "title": "Sign in"})
        self.assertEqual(webapp_match["matches"][0]["id"], gh_work["id"])

    def test_settings_prompt_on_otp_window_and_autofill_type(self):
        s1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        _, gh = self.run_cli("add", {"label": "GitHub: alice@example.com", "secret": s1})

        _, s_res = self.run_cli("set-settings", {"promptOnOtpWindow": False})
        self.assertTrue(s_res["ok"])
        self.assertFalse(s_res["settings"]["promptOnOtpWindow"])

        stub_bin = Path(self.temp.name) / "bin"
        stub_bin.mkdir()
        typed_log = Path(self.temp.name) / "typed.log"
        wtype = stub_bin / "wtype"
        wtype.write_text("#!/bin/bash\nprintf 'argv=%s stdin=%s\\n' \"$*\" \"$(cat)\" >> \"$AUTH_TYPED_LOG\"\n", encoding="utf-8")
        wtype.chmod(0o755)

        env_type = dict(self.env, PATH=str(stub_bin) + os.pathsep + self.env.get("PATH", ""), AUTH_TYPED_LOG=str(typed_log))
        res = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "type-id", gh["id"]],
            capture_output=True, text=True, env=env_type, timeout=10,
        )
        self.assertEqual(res.returncode, 0)
        logged = typed_log.read_text(encoding="utf-8")
        self.assertIn("argv=- stdin=287082", logged)
        self.assertNotIn("argv=-- 287082", logged)

        # Locked vault blocks code-for-id and reports locked on match
        self.run_cli("vault-setup", {"mode": "passphrase", "passphrase": "secret-pass"})
        self.run_cli("lock", {})
        _, locked_match = self.run_cli("match", {"hostname": "github.com"})
        self.assertTrue(locked_match["locked"])
        self.assertEqual(locked_match["matches"], [])

        _, locked_code = self.run_cli("code-for-id", {"id": gh["id"]})
        self.assertFalse(locked_code["ok"])
        self.assertEqual(locked_code["error"]["code"], "vault_locked")

    def test_native_host_protocol_and_bridge(self):
        import struct

        s1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        _, gh = self.run_cli("add", {"label": "GitHub: alice@example.com", "secret": s1})

        def pack_msg(obj):
            body = json.dumps(obj).encode("utf-8")
            return struct.pack("<I", len(body)) + body

        stream = (
            pack_msg({"type": "ping", "requestId": 1})
            + pack_msg({
                "type": "otp-context",
                "requestId": 2,
                "context": {
                    "tabId": 7,
                    "url": "https://github.com/sessions/two-factor/app",
                    "hostname": "github.com",
                    "title": "Two-factor authentication",
                    "hasOtpField": True,
                    "hasFocusedOtp": True,
                },
            })
            + pack_msg({"type": "get-code", "requestId": 3, "id": gh["id"], "userTriggered": False})
            + pack_msg({"type": "get-code", "requestId": 4, "id": gh["id"], "userTriggered": True})
        )

        proc = subprocess.run(
            [sys.executable, str(ROOT / "native_host.py")],
            input=stream,
            capture_output=True,
            env=self.env,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0)

        out = proc.stdout
        offset = 0
        responses = {}
        while offset + 4 <= len(out):
            (length,) = struct.unpack("<I", out[offset:offset + 4])
            offset += 4
            msg = json.loads(out[offset:offset + length].decode("utf-8"))
            offset += length
            responses[msg["requestId"]] = msg

        self.assertTrue(responses[1]["ok"])
        self.assertEqual(responses[1]["type"], "response")
        self.assertEqual(responses[2]["matches"][0]["id"], gh["id"])
        self.assertEqual(responses[2]["type"], "response")
        self.assertNotIn("code", json.dumps(responses[2]))
        self.assertFalse(responses[3]["ok"])
        self.assertEqual(responses[3]["type"], "response")
        self.assertEqual(responses[3]["error"]["code"], "invalid_input")
        self.assertTrue(responses[4]["ok"])
        self.assertEqual(responses[4]["type"], "response")
        self.assertEqual(responses[4]["code"], "287082")

        saved_ctx = json.loads((self.runtime / "browser-context.json").read_text(encoding="utf-8"))
        self.assertEqual(saved_ctx["hostname"], "github.com")
        self.assertTrue(saved_ctx["hasOtpField"])


class ImprovementsCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auth-imp-")
        self.store = Path(self.temp.name) / "accounts.json"
        self.runtime = Path(self.temp.name) / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.env = dict(
            os.environ,
            OMARCHY_AUTHENTICATOR_STORE=str(self.store),
            OMARCHY_AUTHENTICATOR_RUNTIME=str(self.runtime),
            OMARCHY_AUTHENTICATOR_NOW="59",
            XDG_RUNTIME_DIR=str(self.runtime),
        )
        self.env.pop("OMARCHY_AUTHENTICATOR_PASSPHRASE", None)
        self.env.pop("HYPRLAND_INSTANCE_SIGNATURE", None)

    def tearDown(self):
        self.temp.cleanup()

    def test_lazy_crypto_import_and_missing_crypto_error(self):
        res = subprocess.run(
            [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(ROOT)!r}); import authenticator; print('cryptography' in sys.modules)"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "False")

        # V1 plaintext store works even when cryptography is unavailable
        auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        with mock.patch.object(auth, "_CRYPTO_CACHE", None), mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.exceptions": None, "cryptography.hazmat.primitives.ciphers.aead": None}):
            codes = auth.codes_payload(self.store, 59)
            self.assertEqual(codes["accounts"][0]["code"], "287082")
            with self.assertRaises(auth.AuthError) as ctx:
                auth.encrypt_envelope(b"{}", b"0" * 32, "passphrase")
            self.assertEqual(ctx.exception.code, "crypto_unavailable")

    def test_dead_code_removed(self):
        self.assertFalse(hasattr(auth, "spawn_detached_clipboard_clear"))

    def test_firefox_queries_only_firefox_bridge(self):
        with mock.patch.object(auth, "get_active_window_context", return_value={
            "windowAddress": "0x123",
            "appClass": "firefox",
            "title": "GitHub - Mozilla Firefox",
            "cmdline": "",
            "source": "hyprland",
        }), mock.patch.object(auth, "send_bridge_command", return_value={
            "ok": True,
            "tab": {"tabId": 5, "hostname": "github.com", "hasOtpField": True},
        }) as bridge_mock:
            ctx = auth.resolve_live_context(prefer_bridge=True)
            bridge_mock.assert_called_once()
            self.assertEqual(bridge_mock.call_args.kwargs.get("browser"), "firefox")
            self.assertEqual(ctx["appClass"], "firefox")
            self.assertEqual(ctx["browser"], "firefox")
            self.assertEqual(ctx["tabId"], 5)

    def test_firefox_bridge_socket_is_separate(self):
        self.assertNotEqual(
            auth.browser_bridge_socket_path("chromium"),
            auth.browser_bridge_socket_path("firefox"),
        )

    def test_install_browser_host_writes_firefox_manifest(self):
        fake_home = Path(self.temp.name) / "host-home"
        fake_home.mkdir()
        fake_cfg = fake_home / ".config"
        with mock.patch.dict(os.environ, {"HOME": str(fake_home), "XDG_CONFIG_HOME": str(fake_cfg)}):
            auth.invalidate_capabilities_cache()
            res = auth.install_browser_host()
            self.assertTrue(res["ok"])
            ff_path = fake_home / ".mozilla" / "native-messaging-hosts" / f"{auth.NATIVE_HOST_NAME}.json"
            self.assertIn(str(ff_path), res["installed"])
            ff_data = json.loads(ff_path.read_text(encoding="utf-8"))
            self.assertEqual(ff_data["allowed_extensions"], [auth.FIREFOX_EXTENSION_ID])
            self.assertEqual(ff_data["path"], str(auth.native_host_script_path()))
            self.assertEqual(res["firefoxExtensionId"], auth.FIREFOX_EXTENSION_ID)
            chrome_path = fake_cfg / "google-chrome" / "NativeMessagingHosts" / f"{auth.NATIVE_HOST_NAME}.json"
            chrome_data = json.loads(chrome_path.read_text(encoding="utf-8"))
            self.assertEqual(chrome_data["allowed_origins"], [f"chrome-extension://{auth.CHROME_EXTENSION_ID}/"])
            self.assertTrue(auth.browser_host_installed())
        auth.invalidate_capabilities_cache()

    def test_native_host_detects_firefox_arguments(self):
        import native_host

        self.assertEqual(native_host.detect_browser([]), "chromium")
        self.assertEqual(native_host.detect_browser(["chrome-extension://abc/"]), "chromium")
        self.assertEqual(native_host.detect_browser([
            f"{Path.home()}/.mozilla/native-messaging-hosts/{auth.NATIVE_HOST_NAME}.json",
            auth.FIREFOX_EXTENSION_ID,
        ]), "firefox")

    def test_browser_fill_failure_no_wtype_fallback(self):
        added = auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        with mock.patch.object(auth, "send_bridge_command", return_value={"ok": True, "filled": False}), \
             mock.patch.object(auth, "_type_with_wtype") as wtype_mock:
            with self.assertRaises(auth.AuthError) as ctx:
                auth.fill_context_payload({"id": added["id"], "tabId": 42, "windowAddress": "0x123"}, self.store)
            self.assertEqual(ctx.exception.code, "fill_failed")
            wtype_mock.assert_not_called()

    def test_env_passphrase_does_not_bypass_autolock_and_wrong_code(self):
        auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        auth.setup_vault({"mode": "passphrase", "passphrase": "real-secret"}, self.store)
        auth.lock_vault(self.store)

        with mock.patch.dict(os.environ, {"OMARCHY_AUTHENTICATOR_PASSPHRASE": "real-secret"}):
            # Widget codes command must NOT auto-unlock via env var
            codes = auth.codes_payload(self.store, 59)
            self.assertTrue(codes["locked"])
            # Explicit CLI allow_env_passphrase works, and wrong env passphrase reports wrong_passphrase
        with mock.patch.dict(os.environ, {"OMARCHY_AUTHENTICATOR_PASSPHRASE": "wrong-secret"}):
            with self.assertRaises(auth.AuthError) as ctx:
                auth.load_accounts(self.store, allow_env_passphrase=True)
            self.assertEqual(ctx.exception.code, "wrong_passphrase")

    def test_keyring_missing_key_raises_vault_locked_and_single_lookup(self):
        auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        stored_key = {}
        def fake_store(_path, k):
            stored_key["k"] = k
        with mock.patch.object(auth, "keyring_store", side_effect=fake_store), mock.patch.object(auth, "keyring_clear"):
            auth.setup_vault({"mode": "keyring"}, self.store)

        with mock.patch.object(auth, "keyring_lookup", return_value=None):
            with self.assertRaises(auth.AuthError) as ctx:
                auth.unlock_vault({}, self.store)
            self.assertEqual(ctx.exception.code, "vault_locked")

        with mock.patch.object(auth, "keyring_lookup", return_value=stored_key["k"]) as lookup_mock:
            codes = auth.codes_payload(self.store, 59)
            self.assertFalse(codes["locked"])
            self.assertEqual(lookup_mock.call_count, 1)

        with mock.patch.object(auth, "keyring_lookup", return_value=stored_key["k"]) as lookup_mock:
            meta = auth.store_meta(self.store)
            self.assertFalse(meta["locked"])
            self.assertEqual(lookup_mock.call_count, 1)

    def test_session_file_not_rewritten_on_codes_read(self):
        auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        with mock.patch.dict(os.environ, {"OMARCHY_AUTHENTICATOR_STORE": str(self.store), "OMARCHY_AUTHENTICATOR_NOW": "59"}):
            auth.setup_vault({"mode": "passphrase", "passphrase": "secret"}, self.store)
            sess_path = auth.session_file_for(self.store)
            mtime_before = sess_path.stat().st_mtime_ns
            codes = auth.codes_payload(self.store, 120)
            self.assertFalse(codes["locked"])
            mtime_after = sess_path.stat().st_mtime_ns
            self.assertEqual(mtime_before, mtime_after)

    def test_next_code_only_near_boundary_and_capabilities_cached(self):
        for idx in range(20):
            auth.add_account({"label": f"Svc{idx}: user{idx}", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)

        with mock.patch.object(auth, "totp_from_key", wraps=auth.totp_from_key) as totp_spy:
            mid = auth.codes_payload(self.store, 40)  # remaining = 20 > 6
            self.assertEqual(totp_spy.call_count, 20)
            self.assertTrue(all(acc["next_code"] == "" for acc in mid["accounts"]))

        with mock.patch.object(auth, "totp_from_key", wraps=auth.totp_from_key) as totp_spy:
            end = auth.codes_payload(self.store, 59)  # remaining = 1 <= 6
            self.assertEqual(totp_spy.call_count, 40)
            self.assertEqual(end["accounts"][0]["next_code"], auth.totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 + 30))

        # PERF-03: capabilities cached & no bridge ping during codes
        auth.invalidate_capabilities_cache()
        auth.static_capabilities()
        with mock.patch.object(auth.shutil, "which") as which_mock, \
             mock.patch.object(auth, "browser_bridge_connected") as bridge_mock:
            res = auth.codes_payload(self.store, 40)
            which_mock.assert_not_called()
            bridge_mock.assert_not_called()
            self.assertNotIn("browserBridgeConnected", res["capabilities"])

    def test_concurrent_store_mutations_no_lost_updates(self):
        procs = []
        for idx in range(6):
            p = subprocess.Popen(
                [sys.executable, str(ROOT / "authenticator.py"), "add"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=self.env,
            )
            procs.append((p, json.dumps({"label": f"Concurrent{idx}", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"})))
        for p, body in procs:
            out, _ = p.communicate(body, timeout=15)
            self.assertTrue(json.loads(out)["ok"], out)
        accounts = auth.load_accounts(self.store)
        self.assertEqual(len(accounts), 6)

    def test_hotp_rfc4226_vectors_and_advance(self):
        # RFC 4226 Appendix D test vectors for secret "12345678901234567890"
        secret = b32(b"12345678901234567890")
        expected = [
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        ]
        for counter, want in enumerate(expected):
            self.assertEqual(auth.hotp_code(secret, counter, 6, "SHA1"), want)

        added = auth.add_account({"uri": f"otpauth://hotp/Test:user?secret={secret}&counter=0"}, self.store)
        codes = auth.codes_payload(self.store, 59)
        self.assertEqual(codes["accounts"][0]["type"], "hotp")
        self.assertEqual(codes["accounts"][0]["code"], "755224")

        adv = auth.advance_hotp_account({"id": added["id"]}, self.store)
        self.assertEqual(adv["counter"], 1)
        self.assertEqual(adv["code"], "287082")
        codes2 = auth.codes_payload(self.store, 59)
        self.assertEqual(codes2["accounts"][0]["counter"], 1)
        self.assertEqual(codes2["accounts"][0]["code"], "287082")

    def test_aegis_2fas_and_csv_import(self):
        aegis_json = json.dumps({
            "db": {
                "entries": [
                    {
                        "type": "totp",
                        "name": "alice@github.com",
                        "issuer": "GitHub",
                        "group": "Work",
                        "info": {"secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "algo": "SHA1", "digits": 6, "period": 30},
                    }
                ]
            }
        })
        res1 = auth.import_payload({"text": aegis_json}, self.store)
        self.assertEqual(res1["added"], 1)

        twofas_json = json.dumps({
            "services": [
                {
                    "name": "Cloudflare",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "otp": {"account": "ops@cf.com", "algorithm": "SHA256", "digits": 8, "period": 60},
                }
            ]
        })
        res2 = auth.import_payload({"text": twofas_json}, self.store)
        self.assertEqual(res2["added"], 1)

        csv_text = "issuer,label,secret,algorithm,digits,period,tags\nGitLab,dev@gl.com,JBSWY3DPEHPK3PXP,SHA1,6,30,dev\nBad,x,not-base32,SHA1,6,30,\n"
        res3 = auth.import_payload({"text": csv_text}, self.store)
        self.assertEqual(res3["added"], 1)
        self.assertEqual(res3["failed"], 1)

        accounts = auth.load_accounts(self.store)
        self.assertEqual(len(accounts), 3)
        self.assertEqual(accounts[0]["tags"], ["work"])
        self.assertEqual(accounts[2]["tags"], ["dev"])

    def test_qr_png_cli_export_and_undo_remove(self):
        added = auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "tags": ["work"]}, self.store)
        png_out = Path(self.temp.name) / "qr.png"
        res = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "qr-png", "--id", added["id"], "--out", str(png_out)],
            capture_output=True, text=True, env=self.env, timeout=10,
        )
        self.assertEqual(res.returncode, 0)
        self.assertTrue(json.loads(res.stdout)["ok"])
        self.assertEqual(stat.S_IMODE(png_out.stat().st_mode), 0o600)
        if shutil.which("zbarimg"):
            decoded = subprocess.check_output(["zbarimg", "-q", "--raw", str(png_out)], text=True).strip()
            self.assertIn("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", decoded)

        removed = auth.remove_account({"id": added["id"], "includeUndo": True}, self.store)
        self.assertIn("undo", removed)
        self.assertEqual(auth.load_accounts(self.store), [])
        restored = auth.add_account(removed["undo"], self.store)
        self.assertTrue(restored["ok"])
        self.assertEqual(restored["account"]["tags"], ["work"])

    def test_partial_backup_import_and_replace_mode(self):
        existing = [
            {
                "id": f"{i:016x}",
                "issuer": "Svc",
                "label": f"u{i}",
                "secret": "JBSWY3DPEHPK3PXP",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
            }
            for i in range(auth.MAX_ACCOUNTS - 1)
        ]
        self.store.write_text(json.dumps({"version": 1, "accounts": existing}))

        backup_store = Path(self.temp.name) / "backup_src.json"
        auth.add_account({"label": "NewA", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, backup_store)
        auth.add_account({"label": "NewB", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, backup_store)
        enc_path = Path(self.temp.name) / "b.json.enc"
        auth.export_payload({"format": "encrypted", "passphrase": "pw", "out_path": str(enc_path)}, backup_store)

        res = auth.import_backup_payload({"path": str(enc_path), "passphrase": "pw"}, self.store)
        self.assertTrue(res["ok"])
        self.assertEqual(res["added"], 1)
        self.assertTrue(res["partial"])
        self.assertEqual(res["remaining"], 0)
        self.assertEqual(len(auth.load_accounts(self.store)), auth.MAX_ACCOUNTS)

        rep = auth.import_backup_payload({"path": str(enc_path), "passphrase": "pw", "mode": "replace", "confirmReplace": True}, self.store)
        self.assertTrue(rep["replaced"])
        self.assertEqual(len(auth.load_accounts(self.store)), 2)
        self.assertTrue(self.store.with_name("accounts.json.pre-replace.bak").is_file())

    def test_settings_clipboard_clear_and_no_autofill(self):
        saved = auth.save_settings(self.store, {"clipboardClearSeconds": 120})
        self.assertEqual(saved["clipboardClearSeconds"], 120)
        with self.assertRaises(auth.AuthError):
            auth.save_settings(self.store, {"clipboardClearSeconds": 999})

        a1 = auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "noAutofill": True}, self.store)
        self.assertTrue(a1["account"]["noAutofill"])
        self.assertEqual(auth.match_accounts(auth.load_accounts(self.store), {"hostname": "github.com"}, for_autofill=True), [])

    def test_native_host_async_and_background_tab_isolation(self):
        import struct
        import native_host

        bridge = native_host.NativeBridge(self.store)
        bridge.write_native = lambda _payload: None
        auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)

        # Background tab must not overwrite browser-context.json
        with mock.patch.dict(os.environ, {"OMARCHY_AUTHENTICATOR_RUNTIME": str(self.runtime)}):
            bridge.handle_native_message({
                "type": "otp-context",
                "requestId": 10,
                "context": {
                    "tabId": 99,
                    "active": False,
                    "isActiveTab": False,
                    "windowFocused": True,
                    "hostname": "evil.example",
                    "hasOtpField": True,
                },
            })
            bridge._executor.shutdown(wait=True)
            self.assertFalse((self.runtime / "browser-context.json").exists())

        # Async: slow otp-context must NOT block bridge-response in read loop
        bridge2 = native_host.NativeBridge(self.store)
        written = []
        bridge2.write_native = lambda payload: written.append(payload)
        started = __import__("threading").Event()
        release = __import__("threading").Event()

        def slow_match(_ctx):
            started.set()
            release.wait(timeout=2.0)
            return {"ok": True, "locked": False, "matches": []}

        bridge2._match_context_cached = slow_match
        bridge2.handle_native_message({"type": "otp-context", "requestId": 1, "context": {"hostname": "github.com"}})
        self.assertTrue(started.wait(timeout=1.0))

        # Meanwhile bridge-response completes immediately on main thread
        slot = {"event": __import__("threading").Event(), "response": None}
        bridge2._pending["b1"] = slot
        bridge2.handle_native_message({"type": "bridge-response", "bridgeId": "b1", "data": {"ok": True}})
        self.assertTrue(slot["event"].is_set())
        release.set()
        bridge2._executor.shutdown(wait=True)

    def test_session_idle_monitor_and_prune(self):
        mon = auth.SessionIdleMonitor(now=100.0)
        self.assertEqual(mon.on_event("lock>>1", {"lockOnSleep": True}, now=101.0), "lock")
        self.assertIsNone(mon.on_event("idle>>1", {"autoLockMinutes": 5}, now=200.0))
        self.assertIsNone(mon.check_idle_timeout({"autoLockMinutes": 5}, now=499.0))
        self.assertEqual(mon.check_idle_timeout({"autoLockMinutes": 5}, now=500.0), "idle")

        d = {f"k{i}": 10.0 for i in range(70)}
        d["fresh"] = 999.0
        auth._prune_last_notified(d, now=1000.0, max_age=600.0)
        self.assertEqual(list(d.keys()), ["fresh"])

    def test_constants_match_model_js(self):
        js_src = (ROOT / "Model.js").read_text(encoding="utf-8")
        for name in ("MAX_ACCOUNTS", "MAX_LABEL", "MAX_ISSUER", "MAX_PERIOD", "MAX_IMPORT_TEXT", "MAX_MATCH_HINTS", "MAX_HINT_LEN", "MAX_TAGS", "MAX_TAG_LEN", "MAX_NOTES"):
            m = __import__("re").search(rf"var\s+{name}\s*=\s*(\d+)", js_src)
            self.assertIsNotNone(m, name)
            self.assertEqual(int(m.group(1)), getattr(auth, name), name)

    def test_export_passphrase_stdin(self):
        auth.add_account({"label": "GitHub: a@b.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, self.store)
        enc_path = Path(self.temp.name) / "stdin-backup.json.enc"
        res = subprocess.run(
            [sys.executable, str(ROOT / "authenticator.py"), "export", "--format", "encrypted", "--passphrase-stdin", "--out", str(enc_path)],
            input="stdin-passphrase\n",
            capture_output=True, text=True, env=self.env, timeout=10,
        )
        self.assertEqual(res.returncode, 0)
        self.assertTrue(json.loads(res.stdout)["ok"])
        restored = auth.import_backup_payload({"path": str(enc_path), "passphrase": "stdin-passphrase"}, Path(self.temp.name) / "r.json")
        self.assertEqual(restored["added"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
