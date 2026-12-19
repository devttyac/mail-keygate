from __future__ import annotations

import copy
import importlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import config as cfg_mod  # noqa: E402

PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"


def _base_config() -> dict:
    return {
        "port": 4196,
        "accounts": {
            "alerts-main": {
                "username": "alerts@example.com",
                "key_id": "mail-shared",
                "imap": {"host": "imap.example.com", "port": 993},
                "smtp": {"host": "smtp.example.com", "port": 465},
            },
            "alerts-ro": {
                "username": "alerts@example.com",
                "key_id": "mail-shared",
                "imap": {"host": "imap.example.com", "port": 993},
                "smtp": {"host": "smtp.example.com", "port": 465},
            },
        },
        "profiles": {
            "alerts-reader": {
                "account": "alerts-main",
                "imap_read": {
                    "allowed_folders": ["INBOX", "Work-Alerts"],
                    "allow_any_folder": False,
                    "allow_list_folders": False,
                    "allow_search_query": False,
                    "allow_raw_rfc822": True,
                    "max_messages_per_request": 100,
                    "max_body_bytes": 524288,
                    "default_timeout_seconds": 30,
                },
            },
            "digest-sender": {
                "account": "alerts-ro",
                "smtp_send": {
                    "fixed_from": "alerts@example.com",
                    "allowed_recipients": ["digest@example.net"],
                    "allow_attachments": True,
                    "allowed_attachment_mime_types": ["text/plain", "text/csv"],
                    "max_attachment_bytes": 131072,
                    "max_sends_per_window": 3,
                    "window_seconds": 86400,
                    "default_timeout_seconds": 30,
                },
            },
            "triage-reader": {
                "account": "alerts-main",
                "imap_read": {
                    "allowed_folders": ["*"],
                    "allow_any_folder": True,
                    "allow_list_folders": True,
                    "allow_search_query": True,
                },
            },
        },
    }


class TestConfigValidation(unittest.TestCase):
    def test_valid_config_normalizes_defaults(self) -> None:
        raw = _base_config()
        norm = cfg_mod.validate_config(raw)
        self.assertEqual(norm["port"], 4196)
        self.assertEqual(norm["accounts"]["alerts-main"]["key_file"], "mail-shared.key")
        triage = norm["profiles"]["triage-reader"]["imap_read"]
        self.assertEqual(triage["max_messages_per_request"], 50)
        self.assertEqual(triage["max_body_bytes"], 262144)
        self.assertEqual(triage["default_timeout_seconds"], 30)
        self.assertFalse(triage["allow_raw_rfc822"])

    def test_rejects_duplicate_json_keys(self) -> None:
        dup_json = '{"port": 4196, "port": 4197, "accounts": {}, "profiles": {}}'
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.parse_strict_json(dup_json)

    def test_rejects_non_finite_json_constants(self) -> None:
        for const in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(const=const):
                raw = f'{{"port": {const}, "accounts": {{}}, "profiles": {{}}}}'
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_strict_json(raw)

    def test_rejects_oversize_and_non_utf8_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big = os.path.join(td, "big.json")
            with open(big, "wb") as f:
                f.write(b" " * (cfg_mod.MAX_CONFIG_BYTES + 1))
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(big)

            bad_utf8 = os.path.join(td, "bad.json")
            with open(bad_utf8, "wb") as f:
                f.write(b"\xff\xfe\x00")
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(bad_utf8)

    def test_rejects_unknown_keys_at_all_levels(self) -> None:
        top = _base_config()
        top["extra"] = 1
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(top)

        acc = _base_config()
        acc["accounts"]["alerts-main"]["extra"] = True
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(acc)

        imap_cfg = _base_config()
        imap_cfg["profiles"]["alerts-reader"]["imap_read"]["readonly_enforced"] = False
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(imap_cfg)

        smtp_cfg = _base_config()
        smtp_cfg["profiles"]["digest-sender"]["smtp_send"]["allow_cc_bcc"] = True
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(smtp_cfg)

    def test_canary_reserved_on_account_key_and_profile(self) -> None:
        for kind in ("account_id", "key_id", "profile_id"):
            with self.subTest(kind=kind):
                cfg = _base_config()
                if kind == "account_id":
                    cfg["accounts"]["canary"] = copy.deepcopy(cfg["accounts"]["alerts-main"])
                    cfg["accounts"]["canary"]["key_id"] = "other-key"
                elif kind == "key_id":
                    cfg["accounts"]["alerts-main"]["key_id"] = "canary"
                else:
                    cfg["profiles"]["canary"] = copy.deepcopy(cfg["profiles"]["alerts-reader"])
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.validate_config(cfg)

    def test_rejects_double_underscore_and_dotdot_in_ids(self) -> None:
        for bad_id in ("bad__id", "bad..id", "-leading", "UPPER"):
            with self.subTest(bad_id=bad_id):
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.validate_id(bad_id, "profile_id")

    def test_rejects_insecure_ports_and_ip_or_local_hosts(self) -> None:
        for bad_port in (143, 587, 25, True):
            cfg = _base_config()
            if bad_port in (587, 25):
                cfg["accounts"]["alerts-main"]["smtp"]["port"] = bad_port
            else:
                cfg["accounts"]["alerts-main"]["imap"]["port"] = bad_port
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.validate_config(cfg)

        for bad_host in ("127.0.0.1", "::1", "10.0.0.1", "localhost", "mail.localhost", "imap.example.com:993"):
            with self.subTest(bad_host=bad_host):
                cfg = _base_config()
                cfg["accounts"]["alerts-main"]["imap"]["host"] = bad_host
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.validate_config(cfg)

    def test_allow_any_folder_invariant_and_duplicate_folders(self) -> None:
        cfg = _base_config()
        cfg["profiles"]["triage-reader"]["imap_read"]["allowed_folders"] = ["INBOX"]
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg)

        cfg2 = _base_config()
        cfg2["profiles"]["alerts-reader"]["imap_read"]["allowed_folders"] = ["*"]
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg2)

        cfg3 = _base_config()
        cfg3["profiles"]["alerts-reader"]["imap_read"]["allowed_folders"] = ["INBOX", "INBOX"]
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg3)

    def test_shared_key_id_conflict_rejected(self) -> None:
        cfg = _base_config()
        cfg["accounts"]["alerts-ro"]["username"] = "different@example.com"
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg)

        cfg2 = _base_config()
        cfg2["accounts"]["alerts-ro"]["imap"]["host"] = "other.example.com"
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg2)

    def test_fixed_from_and_recipient_and_mime_checks(self) -> None:
        cfg = _base_config()
        cfg["profiles"]["digest-sender"]["smtp_send"]["fixed_from"] = "other@example.com"
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg)

        cfg2 = _base_config()
        cfg2["profiles"]["digest-sender"]["smtp_send"]["allowed_recipients"] = ["*@example.net"]
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg2)

        cfg3 = _base_config()
        cfg3["profiles"]["digest-sender"]["smtp_send"]["allowed_attachment_mime_types"] = ["text/html"]
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.validate_config(cfg3)

    def test_cli_flags_under_isolated_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = os.path.join(td, "policies.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(_base_config(), f)

            script = os.path.join(SRC_DIR, "config.py")
            base_cmd = [PYTHON_BIN, "-I", "-B", script]

            res_val = subprocess.run(base_cmd + ["--validate", cfg_path], capture_output=True, text=True)
            self.assertEqual(res_val.returncode, 0, res_val.stderr)
            self.assertIn("OK port=4196", res_val.stdout)

            res_port = subprocess.run(base_cmd + ["--port", cfg_path], capture_output=True, text=True)
            self.assertEqual(res_port.returncode, 0)
            self.assertEqual(res_port.stdout.strip(), "4196")

            res_keys = subprocess.run(base_cmd + ["--list-keys", cfg_path], capture_output=True, text=True)
            self.assertEqual(res_keys.returncode, 0)
            self.assertEqual(res_keys.stdout.strip().splitlines(), ["mail-shared"])

            res_profs = subprocess.run(base_cmd + ["--list-profiles", cfg_path], capture_output=True, text=True)
            self.assertEqual(res_profs.returncode, 0)
            self.assertEqual(
                res_profs.stdout.strip().splitlines(),
                ["alerts-reader", "digest-sender", "triage-reader"],
            )

            res_accs = subprocess.run(
                base_cmd + ["--accounts-for-key", cfg_path, "mail-shared"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_accs.returncode, 0)
            self.assertEqual(res_accs.stdout.strip().splitlines(), ["alerts-main", "alerts-ro"])

            res_kf = subprocess.run(
                base_cmd + ["--key-file", cfg_path, "alerts-main"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_kf.returncode, 0)
            self.assertEqual(res_kf.stdout.strip(), "mail-shared.key")

            res_unknown = subprocess.run(
                base_cmd + ["--key-file", cfg_path, "missing"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_unknown.returncode, 2)

    def test_windows_default_paths_use_program_data(self) -> None:
        orig_platform = sys.platform
        try:
            with mock.patch.object(sys, "platform", "win32"), mock.patch.dict(
                os.environ, {"ProgramData": r"D:\CustomProgramData"}, clear=False
            ):
                reloaded = importlib.reload(cfg_mod)
                self.assertIn("CustomProgramData", reloaded.DEFAULT_CONFIG_PATH)
                self.assertTrue(reloaded.DEFAULT_CONFIG_PATH.endswith("policies.json"))
                self.assertIn("CustomProgramData", reloaded.DEFAULT_KEY_DIR)
                self.assertTrue(reloaded.DEFAULT_KEY_DIR.endswith("keys"))
        finally:
            with mock.patch.object(sys, "platform", orig_platform):
                importlib.reload(cfg_mod)


if __name__ == "__main__":
    unittest.main()
