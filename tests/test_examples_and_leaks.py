from __future__ import annotations

import os
import subprocess
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
EXAMPLES_DIR = os.path.join(REPO_ROOT, "examples")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import config as cfg_mod  # noqa: E402


class TestExamplesAndLeaks(unittest.TestCase):
    def test_example_policies_validate_and_match_spec(self) -> None:
        ro_path = os.path.join(EXAMPLES_DIR, "policies.gmail-readonly.json")
        tx_path = os.path.join(EXAMPLES_DIR, "policies.digest-sender.json")

        for path in (ro_path, tx_path):
            res = subprocess.run(
                [
                    sys.executable if sys.platform == "win32" else "/usr/bin/python3",
                    "-I",
                    "-B",
                    os.path.join(SRC_DIR, "config.py"),
                    "--validate",
                    path,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

        ro_cfg = cfg_mod.load_config(ro_path)
        ro_acc = next(iter(ro_cfg["accounts"].values()))
        ro_prof = next(iter(ro_cfg["profiles"].values()))
        self.assertEqual(ro_acc["username"], "alerts@example.com")
        self.assertEqual(ro_acc["imap"], {"host": "imap.example.com", "port": 993})
        self.assertIsNotNone(ro_prof["imap_read"])
        self.assertIsNone(ro_prof["smtp_send"])

        tx_cfg = cfg_mod.load_config(tx_path)
        tx_acc = next(iter(tx_cfg["accounts"].values()))
        tx_prof = next(iter(tx_cfg["profiles"].values()))
        self.assertEqual(tx_acc["username"], "digest@example.com")
        self.assertEqual(tx_acc["smtp"], {"host": "smtp.example.com", "port": 465})
        self.assertIsNone(tx_prof["imap_read"])
        self.assertEqual(tx_prof["smtp_send"]["allowed_recipients"], ["recipient@example.net"])
        self.assertEqual(tx_prof["smtp_send"]["max_sends_per_window"], 3)
        self.assertEqual(tx_prof["smtp_send"]["window_seconds"], 86400)
        self.assertTrue(tx_prof["smtp_send"]["allow_attachments"])

    def test_client_example_compiles_with_system_python(self) -> None:
        ex_py = os.path.join(EXAMPLES_DIR, "client_example.py")
        res = subprocess.run(
            [
                sys.executable if sys.platform == "win32" else "/usr/bin/python3",
                "-I",
                "-m",
                "py_compile",
                ex_py,
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_zero_secret_or_personal_leaks_across_repo(self) -> None:
        import re

        # Constructed dynamically so this test file never matches leak scans itself
        forbidden_tokens = [
            "sk-" + "ant-",
            "sk-" + "proj-",
            "AIza" + "Sy",
            "ghp" + "_",
            "gho" + "_",
            "-----BEGIN " + "PRIVATE KEY-----",
            "-----BEGIN RSA " + "PRIVATE KEY-----",
        ]
        user_path_re = re.compile(r"/Users/[a-zA-Z0-9._-]+/")
        home_path_re = re.compile(r"/home/[a-zA-Z0-9._-]+/")
        win_users_key = "C:" + r"\\+" + "Users" + r"\\+"
        win_users_fwd = "C:" + "/Users/"
        win_path_re = re.compile(
            rf"(?:{win_users_key}[a-zA-Z0-9._-]+\\+|{win_users_fwd}[a-zA-Z0-9._-]+/)",
            re.IGNORECASE,
        )
        email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
        allowed_email_domains = {"example.com", "example.net", "example.org"}
        binary_image_exts = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico"}
        skip_dirs = {".git", "__pycache__", ".pytest_cache", ".venv"}
        hits: list[str] = []
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for name in files:
                full = os.path.join(root, name)
                rel = os.path.relpath(full, REPO_ROOT)
                try:
                    with open(full, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except OSError:
                    continue
                for tok in forbidden_tokens:
                    if tok in content:
                        hits.append(f"{rel}: {tok!r}")
                if user_path_re.search(content):
                    hits.append(f"{rel}: /Users/<name>/")
                if home_path_re.search(content):
                    hits.append(f"{rel}: /home/<name>/")
                if win_path_re.search(content):
                    hits.append(f"{rel}: Windows user profile path")
                if os.path.splitext(name)[1].lower() in binary_image_exts:
                    continue
                is_yml = rel.endswith((".yml", ".yaml"))
                for lineno, line in enumerate(content.splitlines(), start=1):
                    if "actions/" in line or (is_yml and "uses:" in line):
                        continue
                    for match in email_re.finditer(line):
                        domain = match.group(1).lower()
                        if domain not in allowed_email_domains:
                            hits.append(f"{rel}:{lineno}: {match.group(0)!r}")
        self.assertEqual(hits, [], f"Secret or personal leak patterns found: {hits}")


if __name__ == "__main__":
    unittest.main()
