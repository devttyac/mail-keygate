from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import doctor as doctor_mod  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_doctor(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["/usr/bin/python3", "-I", "-B", os.path.join(SRC_DIR, "doctor.py")] + args,
        env=env,
        capture_output=True,
        text=True,
    )


class TestDoctorCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key_dir = os.path.join(self.tmpdir.name, "keys")
        os.makedirs(self.key_dir, exist_ok=True)
        self.canary_path = os.path.join(self.key_dir, "canary.key")
        with open(self.canary_path, "w", encoding="utf-8") as f:
            f.write("0123456789abcdef0123456789abcdef\n")

        self.port = _free_port()
        self.cfg_path = os.path.join(self.tmpdir.name, "policies.json")
        with open(self.cfg_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "port": self.port,
                    "accounts": {
                        "alerts": {
                            "username": "alerts@example.com",
                            "imap": {"host": "imap.example.com", "port": 993},
                        }
                    },
                    "profiles": {
                        "reader": {
                            "account": "alerts",
                            "imap_read": {"allowed_folders": ["INBOX"]},
                        }
                    },
                },
                f,
            )

        env = dict(os.environ)
        env["MAIL_KEYGATE_CONFIG"] = self.cfg_path
        env["MAIL_KEYGATE_KEY_DIR"] = self.key_dir
        self.proc = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-B", os.path.join(SRC_DIR, "server.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 5.0
        ready = False
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            stderr_out = self.proc.stderr.read() if self.proc.poll() is not None else ""
            self.fail(f"daemon failed to start: {stderr_out}")

    def tearDown(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=3)
        if self.proc.stdout is not None:
            self.proc.stdout.close()
        if self.proc.stderr is not None:
            self.proc.stderr.close()
        self.tmpdir.cleanup()

    def test_trusted_health_foreign_route_and_proxy_immunity(self) -> None:
        poison = {
            "HTTP_PROXY": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "ALL_PROXY": "socks5://127.0.0.1:9",
            "MAIL_KEYGATE_CONFIG": "/nonexistent/spoofed.json",
        }
        r_health = _run_doctor(["--trusted-health", "--config", self.cfg_path], extra_env=poison)
        self.assertEqual(r_health.returncode, 0, r_health.stderr)
        self.assertIn("PASS: present", r_health.stdout)

        r_foreign = _run_doctor(["--foreign-route", "--port", str(self.port)], extra_env=poison)
        self.assertEqual(r_foreign.returncode, 1)
        self.assertIn("BLOCKED: refused", r_foreign.stdout)

        # Port precedence: MAIL_KEYGATE_PORT overrides --config
        r_env_port = _run_doctor(
            ["--foreign-route", "--config", "/nonexistent/policies.json"],
            extra_env={"MAIL_KEYGATE_PORT": str(self.port)},
        )
        self.assertEqual(r_env_port.returncode, 1)
        self.assertIn("BLOCKED: refused", r_env_port.stdout)

        # Missing canary -> --trusted-health fails with exit 1
        os.remove(self.canary_path)
        r_absent = _run_doctor(["--trusted-health", "--port", str(self.port)])
        self.assertEqual(r_absent.returncode, 1)
        self.assertIn("FAIL:", r_absent.stdout)

    def test_intruder_and_all_exit_codes(self) -> None:
        readable = os.path.join(self.tmpdir.name, "readable.key")
        with open(readable, "w", encoding="utf-8") as f:
            f.write("readable")
        r_read = _run_doctor(["--intruder", "--canary-path", readable])
        self.assertEqual(r_read.returncode, 0)
        self.assertIn("FAIL: readable", r_read.stdout)

        r_miss = _run_doctor(["--intruder", "--canary-path", os.path.join(self.tmpdir.name, "missing.key")])
        self.assertEqual(r_miss.returncode, 2)
        self.assertIn("FAIL:", r_miss.stdout)

        r_all_fail = _run_doctor(["--all", "--config", self.cfg_path, "--canary-path", readable])
        self.assertEqual(r_all_fail.returncode, 1)
        self.assertIn("RESULT: FAIL", r_all_fail.stdout)

        if os.geteuid() != 0:
            locked = os.path.join(self.tmpdir.name, "locked.key")
            with open(locked, "w", encoding="utf-8") as f:
                f.write("locked-secret")
            os.chmod(locked, 0)
            try:
                r_locked = _run_doctor(["--intruder", "--canary-path", locked])
                self.assertEqual(r_locked.returncode, 1)
                self.assertIn("BLOCKED: READ-DENIED", r_locked.stdout)

                r_all_ok = _run_doctor(["--all", "--config", self.cfg_path, "--canary-path", locked])
                self.assertEqual(r_all_ok.returncode, 0, r_all_ok.stdout)
                self.assertIn("RESULT: PASS", r_all_ok.stdout)
                expected_label = "PASS: root:wheel" if sys.platform == "darwin" else "PASS: root:root"
                self.assertIn(expected_label, r_all_ok.stdout)
            finally:
                os.chmod(locked, stat.S_IRUSR | stat.S_IWUSR)

    def test_python_chain_pass_and_tamper_detection(self) -> None:
        r_ok = _run_doctor(["--python-chain", "--port", str(self.port)])
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
        expected_label = "PASS: root:wheel" if sys.platform == "darwin" else "PASS: root:root"
        self.assertIn(expected_label, r_ok.stdout)

        # Tampered non-root ownership
        fake_nonroot = types.SimpleNamespace(st_uid=501, st_gid=20, st_mode=stat.S_IFREG | 0o755)
        with mock.patch("os.lstat", return_value=fake_nonroot):
            self.assertFalse(doctor_mod.check_python_root_chain("/usr/bin/python3"))
            self.assertEqual(doctor_mod.check_python_chain("/usr/bin/python3"), 1)

        # Tampered group/world-writable regular target
        fake_writable = types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o775)
        with mock.patch("os.lstat", return_value=fake_writable):
            self.assertFalse(doctor_mod.check_python_root_chain("/usr/bin/python3"))

        # Symlink loop
        fake_link = types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFLNK | 0o777)
        with mock.patch("os.lstat", return_value=fake_link), mock.patch("os.readlink", return_value="/usr/bin/python3"):
            self.assertFalse(doctor_mod.check_python_root_chain("/usr/bin/python3"))

    def test_foreign_route_unreachable_exits_2(self) -> None:
        closed_port = _free_port()
        r_down = _run_doctor(["--foreign-route", "--port", str(closed_port)])
        self.assertEqual(r_down.returncode, 2)
        self.assertIn("FAIL:", r_down.stdout)


if __name__ == "__main__":
    unittest.main()
