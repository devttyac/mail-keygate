from __future__ import annotations

import ctypes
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

PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_doctor(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [PYTHON_BIN, "-I", "-B", os.path.join(SRC_DIR, "doctor.py")] + args,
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
            [PYTHON_BIN, "-I", "-B", os.path.join(SRC_DIR, "server.py")],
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

        if sys.platform != "win32" and os.geteuid() != 0:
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
        if sys.platform == "win32":
            # In CI where the mail-keygate Windows Service is not registered, --python-chain must fail closed.
            r_unreg = _run_doctor(["--python-chain", "--port", str(self.port)])
            self.assertEqual(r_unreg.returncode, 1, r_unreg.stdout)
            self.assertIn("FAIL:", r_unreg.stdout)
            return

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

    def test_windows_python_chain_mocked_sid_dacl_reparse_and_localfree(self) -> None:
        # 1. Service binPath parser
        sc_out = (
            "[SC] QueryServiceConfig SUCCESS\n"
            '        BINARY_PATH_NAME   : "C:\\Program Files\\Python312\\python.exe" -I -B '
            '"C:\\Program Files\\mail-keygate\\win_service.py"\n'
        )
        self.assertEqual(
            doctor_mod._parse_service_binpath_exe(sc_out),
            r"C:\Program Files\Python312\python.exe",
        )
        self.assertIsNone(doctor_mod._parse_service_binpath_exe("no match"))

        # 2. %LOCALAPPDATA% and WindowsApps rejection (case-insensitive)
        fake_lad = os.path.join("C:" + os.sep, "LocalApp", "Programs")
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": fake_lad}):
            self.assertTrue(
                doctor_mod._is_rejected_windows_python_path(
                    os.path.join(fake_lad, "Python", "python.exe").lower()
                )
            )
            self.assertTrue(
                doctor_mod._is_rejected_windows_python_path(
                    r"C:\Program Files\WindowsApps\PythonSoftwareFoundation\python.exe"
                )
            )
            self.assertFalse(
                doctor_mod._is_rejected_windows_python_path(
                    r"C:\Program Files\Python312\python.exe"
                )
            )

        # Helper to build fake ACL + ACE + SID buffers and verify LocalFree accounting
        def _run_security_mock(
            owner_sid: str,
            aces: list[tuple[int, int, int, str]],
            *,
            reparse_at: str | None = None,
            owner_by_path: dict[str, str] | None = None,
        ):
            allocated_sd_bufs = []
            freed_ptrs: list[int] = []
            sid_map: dict[int, str] = {}
            str_bufs = []
            ace_bufs = []

            acl_obj = doctor_mod._ACL(AclRevision=2, Sbz1=0, AclSize=64, AceCount=len(aces), Sbz2=0)
            acl_addr = ctypes.addressof(acl_obj)

            for ace_type, ace_flags, mask, sid_str in aces:
                ace = doctor_mod._ACCESS_ALLOWED_ACE(
                    Header=doctor_mod._ACE_HEADER(AceType=ace_type, AceFlags=ace_flags, AceSize=12),
                    Mask=mask,
                    SidStart=0,
                )
                ace_addr = ctypes.addressof(ace)
                sid_addr = ace_addr + doctor_mod._ACCESS_ALLOWED_ACE.SidStart.offset
                sid_map[sid_addr] = sid_str
                ace_bufs.append(ace)

            class _FakeAdvapi:
                def GetNamedSecurityInfoW(
                    self, path, _obj_type, _sec_info, ppsid_owner, _ppsid_group, ppdacl, _ppsacl, ppsd
                ):
                    sd_buf = ctypes.create_string_buffer(16)
                    allocated_sd_bufs.append(sd_buf)
                    if ppsid_owner is not None:
                        eff_owner = owner_by_path.get(path, owner_sid) if owner_by_path else owner_sid
                        obuf = ctypes.create_string_buffer(8)
                        allocated_sd_bufs.append(obuf)
                        oaddr = ctypes.addressof(obuf)
                        sid_map[oaddr] = eff_owner
                        ctypes.cast(ppsid_owner, ctypes.POINTER(ctypes.c_void_p)).contents.value = oaddr
                    ctypes.cast(ppdacl, ctypes.POINTER(ctypes.c_void_p)).contents.value = acl_addr
                    ctypes.cast(ppsd, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(sd_buf)
                    return 0

                def GetAce(self, _dacl, idx, ppace):
                    ctypes.cast(ppace, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(ace_bufs[idx])
                    return 1

                def ConvertSidToStringSidW(self, sid_ptr, ppstr):
                    addr = sid_ptr.value if hasattr(sid_ptr, "value") else int(sid_ptr)
                    text = sid_map[addr]
                    buf = ctypes.create_unicode_buffer(text)
                    str_bufs.append(buf)
                    ctypes.cast(ppstr, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(buf)
                    return 1

            class _FakeKernel:
                def LocalFree(self, ptr):
                    val = ptr.value if hasattr(ptr, "value") else int(ptr)
                    freed_ptrs.append(val)
                    return 0

            def _fake_lstat(p):
                attrs = 0x400 if (reparse_at and p == reparse_at) else 0
                return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_file_attributes=attrs)

            target_path = os.path.join(self.tmpdir.name, "ProgramFiles", "Python312", "python.exe")
            with mock.patch("os.lstat", side_effect=_fake_lstat), mock.patch.dict(
                os.environ, {"LOCALAPPDATA": os.path.join(self.tmpdir.name, "NoMatch")}
            ):
                ok = doctor_mod._check_windows_python_root_chain(
                    target_path,
                    advapi32=_FakeAdvapi(),
                    kernel32=_FakeKernel(),
                    resolve_service=False,
                )
            # Only the 16-byte security descriptor buffers are freed via LocalFree
            expected_sd_ptrs = [ctypes.addressof(b) for b in allocated_sd_bufs if len(b) == 16]
            expected_str_ptrs = [ctypes.addressof(b) for b in str_bufs]
            for ptr in expected_sd_ptrs + expected_str_ptrs:
                self.assertIn(ptr, freed_ptrs)
            return ok, freed_ptrs

        # PASS: trusted owner + ACCESS_DENIED_ACE for Users (ignored) + read-only ACCESS_ALLOWED_ACE
        ok_pass, freed_pass = _run_security_mock(
            "S-1-5-32-544",
            [
                (0x01, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-32-545"),  # ACCESS_DENIED_ACE ignored
                (0x00, 0, 0x001200A9, "S-1-5-32-545"),                     # Read+Execute only
                (0x00, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-18"),      # SYSTEM write allowed
            ],
        )
        self.assertTrue(ok_pass)
        self.assertTrue(freed_pass)

        # PASS: trusted write SIDs allowed (SYSTEM, Administrators, TrustedInstaller)
        for trusted_sid in (
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        ):
            with self.subTest(trusted_sid=trusted_sid):
                ok_trusted, _ = _run_security_mock(
                    "S-1-5-32-544",
                    [(0x00, 0, doctor_mod._WRITE_ACCESS_MASK, trusted_sid)],
                )
                self.assertTrue(ok_trusted)

        # PASS: INHERIT_ONLY_ACE (0x08) skipped even for unlisted SID
        ok_io, _ = _run_security_mock(
            "S-1-5-32-544",
            [(0x00, doctor_mod._INHERIT_ONLY_ACE, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-21-1000-2000-3000-1001")],
        )
        self.assertTrue(ok_io)

        # FAIL: ACCESS_ALLOWED_OBJECT_ACE_TYPE (0x05) fails closed
        ok_obj, _ = _run_security_mock(
            "S-1-5-32-544",
            [(0x05, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-18")],
        )
        self.assertFalse(ok_obj)

        # FAIL: ACCESS_ALLOWED_ACE granting write or FILE_DELETE_CHILD to untrusted/unlisted SIDs
        for bad_sid in (
            "S-1-5-32-545",
            "S-1-5-11",
            "S-1-1-0",
            "S-1-5-4",
            "S-1-5-21-1000-2000-3000-1001",
        ):
            with self.subTest(bad_sid=bad_sid, mask="FILE_WRITE_DATA"):
                ok_bad, _ = _run_security_mock(
                    "S-1-5-18",
                    [(0x00, 0, 0x00000002, bad_sid)],
                )
                self.assertFalse(ok_bad)
            with self.subTest(bad_sid=bad_sid, mask="FILE_DELETE_CHILD"):
                ok_dc, _ = _run_security_mock(
                    "S-1-5-18",
                    [(0x00, 0, 0x00000040, bad_sid)],
                )
                self.assertFalse(ok_dc)

        # FAIL: untrusted owner SID on target file
        ok_owner, _ = _run_security_mock("S-1-5-32-545", [])
        self.assertFalse(ok_owner)

        # FAIL: trusted target file owner, but untrusted parent directory owner SID
        parent_dir = os.path.join(self.tmpdir.name, "ProgramFiles", "Python312")
        ok_parent_owner, _ = _run_security_mock(
            "S-1-5-32-544",
            [],
            owner_by_path={parent_dir: "S-1-5-32-545"},
        )
        self.assertFalse(ok_parent_owner)

        # FAIL: reparse point on target file
        target_path = os.path.join(self.tmpdir.name, "ProgramFiles", "Python312", "python.exe")
        ok_rep, _ = _run_security_mock("S-1-5-32-544", [], reparse_at=target_path)
        self.assertFalse(ok_rep)

        # FAIL-CLOSED: sc.exe qc failure returns False when no explicit python_bin is given
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            doctor_mod, "_resolve_windows_python_bin", return_value=None
        ):
            self.assertFalse(doctor_mod.check_python_root_chain())

    def test_windows_system_exe_resolution_and_edge_cases(self) -> None:
        fake_sys_dir = os.path.join(self.tmpdir.name, "System32")
        expected_exe = os.path.join(fake_sys_dir, "sc.exe")

        def _make_fake_kernel(responses: list[tuple[int, str]]):
            calls: list[int] = []

            def _get_sys_dir(buf, size):
                idx = len(calls)
                calls.append(size)
                length, text = responses[idx]
                if text:
                    buf.value = text
                return length

            fake_k32 = types.SimpleNamespace(GetSystemDirectoryW=_get_sys_dir)
            return fake_k32, calls

        # Normal return
        fake_k32, calls = _make_fake_kernel([(len(fake_sys_dir), fake_sys_dir)])
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            doctor_mod.ctypes, "WinDLL", return_value=fake_k32, create=True
        ) as mock_windll, mock.patch("os.path.isfile", return_value=True):
            self.assertEqual(doctor_mod._windows_system_exe("sc.exe"), expected_exe)
            mock_windll.assert_called_once_with("kernel32", use_last_error=True)
            self.assertEqual(calls, [260])

        # Buffer growth retry when length >= len(buf)
        fake_k32, calls = _make_fake_kernel([(300, ""), (len(fake_sys_dir), fake_sys_dir)])
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            doctor_mod.ctypes, "WinDLL", return_value=fake_k32, create=True
        ), mock.patch("os.path.isfile", return_value=True):
            self.assertEqual(doctor_mod._windows_system_exe("sc.exe"), expected_exe)
            self.assertEqual(calls, [260, 301])

        # length == 0 fails closed
        fake_k32, _ = _make_fake_kernel([(0, "")])
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            doctor_mod.ctypes, "WinDLL", return_value=fake_k32, create=True
        ), mock.patch("os.path.isfile", return_value=True):
            self.assertIsNone(doctor_mod._windows_system_exe("sc.exe"))

        # Missing target executable fails closed
        fake_k32, _ = _make_fake_kernel([(len(fake_sys_dir), fake_sys_dir)])
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            doctor_mod.ctypes, "WinDLL", return_value=fake_k32, create=True
        ), mock.patch("os.path.isfile", return_value=False):
            self.assertIsNone(doctor_mod._windows_system_exe("sc.exe"))

    def test_resolve_windows_python_bin_uses_absolute_system32_sc_exe(self) -> None:
        abs_sc = r"C:\Windows\System32\sc.exe"
        sc_out = (
            "[SC] QueryServiceConfig SUCCESS\n"
            '        BINARY_PATH_NAME   : "C:\\Program Files\\Python312\\python.exe" -I -B '
            '"C:\\Program Files\\mail-keygate\\win_service.py"\n'
        )
        fake_res = types.SimpleNamespace(returncode=0, stdout=sc_out)
        with mock.patch.object(
            doctor_mod, "_windows_system_exe", return_value=abs_sc
        ) as mock_sys_exe, mock.patch.object(
            doctor_mod.subprocess, "run", return_value=fake_res
        ) as mock_run:
            result = doctor_mod._resolve_windows_python_bin()
            self.assertEqual(result, r"C:\Program Files\Python312\python.exe")
            mock_sys_exe.assert_called_once_with("sc.exe")
            mock_run.assert_called_once()
            self.assertEqual(mock_run.call_args.args[0], [abs_sc, "qc", doctor_mod.SERVICE_NAME])
            self.assertEqual(mock_run.call_args.kwargs.get("errors"), "replace")

        with mock.patch.object(
            doctor_mod, "_windows_system_exe", return_value=None
        ) as mock_sys_exe, mock.patch.object(
            doctor_mod.subprocess, "run"
        ) as mock_run:
            self.assertIsNone(doctor_mod._resolve_windows_python_bin())
            mock_sys_exe.assert_called_once_with("sc.exe")
            mock_run.assert_not_called()

    def test_foreign_route_unreachable_exits_2(self) -> None:
        closed_port = _free_port()
        r_down = _run_doctor(["--foreign-route", "--port", str(closed_port)])
        self.assertEqual(r_down.returncode, 2)
        self.assertIn("FAIL:", r_down.stdout)


if __name__ == "__main__":
    unittest.main()
