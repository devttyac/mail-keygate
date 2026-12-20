from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
LINUX_SCRIPTS_DIR = os.path.join(SCRIPTS_DIR, "linux")
WINDOWS_SCRIPTS_DIR = os.path.join(SCRIPTS_DIR, "windows")
PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"
ALL_SCRIPTS = [
    os.path.join(SCRIPTS_DIR, "install.sh"),
    os.path.join(SCRIPTS_DIR, "set-key.sh"),
    os.path.join(SCRIPTS_DIR, "uninstall.sh"),
    os.path.join(LINUX_SCRIPTS_DIR, "install.sh"),
    os.path.join(LINUX_SCRIPTS_DIR, "set-key.sh"),
    os.path.join(LINUX_SCRIPTS_DIR, "uninstall.sh"),
]
WINDOWS_SCRIPTS = [
    os.path.join(WINDOWS_SCRIPTS_DIR, "install.ps1"),
    os.path.join(WINDOWS_SCRIPTS_DIR, "set-key.ps1"),
    os.path.join(WINDOWS_SCRIPTS_DIR, "uninstall.ps1"),
]


def _is_macos_sandboxed() -> bool:
    if sys.platform != "darwin":
        return False
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    return libc.sandbox_check(os.getpid(), None, 0) != 0


class TestLifecycleScripts(unittest.TestCase):
    def test_bash_syntax_all_six_scripts(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX bash syntax test runs on macOS/Linux")
        res = subprocess.run(["/bin/bash", "-n"] + ALL_SCRIPTS, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_inline_python_snippets_compile_on_python39(self) -> None:
        for script_path in (
            os.path.join(SCRIPTS_DIR, "install.sh"),
            os.path.join(SCRIPTS_DIR, "set-key.sh"),
            os.path.join(SCRIPTS_DIR, "uninstall.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "install.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "set-key.sh"),
        ):
            with open(script_path, "r", encoding="utf-8") as f:
                text = f.read()
            blocks = re.findall(r"-I\s+-c\s+'(.*?)'", text, flags=re.DOTALL)
            self.assertTrue(blocks, f"expected inline python3 -I -c snippet in {script_path}")
            for idx, code in enumerate(blocks):
                res = subprocess.run(
                    [PYTHON_BIN, "-I", "-c", "import sys; compile(sys.stdin.read(), '<inline>', 'exec')"],
                    input=code,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{script_path} block {idx}: {res.stderr}")

    def test_all_scripts_reject_dirty_env(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX bash env test runs on macOS/Linux")
        dirty_env = {"EVIL_INJECTED_VAR": "1"}
        for script_path in ALL_SCRIPTS:
            with self.subTest(script=os.path.relpath(script_path, REPO_ROOT)):
                res = subprocess.run(
                    ["/bin/bash", "--noprofile", "--norc", script_path],
                    env=dirty_env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("environment variable", res.stderr.lower())

    def test_install_and_uninstall_reject_non_tty(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX bash tty test runs on macOS/Linux")
        for script_path in (
            os.path.join(SCRIPTS_DIR, "install.sh"),
            os.path.join(SCRIPTS_DIR, "uninstall.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "install.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "uninstall.sh"),
        ):
            with self.subTest(script=os.path.relpath(script_path, REPO_ROOT)):
                res = subprocess.run(
                    ["/bin/bash", "--noprofile", "--norc", script_path],
                    env={},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertTrue(
                    "terminal" in res.stderr.lower() or "installed copy exists" in res.stderr.lower(),
                    res.stderr,
                )

    def test_install_rejects_unknown_argument(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX bash arg test runs on macOS/Linux")
        for script_path in (
            os.path.join(SCRIPTS_DIR, "install.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "install.sh"),
        ):
            res = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", script_path, "--bogus"],
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("unknown argument", res.stderr.lower())

    def test_set_key_contracts_and_min_key_len(self) -> None:
        for script_path in (
            os.path.join(SCRIPTS_DIR, "set-key.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "set-key.sh"),
        ):
            with open(script_path, "r", encoding="utf-8") as f:
                text = f.read()
            self.assertIn("--key-file", text)
            self.assertIn("--accounts-for-key", text)
            self.assertIn("--list-keys", text)
            self.assertIn("read -rs", text)
            self.assertIn("len(s) < 12", text)
            self.assertIn("accounts", text)

            if sys.platform != "win32":
                res = subprocess.run(
                    ["/bin/bash", "--noprofile", "--norc", script_path],
                    env={},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 2)
                self.assertIn("usage", res.stderr.lower())

    def test_installers_include_all_runtime_modules_including_redact(self) -> None:
        expected_py = {
            "__init__.py",
            "config.py",
            "redact.py",
            "imap_client.py",
            "smtp_client.py",
            "server.py",
            "client.py",
            "doctor.py",
        }
        for script_path in (
            os.path.join(SCRIPTS_DIR, "install.sh"),
            os.path.join(LINUX_SCRIPTS_DIR, "install.sh"),
        ):
            with open(script_path, "r", encoding="utf-8") as f:
                text = f.read()
            for fname in expected_py:
                self.assertIn(fname, text, f"{fname} missing from {script_path}")

    def test_systemd_unit_hardening_directives_present(self) -> None:
        linux_install = os.path.join(LINUX_SCRIPTS_DIR, "install.sh")
        with open(linux_install, "r", encoding="utf-8") as f:
            text = f.read()
        m = re.search(r'tee "\$STAGING/\$UNIT_NAME".*?<<EOF.*?\n(.*?)\nEOF', text, flags=re.DOTALL)
        self.assertIsNotNone(m, "missing systemd unit heredoc")
        unit = m.group(1)
        required_lines = [
            "User=$USER_NAME",
            "Group=$USER_NAME",
            "ExecStart=$PYTHON_BIN -I -B $DIR/server.py",
            "Restart=on-failure",
            "UMask=0077",
            "StandardOutput=journal",
            "StandardError=journal",
            "SyslogIdentifier=mail-keygate",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "RestrictNamespaces=yes",
            "LockPersonality=yes",
            "MemoryDenyWriteExecute=yes",
            "ReadOnlyPaths=$ETC_DIR $DIR",
        ]
        for req in required_lines:
            self.assertIn(req, unit, f"missing systemd directive: {req}")

    def test_platform_install_preflight_only_and_refusals(self) -> None:
        if sys.platform == "darwin":
            if _is_macos_sandboxed():
                self.skipTest("OS sandbox active; skipping unsandboxed macOS preflight test")
            installer = os.path.join(SCRIPTS_DIR, "install.sh")
            expected_chain_label = "(root:wheel)"
            expected_script_prefix = "scripts"
        elif sys.platform.startswith("linux"):
            installer = os.path.join(LINUX_SCRIPTS_DIR, "install.sh")
            expected_chain_label = "(root:root)"
            expected_script_prefix = "scripts/linux"
        else:
            self.skipTest(f"unsupported platform: {sys.platform}")
            return

        res = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", installer, "--preflight-only"],
            env={},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"Python interpreter: /usr/bin/python3 {expected_chain_label}", res.stdout)
        for rel in (
            "src/__init__.py",
            "src/config.py",
            "src/redact.py",
            "src/imap_client.py",
            "src/smtp_client.py",
            "src/server.py",
            "src/client.py",
            "src/doctor.py",
            f"{expected_script_prefix}/install.sh",
            f"{expected_script_prefix}/set-key.sh",
            f"{expected_script_prefix}/uninstall.sh",
        ):
            self.assertRegex(res.stdout, rf"[0-9a-f]{{64}}\s+{re.escape(rel)}")

        with tempfile.TemporaryDirectory() as td:
            bad_cfg = os.path.join(td, "bad.json")
            with open(bad_cfg, "w", encoding="utf-8") as f:
                json.dump({"port": 4196, "accounts": {}, "profiles": {}}, f)

            link_cfg = os.path.join(td, "link.json")
            os.symlink(bad_cfg, link_cfg)

            r_sym = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", installer, "--preflight-only", "--config", link_cfg],
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_sym.returncode, 0)
            self.assertIn("symlink refused", r_sym.stderr.lower())

            r_bad = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", installer, "--preflight-only", "--config", bad_cfg],
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn("failed validation", r_bad.stderr.lower())

            out_of_range_port_cfg = os.path.join(td, "out_of_range_port.json")
            with open(out_of_range_port_cfg, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "port": 70000,
                        "accounts": {
                            "acc": {
                                "username": "a@example.com",
                                "imap": {"host": "imap.example.com", "port": 993},
                            }
                        },
                        "profiles": {
                            "prof": {
                                "account": "acc",
                                "imap_read": {"allowed_folders": ["INBOX"]},
                            }
                        },
                    },
                    f,
                )
            r_port = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", installer, "--preflight-only", "--config", out_of_range_port_cfg],
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_port.returncode, 0)
            self.assertIn("failed validation", r_port.stderr.lower())

    def test_windows_powershell_scripts_security_contracts(self) -> None:
        for script_path in WINDOWS_SCRIPTS:
            self.assertTrue(os.path.isfile(script_path), f"missing {script_path}")
            with open(script_path, "r", encoding="utf-8") as f:
                text = f.read()
            self.assertIn("#Requires -RunAsAdministrator", text, script_path)
            self.assertIn("Set-StrictMode -Version Latest", text, script_path)
            self.assertIn("$ErrorActionPreference = 'Stop'", text, script_path)
            self.assertIn("GetFolderPath", text, script_path)
            self.assertIn("SpecialFolder]::System", text, script_path)
            self.assertIn("$ScExe", text, script_path)
            self.assertNotIn("Invoke-Expression", text, script_path)
            self.assertNotIn("Write-Host", text, script_path)
            self.assertNotIn("$psi.FileName = 'sc.exe'", text, script_path)
            self.assertNotIn("& sc.exe", text, script_path)
            self.assertNotIn("& icacls.exe", text, script_path)

        with open(os.path.join(WINDOWS_SCRIPTS_DIR, "install.ps1"), "r", encoding="utf-8") as f:
            install_text = f.read()
        self.assertIn("$IcaclsExe", install_text)
        self.assertIn("/inheritance:r", install_text)
        self.assertIn("/setowner", install_text)
        self.assertIn("*S-1-5-32-544", install_text)
        self.assertIn("*S-1-5-18", install_text)
        self.assertIn("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", install_text)
        self.assertIn("$TrustedWriteSids -notcontains $sid", install_text)
        self.assertNotIn("$UntrustedWriteSids", install_text)
        self.assertNotIn("'S-1-5-4'", install_text)
        self.assertIn("PropagationFlags]::InheritOnly", install_text)
        self.assertIn("NT SERVICE\\", install_text)
        self.assertIn("Assert-NoReparsePoint", install_text)
        self.assertIn("Get-PathChain", install_text)
        self.assertIn("Assert-NoUntrustedWriteAce", install_text)
        self.assertIn("Write-Utf8NoBomFile", install_text)
        self.assertNotIn("Set-Utf8NoBomFile", install_text)
        self.assertIn("windowsapps", install_text.lower())
        self.assertIn("LOCALAPPDATA", install_text)
        self.assertIn("binPath=", install_text)
        self.assertIn("-I -B", install_text)
        self.assertIn("Get-FileHash", install_text)
        self.assertIn("SHA256", install_text)
        self.assertIn("-PreflightOnly", install_text)
        self.assertIn("doctor.py", install_text)
        self.assertIn("--all", install_text)
        self.assertIn("win_service.py", install_text)
        self.assertIn("policies.json", install_text)
        self.assertIn("canary.key", install_text)
        self.assertIn("throw \"STOP: Post-install verification doctor.py --all failed", install_text)

        with open(os.path.join(WINDOWS_SCRIPTS_DIR, "set-key.ps1"), "r", encoding="utf-8") as f:
            set_key_text = f.read()
        self.assertIn("$IcaclsExe", set_key_text)
        self.assertIn("$ScExe qc", set_key_text)
        self.assertIn("[System.IO.File]::Replace($tmpPath, $finalPath, [NullString]::Value)", set_key_text)
        self.assertIsNone(
            re.search(r"File\]::Replace\([^)]*\$null\s*\)", set_key_text),
            "File::Replace must use [NullString]::Value, never PowerShell $null",
        )
        replace_idx = set_key_text.index("[System.IO.File]::Replace($tmpPath, $finalPath, [NullString]::Value)")
        self.assertIn("Invoke-IcaclsChecked", set_key_text[:replace_idx])
        self.assertIn("Invoke-IcaclsChecked", set_key_text[replace_idx:])
        exists_block = set_key_text[set_key_text.index("if (Test-Path -LiteralPath $finalPath) {"):]
        pre_replace_segment = exists_block[:exists_block.index("[System.IO.File]::Replace(")]
        post_replace_segment = exists_block[
            exists_block.index("[System.IO.File]::Replace("):exists_block.index("else {")
        ]
        self.assertIn("Invoke-IcaclsChecked", pre_replace_segment)
        self.assertIn("$finalPath", pre_replace_segment)
        self.assertIn("Invoke-IcaclsChecked", post_replace_segment)
        self.assertIn("[System.IO.File]::Move(", set_key_text)
        self.assertNotIn("Get-Command -Name 'python.exe'", set_key_text)
        self.assertIn("Assert-NoReparsePoint", set_key_text)
        self.assertIn("Get-PathChain", set_key_text)
        self.assertIn("Assert-NoUntrustedWriteAce -Path $KeysDir", set_key_text)
        self.assertLess(
            set_key_text.index("Assert-TrustedOwnerSid -Path $KeysDir"),
            set_key_text.index("Assert-NoUntrustedWriteAce -Path $KeysDir"),
        )
        self.assertLess(
            set_key_text.index("Assert-NoUntrustedWriteAce -Path $KeysDir"),
            set_key_text.index("$tmpPath = Join-Path $KeysDir"),
        )
        self.assertIn("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", set_key_text)
        self.assertIn("$TrustedWriteSids -notcontains $sid", set_key_text)
        self.assertNotIn("$UntrustedWriteSids", set_key_text)
        self.assertNotIn("'S-1-5-4'", set_key_text)
        self.assertIn("PropagationFlags]::InheritOnly", set_key_text)
        self.assertIn("--key-file", set_key_text)
        self.assertIn("-AsSecureString", set_key_text)
        self.assertIn("ZeroFreeBSTR", set_key_text)
        self.assertIn("$secureInput.Dispose()", set_key_text)
        self.assertIn("/inheritance:r", set_key_text)
        self.assertIn("*S-1-5-18", set_key_text)
        self.assertIn("*S-1-5-32-544", set_key_text)
        self.assertIn("$MinKeyLen = 12", set_key_text)

        with open(os.path.join(WINDOWS_SCRIPTS_DIR, "uninstall.ps1"), "r", encoding="utf-8") as f:
            uninstall_text = f.read()
        self.assertIn("$ScExe delete", uninstall_text)
        self.assertIn("Assert-NoReparsePoint", uninstall_text)
        self.assertIn("Assert-TrustedOwnerSid", uninstall_text)
        self.assertIn("Assert-TrustedOwnerSid -Path $InstallDir", uninstall_text)
        self.assertIn("Assert-TrustedOwnerSid -Path $DataDir", uninstall_text)
        self.assertIn("Get-ChildItem -LiteralPath $Path -Recurse -Force -Attributes ReparsePoint", uninstall_text)
        self.assertIn("Assert-NoDescendantReparsePoint -Path $InstallDir", uninstall_text)
        self.assertIn("Assert-NoDescendantReparsePoint -Path $DataDir", uninstall_text)
        self.assertLess(
            uninstall_text.index("Assert-TrustedOwnerSid -Path $InstallDir"),
            uninstall_text.index("Remove-Item -LiteralPath $InstallDir -Recurse -Force"),
        )
        self.assertLess(
            uninstall_text.index("Assert-NoDescendantReparsePoint -Path $InstallDir"),
            uninstall_text.index("Remove-Item -LiteralPath $InstallDir -Recurse -Force"),
        )
        self.assertLess(
            uninstall_text.index("Assert-TrustedOwnerSid -Path $DataDir"),
            uninstall_text.index("Remove-Item -LiteralPath $DataDir -Recurse -Force"),
        )
        self.assertLess(
            uninstall_text.index("Assert-NoDescendantReparsePoint -Path $DataDir"),
            uninstall_text.index("Remove-Item -LiteralPath $DataDir -Recurse -Force"),
        )
        self.assertIn("RemoveData", uninstall_text)


if __name__ == "__main__":
    unittest.main()
