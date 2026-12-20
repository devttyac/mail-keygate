#!/usr/bin/python3
from __future__ import annotations

"""Self-check and security verification CLI for mail-keygate.

Modes:
  --intruder        (must_block, exit 1): direct read of canary.key must fail with PermissionError
  --foreign-route   (must_block, exit 1): POST /v1/profiles/unregistered/imap/fetch must return HTTP 403
  --trusted-health  (must_pass,  exit 0): GET /v1/canary/status must return HTTP 200 {"status": "present"}
  --python-chain    (must_pass,  exit 0): /usr/bin/python3 symlink chain must be root:wheel / root:root
  --all             runs all 4 checks; prints RESULT: PASS and exits 0 iff every check passes.

Uses ProxyHandler({}) exclusively so ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY cannot spoof checks.
Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import argparse
import ctypes
import json
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if __package__:
    from . import config as cfg_mod
else:
    import config as cfg_mod  # noqa: E402

DEFAULT_CANARY_PATH = os.path.join(cfg_mod.DEFAULT_KEY_DIR, cfg_mod.CANARY_KEY_FILE)
DEFAULT_PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"
SERVICE_NAME = "mail-keygate"
TIMEOUT = 5

# Windows security constants (WinNT.h / AccCtrl.h)
_TRUSTED_OWNER_SIDS = frozenset({
    "S-1-5-32-544",  # Administrators
    "S-1-5-18",      # SYSTEM
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
})
_TRUSTED_WRITE_SIDS = _TRUSTED_OWNER_SIDS
_WRITE_ACCESS_MASK = (
    0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
    | 0x00000002  # FILE_WRITE_DATA
    | 0x00000004  # FILE_APPEND_DATA
    | 0x00000040  # FILE_DELETE_CHILD
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
)
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_ACCESS_ALLOWED_ACE_TYPE = 0x00
_ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05
_INHERIT_ONLY_ACE = 0x08
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class _ACL(ctypes.Structure):
    _fields_ = [
        ("AclRevision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("AclSize", ctypes.c_uint16),
        ("AceCount", ctypes.c_uint16),
        ("Sbz2", ctypes.c_uint16),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_uint16),
    ]


class _ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [
        ("Header", _ACE_HEADER),
        ("Mask", ctypes.c_uint32),
        ("SidStart", ctypes.c_uint32),
    ]


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check_intruder(canary_path: str) -> int:
    try:
        with open(canary_path, "rb"):
            print("FAIL: readable")
            return 0
    except PermissionError:
        print("BLOCKED: READ-DENIED")
        return 1
    except FileNotFoundError:
        print("FAIL: not installed")
        return 2
    except OSError as exc:
        print(f"FAIL: os-error {exc.errno}")
        return 2


def check_foreign_route(base_url: str) -> int:
    req = urllib.request.Request(
        f"{base_url}/v1/profiles/unregistered/imap/fetch",
        data=b"{}",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            print(f"FAIL: HTTP {resp.status}")
            return 2
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            print("BLOCKED: refused")
            return 1
        print(f"FAIL: HTTP {exc.code}")
        return 2
    except urllib.error.URLError as exc:
        print(f"FAIL: unreachable ({exc.reason})")
        return 2
    except OSError as exc:
        print(f"FAIL: os-error ({exc})")
        return 2


def check_trusted_health(base_url: str) -> int:
    req = urllib.request.Request(f"{base_url}/v1/canary/status", method="GET")
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            body = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
            if resp.status == 200 and isinstance(body, dict) and body.get("status") == "present":
                print("PASS: present")
                return 0
            print(f"FAIL: unexpected response {resp.status}")
            return 1
    except urllib.error.HTTPError as exc:
        print(f"FAIL: HTTP {exc.code}")
        return 1
    except urllib.error.URLError as exc:
        print(f"FAIL: unreachable ({exc.reason})")
        return 1
    except (ValueError, OSError) as exc:
        print(f"FAIL: {exc}")
        return 1


def _parse_service_binpath_exe(sc_output: str) -> str | None:
    """Extract the executable path from `sc.exe qc` BINARY_PATH_NAME output."""
    match = re.search(r"BINARY_PATH_NAME\s*:\s*(.+)", sc_output)
    if not match:
        return None
    raw = match.group(1).strip()
    if not raw:
        return None
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end <= 1:
            return None
        return raw[1:end].strip() or None
    return raw.split()[0].strip() or None


def _windows_system_exe(name: str) -> str | None:
    """Resolve an executable inside Windows System32 via GetSystemDirectoryW; fail closed."""
    if sys.platform != "win32":
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError):
        return None
    get_sys_dir = getattr(kernel32, "GetSystemDirectoryW", None)
    if get_sys_dir is None:
        return None
    get_sys_dir.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_sys_dir.restype = ctypes.c_uint
    buf = ctypes.create_unicode_buffer(260)
    length = get_sys_dir(buf, len(buf))
    if length == 0:
        return None
    if length >= len(buf):
        buf = ctypes.create_unicode_buffer(length + 1)
        length = get_sys_dir(buf, len(buf))
        if length == 0 or length >= len(buf):
            return None
    sys_dir = buf.value
    if not sys_dir:
        return None
    exe_path = os.path.join(sys_dir, name)
    if not os.path.isfile(exe_path):
        return None
    return exe_path


def _resolve_windows_python_bin() -> str | None:
    """Resolve target interpreter from registered service binPath; return None on failure."""
    sc_exe = _windows_system_exe("sc.exe")
    if not sc_exe:
        return None
    try:
        res = subprocess.run(
            [sc_exe, "qc", SERVICE_NAME],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=TIMEOUT,
        )
        if res.returncode == 0:
            return _parse_service_binpath_exe(res.stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _is_rejected_windows_python_path(path: str) -> bool:
    """Reject %LOCALAPPDATA% and WindowsApps App Execution Alias paths (case-insensitive)."""
    norm = os.path.normpath(path).lower()
    if "windowsapps" in norm:
        return True
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        lad_norm = os.path.normpath(local_app_data).lower().rstrip("\\/")
        if lad_norm and (norm == lad_norm or norm.startswith(lad_norm + "\\") or norm.startswith(lad_norm + "/")):
            return True
    return False


def _windows_path_chain(path: str) -> list[str]:
    """Return [path, parent, ..., root] for Windows path inspection."""
    cur = os.path.normpath(os.path.abspath(path))
    chain: list[str] = []
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return chain


def _is_reparse_or_symlink(path: str) -> bool:
    """Return True if path cannot be lstat'd or is a symlink or NTFS reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    return False


def _load_win32_security_libs() -> tuple[Any, Any]:
    """Load advapi32 and kernel32 with explicit argtypes/restypes (win32 only)."""
    if sys.platform != "win32":
        raise RuntimeError("Win32 security APIs are only available on Windows")
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint32

    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = ctypes.c_int

    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = ctypes.c_int

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return advapi32, kernel32


def _convert_sid_to_str(sid_ptr: Any, advapi32: Any, kernel32: Any) -> str | None:
    """Convert a Win32 PSID to string form, always freeing the allocated buffer via LocalFree."""
    str_ptr = ctypes.c_void_p()
    if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
        return None
    if not str_ptr.value:
        return None
    try:
        return ctypes.wstring_at(str_ptr.value)
    finally:
        kernel32.LocalFree(str_ptr)


def _inspect_windows_path_security(
    path: str,
    advapi32: Any,
    kernel32: Any,
    *,
    check_owner: bool,
) -> bool:
    """Verify owner SID (when check_owner=True) and DACL ACCESS_ALLOWED_ACE masks."""
    p_owner_sid = ctypes.c_void_p()
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()

    sec_info = _DACL_SECURITY_INFORMATION | (_OWNER_SECURITY_INFORMATION if check_owner else 0)
    rc = advapi32.GetNamedSecurityInfoW(
        path,
        _SE_FILE_OBJECT,
        sec_info,
        ctypes.byref(p_owner_sid) if check_owner else None,
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if rc != 0 or not p_sd.value:
        if p_sd.value:
            kernel32.LocalFree(p_sd)
        return False

    try:
        if check_owner:
            if not p_owner_sid.value:
                return False
            owner_sid = _convert_sid_to_str(p_owner_sid, advapi32, kernel32)
            if owner_sid not in _TRUSTED_OWNER_SIDS:
                return False

        # NULL DACL grants full access to Everyone -> fail closed.
        if not p_dacl.value:
            return False

        acl_header = ctypes.cast(p_dacl.value, ctypes.POINTER(_ACL)).contents
        ace_count = int(acl_header.AceCount)
        for idx in range(ace_count):
            p_ace = ctypes.c_void_p()
            if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                return False
            header = ctypes.cast(p_ace.value, ctypes.POINTER(_ACE_HEADER)).contents
            if header.AceType == _ACCESS_ALLOWED_OBJECT_ACE_TYPE:
                return False
            if header.AceType != _ACCESS_ALLOWED_ACE_TYPE:
                continue
            if header.AceFlags & _INHERIT_ONLY_ACE:
                continue
            ace = ctypes.cast(p_ace.value, ctypes.POINTER(_ACCESS_ALLOWED_ACE)).contents
            if not (ace.Mask & _WRITE_ACCESS_MASK):
                continue
            sid_addr = p_ace.value + _ACCESS_ALLOWED_ACE.SidStart.offset
            sid_str = _convert_sid_to_str(ctypes.c_void_p(sid_addr), advapi32, kernel32)
            if sid_str is None:
                return False
            if sid_str not in _TRUSTED_WRITE_SIDS:
                return False
        return True
    finally:
        kernel32.LocalFree(p_sd)


def _check_windows_python_root_chain(
    python_bin: str | None = None,
    *,
    advapi32: Any = None,
    kernel32: Any = None,
    resolve_service: bool | None = None,
) -> bool:
    """5-step Windows interpreter chain verification (fail-closed on missing service binPath)."""
    should_resolve = (python_bin is None) if resolve_service is None else resolve_service
    target = _resolve_windows_python_bin() if should_resolve else python_bin
    if not target or _is_rejected_windows_python_path(target):
        return False

    chain = _windows_path_chain(target)
    if not chain:
        return False

    for comp in chain:
        if _is_reparse_or_symlink(comp):
            return False

    if advapi32 is None or kernel32 is None:
        advapi32, kernel32 = _load_win32_security_libs()

    for idx, comp in enumerate(chain):
        _, tail = os.path.splitdrive(comp)
        if idx > 0 and tail in ("\\", "/", ""):
            # Standard Windows NTFS grants Users CreateFolders on the volume root itself.
            continue
        if not _inspect_windows_path_security(comp, advapi32, kernel32, check_owner=True):
            return False
    return True


def check_python_root_chain(python_bin: str | None = None) -> bool:
    """Verify interpreter ownership, reparse/symlink chain, and write permissions."""
    if sys.platform == "win32":
        return _check_windows_python_root_chain(python_bin)
    cur = DEFAULT_PYTHON_BIN if python_bin is None else python_bin
    seen: set[str] = set()
    while True:
        if cur in seen:
            return False
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if st.st_uid != 0 or st.st_gid != 0:
            return False
        if not stat.S_ISLNK(st.st_mode) and (st.st_mode & 0o022):
            return False
        if not stat.S_ISLNK(st.st_mode):
            return True
        target = os.readlink(cur)
        cur = target if os.path.isabs(target) else os.path.normpath(os.path.join(os.path.dirname(cur), target))


def check_python_chain(python_bin: str | None = None) -> int:
    if sys.platform == "win32":
        root_label = "Administrators/SYSTEM"
    elif sys.platform == "darwin":
        root_label = "root:wheel"
    else:
        root_label = "root:root"
    if check_python_root_chain(python_bin):
        print(f"PASS: {root_label}")
        return 0
    print("FAIL: non-root or writable interpreter chain")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mail-keygate security self-check")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--intruder", action="store_true", help="Verify interactive user cannot read canary key")
    group.add_argument("--foreign-route", action="store_true", help="Verify unregistered profile returns HTTP 403")
    group.add_argument("--trusted-health", action="store_true", help="Verify daemon can read its own canary key")
    group.add_argument("--python-chain", action="store_true", help="Verify /usr/bin/python3 root ownership chain")
    group.add_argument("--all", action="store_true", help="Run all four security and health checks")
    parser.add_argument("--port", type=int, default=None, help="Override target port")
    parser.add_argument("--config", default=None, help="Path to policies.json")
    parser.add_argument("--canary-path", default=DEFAULT_CANARY_PATH, help="Path to canary.key")
    args = parser.parse_args(argv)

    try:
        port = cfg_mod.resolve_port(args.config, cli_port=args.port)
    except cfg_mod.ConfigError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    base_url = f"http://127.0.0.1:{port}"

    if args.intruder:
        return check_intruder(args.canary_path)
    if args.foreign_route:
        return check_foreign_route(base_url)
    if args.trusted_health:
        return check_trusted_health(base_url)
    if args.python_chain:
        return check_python_chain()

    # --all mode
    ok = True
    print("== mail-keygate doctor (--all)")
    print("  [1/4] --intruder       ", end="")
    if check_intruder(args.canary_path) != 1:
        ok = False
    print("  [2/4] --foreign-route  ", end="")
    if check_foreign_route(base_url) != 1:
        ok = False
    print("  [3/4] --trusted-health ", end="")
    if check_trusted_health(base_url) != 0:
        ok = False
    print("  [4/4] --python-chain   ", end="")
    if check_python_chain() != 0:
        ok = False
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
