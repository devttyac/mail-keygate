from __future__ import annotations

import copy
import http.client
import http.server
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
EXAMPLES_DIR = os.path.join(REPO_ROOT, "examples")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import client as client_mod  # noqa: E402
import config as cfg_mod  # noqa: E402
import server as srv_mod  # noqa: E402

VALID_TOKEN = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
WRONG_TOKEN = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"


def _write_token(path: str, content: bytes | str, mode: int = 0o440) -> None:
    if os.path.lexists(path) and not os.path.isdir(path):
        os.unlink(path)
    data = content.encode("ascii") if isinstance(content, str) else content
    with open(path, "wb") as f:
        f.write(data)
    if os.name == "posix":
        os.chmod(path, mode)


def _base_raw_cfg() -> dict:
    return {
        "port": 4196,
        "accounts": {
            "alerts": {
                "username": "alerts@example.com",
                "key_id": "mail-main",
                "imap": {"host": "imap.example.com", "port": 993},
                "smtp": {"host": "smtp.example.com", "port": 465},
            }
        },
        "profiles": {
            "reader-auth": {
                "account": "alerts",
                "caller_token_file": "reader.token",
                "imap_read": {
                    "allowed_folders": ["INBOX"],
                    "allow_list_folders": True,
                },
            },
            "reader-open": {
                "account": "alerts",
                "imap_read": {
                    "allowed_folders": ["INBOX"],
                    "allow_list_folders": True,
                },
            },
        },
    }


def _raw_http_post(
    port: int, path: str, headers: list[tuple[str, str]], body: bytes = b"{}"
) -> tuple[int, dict[str, str], dict]:
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    lines.append("Connection: close")
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body

    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(raw_req)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    full = b"".join(chunks)
    head, _, resp_body = full.partition(b"\r\n\r\n")
    head_lines = head.decode("latin-1").splitlines()
    status = int(head_lines[0].split()[1])
    resp_headers: dict[str, str] = {}
    for line in head_lines[1:]:
        name, _, val = line.partition(":")
        resp_headers[name.strip().lower()] = val.strip()
    return status, resp_headers, json.loads(resp_body.decode("utf-8"))


class TestCallerAuthConfig(unittest.TestCase):
    def test_valid_filenames_and_abs_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            abs_tok = os.path.join(tmpdir, "Agent-01.token")
            for val in ("a.token", "agent-01.token", "my_bot.v2.token", "a" * 64 + ".token", abs_tok):
                raw = copy.deepcopy(_base_raw_cfg())
                raw["profiles"]["reader-auth"]["caller_token_file"] = val
                norm = cfg_mod.validate_config(raw)
                self.assertEqual(norm["profiles"]["reader-auth"]["caller_token_file"], val)

    def test_omitted_caller_token_file_defaults_to_none(self) -> None:
        norm = cfg_mod.validate_config(_base_raw_cfg())
        self.assertIsNone(norm["profiles"]["reader-open"]["caller_token_file"])

    def test_invalid_caller_token_file_values_rejected(self) -> None:
        abs_traverse = os.path.join(os.path.abspath(os.sep), "etc", "mail-keygate", "..", "x.token")
        abs_dot = os.path.join(os.path.abspath(os.sep), "etc", ".", "x.token")
        abs_double = os.path.abspath(os.sep) + os.sep + "etc" + os.sep + "x.token"
        abs_bare = os.path.join(os.path.abspath(os.sep), ".token")
        invalid_values: list[object] = [
            "",
            "   ",
            " reader.token",
            "reader.token ",
            "../reader.token",
            "a..b.token",
            abs_traverse,
            abs_dot,
            abs_double,
            "\\\\server\\share\\x.token",
            abs_bare,
            "reader.token\n",
            "reader.token\r",
            "reader\x00.token",
            "reader\t.token",
            "reader\x7f.token",
            "reader.key",
            "reader",
            ".token",
            "Upper.token",
            "sub/reader.token",
            "a" * 65 + ".token",
            "caf\u00e9.token",
            123,
            None,
            True,
            ["reader.token"],
        ]
        for bad in invalid_values:
            with self.subTest(bad=bad):
                raw = copy.deepcopy(_base_raw_cfg())
                raw["profiles"]["reader-auth"]["caller_token_file"] = bad
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.validate_config(raw)

    def test_example_caller_auth_policy_validates(self) -> None:
        ex_path = os.path.join(EXAMPLES_DIR, "policies.caller-auth.json")
        cfg = cfg_mod.load_config(ex_path)
        prof = cfg["profiles"]["digest-sender"]
        self.assertEqual(prof["caller_token_file"], "digest-agent.token")


class TestCallerAuthServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key_dir = os.path.join(self.tmpdir.name, "keys")
        self.caller_dir = os.path.join(self.tmpdir.name, "callers")
        os.makedirs(self.key_dir)
        os.makedirs(self.caller_dir)

        with open(os.path.join(self.key_dir, "mail-main.key"), "w", encoding="utf-8") as f:
            f.write("valid-key-secret-123\n")
        _write_token(os.path.join(self.caller_dir, "reader.token"), VALID_TOKEN + "\n", 0o440)

        self.abs_token_path = os.path.join(self.caller_dir, "abs-caller.token")
        _write_token(self.abs_token_path, VALID_TOKEN + "\n", 0o440)

        raw = _base_raw_cfg()
        raw["profiles"]["reader-abs"] = {
            "account": "alerts",
            "caller_token_file": self.abs_token_path,
            "imap_read": {"allowed_folders": ["INBOX"], "allow_list_folders": True},
        }
        self.server = srv_mod.MailKeygateServer(
            ("127.0.0.1", 0),
            srv_mod.MailKeygateHandler,
            cfg=cfg_mod.validate_config(raw),
            key_dir=self.key_dir,
            caller_dir=self.caller_dir,
        )
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.tmpdir.cleanup()

    def _post(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {"Content-Type": "application/json"}
            if headers:
                hdrs.update(headers)
            conn.request("POST", path, body=b"{}", headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_missing_authorization_returns_401_with_www_authenticate(self) -> None:
        with mock.patch("imap_client.list_folders") as m_list:
            status, hdrs, body = self._post("/v1/profiles/reader-auth/imap/list-folders")
        self.assertEqual(status, 401)
        self.assertEqual(hdrs.get("www-authenticate"), "Bearer")
        self.assertEqual(body["error"], "unauthorized")
        m_list.assert_not_called()

    def test_malformed_authorization_headers_return_401(self) -> None:
        bad_header_sets = [
            [("Authorization", f"Basic {VALID_TOKEN}")],
            [("Authorization", "Bearer")],
            [("Authorization", "Bearer ")],
            [("Authorization", f"Bearer  {VALID_TOKEN}")],
            [("Authorization", f"Bearer {VALID_TOKEN} ")],
            [("Authorization", f"Bearer {VALID_TOKEN} extra")],
            [("Authorization", f"Bearer {VALID_TOKEN}\t")],
            [("Authorization", f"Bearer {VALID_TOKEN}"), ("Authorization", f"Bearer {VALID_TOKEN}")],
        ]
        for hdrs in bad_header_sets:
            with self.subTest(hdrs=hdrs):
                status, resp_hdrs, body = _raw_http_post(
                    self.port, "/v1/profiles/reader-auth/imap/list-folders", hdrs
                )
                self.assertEqual(status, 401)
                self.assertEqual(resp_hdrs.get("www-authenticate"), "Bearer")
                self.assertEqual(body["error"], "unauthorized")

    def test_wrong_token_returns_403_and_does_not_read_credentials(self) -> None:
        with mock.patch("redact.load_key_file") as m_key, mock.patch("imap_client.list_folders") as m_list:
            for candidate in (WRONG_TOKEN, "short-wrong-token"):
                status, _, body = self._post(
                    "/v1/profiles/reader-auth/imap/list-folders",
                    {"Authorization": f"Bearer {candidate}"},
                )
                self.assertEqual(status, 403)
                self.assertEqual(body["error"], "forbidden")
        m_key.assert_not_called()
        m_list.assert_not_called()

    def test_valid_token_returns_200_and_never_logs_token(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdout", buf),
            mock.patch("imap_client.list_folders", return_value={"folders": ["INBOX"]}) as m_list,
        ):
            for scheme in ("Bearer", "bearer", "BeArEr"):
                status, _, body = self._post(
                    "/v1/profiles/reader-auth/imap/list-folders",
                    {"Authorization": f"{scheme} {VALID_TOKEN}"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(body, {"folders": ["INBOX"]})
            status_abs, _, body_abs = self._post(
                "/v1/profiles/reader-abs/imap/list-folders",
                {"Authorization": f"Bearer {VALID_TOKEN}"},
            )
            self.assertEqual(status_abs, 200)
            self.assertEqual(body_abs, {"folders": ["INBOX"]})
        self.assertEqual(m_list.call_count, 4)
        self.assertNotIn(VALID_TOKEN, buf.getvalue())
        self.assertNotIn(VALID_TOKEN[:16], buf.getvalue())

    def test_token_file_failures_return_503_fail_closed(self) -> None:
        token_path = os.path.join(self.caller_dir, "reader.token")
        # 1. Missing token file
        os.unlink(token_path)
        with mock.patch("imap_client.list_folders") as m_list:
            status, _, body = self._post(
                "/v1/profiles/reader-auth/imap/list-folders",
                {"Authorization": f"Bearer {VALID_TOKEN}"},
            )
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "caller_auth_unavailable")
        m_list.assert_not_called()

        # 2. Undersized token file (<32 chars)
        _write_token(token_path, "a" * 31 + "\n", 0o440)
        status, _, body = self._post(
            "/v1/profiles/reader-auth/imap/list-folders",
            {"Authorization": f"Bearer {'a' * 31}"},
        )
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "caller_auth_unavailable")

        # 3. Token file containing embedded space / newline / NUL / non-ASCII
        for bad_bytes in (
            (VALID_TOKEN[:32] + " " + VALID_TOKEN[32:] + "\n").encode("ascii"),
            (VALID_TOKEN + "\n\n").encode("ascii"),
            (VALID_TOKEN + "\x00").encode("ascii"),
            b"\xff" * 40,
        ):
            _write_token(token_path, bad_bytes, 0o440)
            status, _, body = self._post(
                "/v1/profiles/reader-auth/imap/list-folders",
                {"Authorization": f"Bearer {VALID_TOKEN}"},
            )
            self.assertEqual(status, 503)
            self.assertEqual(body["error"], "caller_auth_unavailable")

        # 4. Symlink token file (POSIX)
        if hasattr(os, "symlink"):
            real_path = os.path.join(self.caller_dir, "real.token")
            _write_token(real_path, VALID_TOKEN + "\n", 0o440)
            os.unlink(token_path)
            os.symlink(real_path, token_path)
            status, _, body = self._post(
                "/v1/profiles/reader-auth/imap/list-folders",
                {"Authorization": f"Bearer {VALID_TOKEN}"},
            )
            self.assertEqual(status, 503)
            self.assertEqual(body["error"], "caller_auth_unavailable")
            os.unlink(token_path)

        # 5. Directory in place of token file
        os.makedirs(token_path)
        status, _, body = self._post(
            "/v1/profiles/reader-auth/imap/list-folders",
            {"Authorization": f"Bearer {VALID_TOKEN}"},
        )
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "caller_auth_unavailable")

    @unittest.skipIf(os.name != "posix", "POSIX permissions and hardlinks")
    def test_posix_mode_hardlink_and_symlink_parent_rejected(self) -> None:
        token_path = os.path.join(self.caller_dir, "reader.token")

        # 0644 (world-readable + writable) and 0660 (writable) must return 503
        for bad_mode in (0o644, 0o660):
            with self.subTest(mode=oct(bad_mode)):
                os.chmod(token_path, bad_mode)
                status, _, body = self._post(
                    "/v1/profiles/reader-auth/imap/list-folders",
                    {"Authorization": f"Bearer {VALID_TOKEN}"},
                )
                self.assertEqual(status, 503)
                self.assertEqual(body["error"], "caller_auth_unavailable")

        # Restore 0440 then add hardlink (st_nlink > 1) -> must return 503
        os.chmod(token_path, 0o440)
        hardlink_path = os.path.join(self.caller_dir, "reader-hardlink.token")
        os.link(token_path, hardlink_path)
        try:
            status, _, body = self._post(
                "/v1/profiles/reader-auth/imap/list-folders",
                {"Authorization": f"Bearer {VALID_TOKEN}"},
            )
            self.assertEqual(status, 503)
            self.assertEqual(body["error"], "caller_auth_unavailable")
        finally:
            os.unlink(hardlink_path)

        # Symlink immediate parent directory -> must return None (and 503 if configured)
        link_dir = os.path.join(self.tmpdir.name, "callers-link")
        os.symlink(self.caller_dir, link_dir)
        self.assertIsNone(srv_mod.read_caller_token("reader.token", link_dir))
        self.assertIsNone(srv_mod.read_caller_token(os.path.join(link_dir, "reader.token")))

        # Symlink ancestor directory above CALLER_DIR -> relative caller_token_file must return None
        real_parent = os.path.join(self.tmpdir.name, "real-parent")
        nested_callers = os.path.join(real_parent, "callers")
        os.makedirs(nested_callers)
        _write_token(os.path.join(nested_callers, "reader.token"), VALID_TOKEN + "\n", 0o440)
        parent_link = os.path.join(self.tmpdir.name, "parent-link")
        os.symlink(real_parent, parent_link)
        self.assertIsNone(srv_mod.read_caller_token("reader.token", os.path.join(parent_link, "callers")))

    def test_reparse_point_ancestor_and_file_rejected(self) -> None:
        real_lstat = os.lstat
        token_path = os.path.join(self.caller_dir, "reader.token")

        class _FakeReparseStat:
            def __init__(self, wrapped: os.stat_result) -> None:
                self._wrapped = wrapped
                self.st_file_attributes = 0x400

            def __getattr__(self, name: str) -> object:
                return getattr(self._wrapped, name)

        # Reparse point on ancestor directory (CALLER_DIR)
        def _lstat_dir_reparse(path: str) -> object:
            st = real_lstat(path)
            if os.path.normpath(path) == os.path.normpath(self.caller_dir):
                return _FakeReparseStat(st)
            return st

        with mock.patch("os.lstat", side_effect=_lstat_dir_reparse):
            self.assertIsNone(srv_mod.read_caller_token("reader.token", self.caller_dir))

        # Reparse point on token file itself
        def _lstat_file_reparse(path: str) -> object:
            st = real_lstat(path)
            if os.path.normpath(path) == os.path.normpath(token_path):
                return _FakeReparseStat(st)
            return st

        with mock.patch("os.lstat", side_effect=_lstat_file_reparse):
            self.assertIsNone(srv_mod.read_caller_token("reader.token", self.caller_dir))

    def test_runtime_read_caller_token_rejects_malformed_paths(self) -> None:
        bad_paths = [
            "//etc/x.token",
            "\\\\server\\share\\x.token",
            os.path.join(self.caller_dir, "reader.key"),
            os.path.join(self.caller_dir, ".", "reader.token"),
            "../reader.token",
            "no-suffix",
        ]
        for bad in bad_paths:
            with self.subTest(bad=bad):
                self.assertIsNone(srv_mod.read_caller_token(bad, self.caller_dir))

    def test_profile_without_caller_token_remains_backwards_compatible(self) -> None:
        with mock.patch("imap_client.list_folders", return_value={"folders": ["INBOX"]}):
            status, _, body = self._post("/v1/profiles/reader-open/imap/list-folders")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"folders": ["INBOX"]})


class TestCallerAuthClient(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key_dir = os.path.join(self.tmpdir.name, "keys")
        self.caller_dir = os.path.join(self.tmpdir.name, "callers")
        os.makedirs(self.key_dir)
        os.makedirs(self.caller_dir)

        with open(os.path.join(self.key_dir, "mail-main.key"), "w", encoding="utf-8") as f:
            f.write("valid-key-secret-123\n")
        self.token_file = os.path.join(self.caller_dir, "reader.token")
        _write_token(self.token_file, VALID_TOKEN + "\n", 0o440)

        self.server = srv_mod.MailKeygateServer(
            ("127.0.0.1", 0),
            srv_mod.MailKeygateHandler,
            cfg=cfg_mod.validate_config(_base_raw_cfg()),
            key_dir=self.key_dir,
            caller_dir=self.caller_dir,
        )
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.tmpdir.cleanup()

    def test_client_caller_token_and_file(self) -> None:
        with mock.patch("imap_client.list_folders", return_value={"folders": ["INBOX"]}):
            c_tok = client_mod.MailKeygateClient(port=self.port, caller_token=VALID_TOKEN)
            self.assertEqual(c_tok.list_folders("reader-auth"), {"folders": ["INBOX"]})

            c_file = client_mod.MailKeygateClient(port=self.port, caller_token_file=self.token_file)
            self.assertEqual(c_file.list_folders("reader-auth"), {"folders": ["INBOX"]})

    def test_client_sends_bearer_only_on_profile_posts(self) -> None:
        seen: list[tuple[str, str, str | None]] = []

        class _CaptureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _reply(self) -> None:
                seen.append((self.command, self.path, self.headers.get("Authorization")))
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            do_GET = _reply
            do_POST = _reply

        cap_srv = http.server.HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        cap_thread = threading.Thread(target=cap_srv.serve_forever, daemon=True)
        cap_thread.start()
        try:
            c = client_mod.MailKeygateClient(port=cap_srv.server_port, caller_token=VALID_TOKEN)
            c.health()
            c.canary_status()
            c.list_folders("reader-auth")
        finally:
            cap_srv.shutdown()
            cap_srv.server_close()
            cap_thread.join(timeout=3)

        self.assertEqual(
            seen,
            [
                ("GET", "/health", None),
                ("GET", "/v1/canary/status", None),
                ("POST", "/v1/profiles/reader-auth/imap/list-folders", f"Bearer {VALID_TOKEN}"),
            ],
        )

    def test_client_bounded_response_and_error_reads(self) -> None:
        class _BigHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path == "/health":
                    body = b'{"pad":"' + (b"x" * 200) + b'"}'
                    status = 200
                else:
                    status = 403
                    body = json.dumps({"error": "e" * 120, "message": "m" * 400}).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        big_srv = http.server.HTTPServer(("127.0.0.1", 0), _BigHandler)
        big_thread = threading.Thread(target=big_srv.serve_forever, daemon=True)
        big_thread.start()
        try:
            c = client_mod.MailKeygateClient(port=big_srv.server_port)
            with mock.patch.object(client_mod, "MAX_RESP_BYTES", 64):
                with self.assertRaises(client_mod.UpstreamMailError) as ctx_resp:
                    c.health()
                self.assertEqual(ctx_resp.exception.error_code, "response_too_large")

            # Long error code and message capped to 64 / 256 chars
            with self.assertRaises(client_mod.PolicyRefusedError) as ctx_err:
                c.canary_status()
            self.assertEqual(len(ctx_err.exception.error_code), 64)
            self.assertEqual(len(ctx_err.exception.message), 256)

            # Oversized error body skips parsing and falls back to generic http_<status>
            with mock.patch.object(client_mod, "MAX_ERR_BYTES", 32):
                with self.assertRaises(client_mod.PolicyRefusedError) as ctx_big_err:
                    c.canary_status()
            self.assertEqual(ctx_big_err.exception.error_code, "http_403")
        finally:
            big_srv.shutdown()
            big_srv.server_close()
            big_thread.join(timeout=3)

    def test_client_mutual_exclusion_and_validation(self) -> None:
        with self.assertRaises(ValueError):
            client_mod.MailKeygateClient(
                port=self.port,
                caller_token=VALID_TOKEN,
                caller_token_file=self.token_file,
            )
        for bad_tok in (
            "",
            "a" * 31,
            "tok\r\nX-Evil: 1" + ("a" * 20),
            "tok\x00" + ("a" * 32),
            "tok with space" + ("a" * 32),
            "tok\n" + ("a" * 32),
        ):
            with self.subTest(bad_tok=bad_tok):
                with self.assertRaises(ValueError):
                    client_mod.MailKeygateClient(port=self.port, caller_token=bad_tok)

        if hasattr(os, "symlink"):
            link_path = os.path.join(self.caller_dir, "sym.token")
            os.symlink(self.token_file, link_path)
            with self.assertRaises(ValueError):
                client_mod.MailKeygateClient(port=self.port, caller_token_file=link_path)

    def test_client_maps_401_to_unauthorized_error_and_omitted_stays_compat(self) -> None:
        c_open = client_mod.MailKeygateClient(port=self.port)
        with self.assertRaises(client_mod.UnauthorizedError) as ctx:
            c_open.list_folders("reader-auth")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertIsInstance(ctx.exception, client_mod.MailKeygateError)

        with mock.patch("imap_client.list_folders", return_value={"folders": ["INBOX"]}):
            self.assertEqual(c_open.list_folders("reader-open"), {"folders": ["INBOX"]})

        c_wrong = client_mod.MailKeygateClient(port=self.port, caller_token=WRONG_TOKEN)
        with self.assertRaises(client_mod.PolicyRefusedError) as ctx2:
            c_wrong.list_folders("reader-auth")
        self.assertEqual(ctx2.exception.status_code, 403)

    @unittest.skipIf(sys.platform == "win32", "POSIX shell script")
    def test_enroll_caller_help_works_without_root(self) -> None:
        script = os.path.join(REPO_ROOT, "scripts", "enroll-caller.sh")
        res = subprocess.run(["/bin/bash", script, "--help"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--caller", res.stdout)
        self.assertIn("--group", res.stdout)
        self.assertIn("--rotate", res.stdout)

    @unittest.skipIf(sys.platform == "win32", "POSIX shell script")
    def test_enroll_caller_path_includes_usr_sbin_and_finds_chown(self) -> None:
        script = os.path.join(REPO_ROOT, "scripts", "enroll-caller.sh")
        with open(script, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        path_lines = [ln for ln in lines if ln.startswith("export PATH=")]
        self.assertEqual(len(path_lines), 1)
        script_path = path_lines[0].split("=", 1)[1]
        self.assertIn("/usr/sbin", script_path.split(":"))
        res = subprocess.run(
            ["/bin/bash", "-c", "PATH=\"$1\" command -v chown", "_", script_path],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"chown not found on script PATH={script_path}")

        # Verify export LC_ALL=C appears before grep -Eq
        lc_indices = [i for i, ln in enumerate(lines) if ln.strip() == "export LC_ALL=C"]
        grep_indices = [i for i, ln in enumerate(lines) if "grep -Eq" in ln]
        self.assertEqual(len(lc_indices), 1)
        self.assertTrue(grep_indices and lc_indices[0] < grep_indices[0])

        # Verify ancestor check runs both in pre-validation and immediately before root install -d
        call_indices = [i for i, ln in enumerate(lines) if ln.strip() == 'check_no_symlink_ancestors "$CALLER_DIR"']
        root_indices = [i for i, ln in enumerate(lines) if 'id -u' in ln and '-eq 0' in ln]
        install_indices = [i for i, ln in enumerate(lines) if ln.startswith('install -d -o root')]
        self.assertGreaterEqual(len(call_indices), 2)
        self.assertTrue(root_indices and install_indices)
        self.assertLess(call_indices[0], root_indices[0])
        self.assertGreater(call_indices[1], root_indices[0])
        self.assertLess(call_indices[1], install_indices[0])

    @unittest.skipIf(sys.platform == "win32", "POSIX shell script")
    def test_enroll_caller_ancestor_owner_and_mode_checks(self) -> None:
        import re as _re

        script = os.path.join(REPO_ROOT, "scripts", "enroll-caller.sh")
        with open(script, "r", encoding="utf-8") as f:
            text = f.read()
        m = _re.search(r'check_no_symlink_ancestors\(\) \{\s*"\$PYTHON_BIN" -I -c \'(.*?)\' "\$1"', text, flags=_re.DOTALL)
        self.assertIsNotNone(m)
        snippet = m.group(1)

        # Non-root directory (current test user owns tmpdir) must exit 3
        res_nonroot = subprocess.run(
            ["/usr/bin/python3", "-I", "-c", snippet, self.caller_dir],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_nonroot.returncode, 3)

        # Group-writable (0775) and world-writable (0757) root-owned ancestors must exit 3
        for bad_mode in (0o775, 0o757):
            with self.subTest(mode=oct(bad_mode)):
                harness = (
                    "import os, stat, sys, types\n"
                    "orig_lstat = os.lstat\n"
                    "orig_lexists = os.path.lexists\n"
                    "os.path.lexists = lambda p: p in ('/mockroot', '/mockroot/callers')\n"
                    f"def fake_lstat(p):\n"
                    f"    if p == '/mockroot/callers':\n"
                    f"        return types.SimpleNamespace(st_mode=stat.S_IFDIR | {bad_mode}, st_uid=0)\n"
                    f"    if p == '/mockroot':\n"
                    f"        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)\n"
                    f"    return orig_lstat(p)\n"
                    "os.lstat = fake_lstat\n"
                    "sys.argv = ['<check>', '/mockroot/callers']\n"
                    + snippet
                )
                res_mode = subprocess.run(
                    ["/usr/bin/python3", "-I", "-c", harness],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_mode.returncode, 3)

        # macOS alias checks: /private/tmp (01777) rejected; non-root/writable /private rejected;
        # valid root-owned non-writable /etc -> /private/etc -> /private -> / passes.
        alias_cases = [
            ("/tmp/nonexistent-sec-check/b", 0o1777, 0o755, 0, 1),
            ("/etc/mail-keygate/callers", 0o755, 0o775, 0, 3),
            ("/etc/mail-keygate/callers", 0o755, 0o755, 501, 3),
            ("/etc/mail-keygate/callers", 0o755, 0o755, 0, 0),
        ]
        for target_path, real_alias_mode, priv_mode, priv_uid, expected_rc in alias_cases:
            with self.subTest(target=target_path, alias_mode=oct(real_alias_mode), priv_mode=oct(priv_mode), priv_uid=priv_uid):
                harness = (
                    "import os, stat, sys, types\n"
                    "sys.platform = 'darwin'\n"
                    "existing = {'/', '/etc', '/tmp', '/private', '/private/etc', '/private/tmp'}\n"
                    "os.path.lexists = lambda p: p in existing\n"
                    "os.readlink = lambda p: 'private/' + p.lstrip('/')\n"
                    "def fake_lstat(p):\n"
                    "    if p in ('/etc', '/tmp'):\n"
                    "        return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)\n"
                    f"    if p in ('/private/etc', '/private/tmp'):\n"
                    f"        return types.SimpleNamespace(st_mode=stat.S_IFDIR | {real_alias_mode}, st_uid=0)\n"
                    f"    if p == '/private':\n"
                    f"        return types.SimpleNamespace(st_mode=stat.S_IFDIR | {priv_mode}, st_uid={priv_uid})\n"
                    "    if p == '/':\n"
                    "        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)\n"
                    "    raise FileNotFoundError(p)\n"
                    "os.lstat = fake_lstat\n"
                    f"sys.argv = ['<check>', {target_path!r}]\n"
                    + snippet
                )
                res_alias = subprocess.run(
                    ["/usr/bin/python3", "-I", "-c", harness],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_alias.returncode, expected_rc, res_alias.stderr)

        # Post-root grp check rejects gid == 0 and broad canonical gr_name
        m_grp = _re.search(
            r'Validate group exists.*?\n"\$PYTHON_BIN" -I -c \'(.*?)\' "\$GROUP"',
            text,
            flags=_re.DOTALL,
        )
        self.assertIsNotNone(m_grp)
        grp_snippet = m_grp.group(1)
        for gid, gname in ((0, "custom-alias"), (999, "staff")):
            with self.subTest(gid=gid, gname=gname):
                grp_harness = (
                    "import grp, sys, types\n"
                    f"grp.getgrnam = lambda _: types.SimpleNamespace(gr_gid={gid}, gr_name={gname!r})\n"
                    "sys.argv = ['<check>', 'custom-alias']\n"
                    + grp_snippet
                )
                res_grp = subprocess.run(
                    ["/usr/bin/python3", "-I", "-c", grp_harness],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_grp.returncode, 2)

    def test_map_http_error_sanitizes_control_ansi_and_cf_chars(self) -> None:
        import urllib.error as _uerr

        payload = json.dumps(
            {
                "error": "\x1b[31mbad\x1b[0m_\u200berr\r\n\x00\x07\x7f",
                "message": "hi \x1b]0;title\x07\x1b]8;;https://example.com\x1b\\there\u202e\ufeff\x1b[1;32m!\x1b[0m\n",
            }
        ).encode("utf-8")
        exc = _uerr.HTTPError(
            "http://127.0.0.1:4196/v1/profiles/x/imap/list-folders",
            403,
            "Forbidden",
            {},
            io.BytesIO(payload),
        )
        mapped = client_mod._map_http_error(exc)
        self.assertIsInstance(mapped, client_mod.PolicyRefusedError)
        self.assertEqual(mapped.error_code, "bad_err")
        self.assertEqual(mapped.message, "hi there!")

    @unittest.skipIf(sys.platform == "win32", "POSIX shell script")
    def test_enroll_caller_negative_cases(self) -> None:
        script = os.path.join(REPO_ROOT, "scripts", "enroll-caller.sh")

        for bad_dir in ("/", "/etc", "/tmp", "/private/var", "/private/var/tmp", "/tmp/bad\tdir", "/tmp/bad\\dir"):
            with self.subTest(bad_dir=bad_dir):
                res = subprocess.run(
                    ["/bin/bash", script, "--caller", "my-bot", "--group", "mybotgrp", "--caller-dir", bad_dir],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("caller-dir", res.stderr)

        for broad_group in ("staff", "wheel", "0"):
            with self.subTest(broad_group=broad_group):
                res = subprocess.run(
                    [
                        "/bin/bash",
                        script,
                        "--caller",
                        "my-bot",
                        "--group",
                        broad_group,
                        "--caller-dir",
                        self.caller_dir,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("too broad", res.stderr)

        # Live macOS /tmp/* non-existent subdirectories must fail ancestor mode check (/private/tmp is 01777)
        if sys.platform == "darwin":
            for tmp_sub in ("/tmp/nonexistent-sec-check", "/tmp/nonexistent-sec-check/b"):
                with self.subTest(tmp_sub=tmp_sub):
                    res_tmp = subprocess.run(
                        [
                            "/bin/bash",
                            script,
                            "--caller",
                            "my-bot",
                            "--group",
                            "mybotgrp",
                            "--caller-dir",
                            tmp_sub,
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(res_tmp.returncode, 0)
                    self.assertIn("caller-dir path", res_tmp.stderr)

        dir_as_token = os.path.join(self.caller_dir, "dir-bot.token")
        os.makedirs(dir_as_token)
        res_dir = subprocess.run(
            [
                "/bin/bash",
                script,
                "--caller",
                "dir-bot",
                "--group",
                "mybotgrp",
                "--caller-dir",
                self.caller_dir,
                "--rotate",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res_dir.returncode, 0)
        self.assertIn("non-root/writable ancestor", res_dir.stderr)

    def test_windows_enroll_caller_ps1_security_contracts(self) -> None:
        win_script = os.path.join(REPO_ROOT, "scripts", "windows", "enroll-caller.ps1")
        install_script = os.path.join(REPO_ROOT, "scripts", "windows", "install.ps1")
        self.assertTrue(os.path.isfile(win_script))

        with open(win_script, "r", encoding="utf-8") as f:
            ps = f.read()
        with open(install_script, "r", encoding="utf-8") as f:
            inst = f.read()

        self.assertIn("'enroll-caller.ps1'", inst)

        required_fragments = [
            "#Requires -RunAsAdministrator",
            "Set-StrictMode -Version Latest",
            "$ErrorActionPreference = 'Stop'",
            "[Parameter(Mandatory = $true)]",
            "[string]$Caller",
            "[string]$Account",
            "[string]$CallerDir = ''",
            "[switch]$Rotate",
            "Join-Path $SystemDir 'icacls.exe'",
            r"\A[a-z0-9][a-z0-9._-]{0,63}\z",
            "System.Security.Principal.NTAccount",
            "System.Security.Principal.SecurityIdentifier",
            "function Get-PathChain",
            "function Assert-NoReparsePoint",
            "function Assert-TrustedOwnerSid",
            "function Assert-NoUntrustedWriteAce",
            "function Assert-CallerDirAncestorsSafe",
            "function Assert-CallerDirNoUntrustedReadOrInheritAce",
            "$WriteAccessMask",
            "$ReadListAccessMask",
            "AreAccessRulesProtected",
            "ObjectInherit",
            "ContainerInherit",
            r"\AS-1-5-21-\d+-\d+-\d+-(512|513|514|515|519)\z",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            "'/inheritance:r'",
            "${ServiceAccount}:(X)",
            "'/grant', \"*${callerSid}:(X)\"",
            "RandomNumberGenerator",
            "[System.IO.File]::Replace($tmpPath, $TokenPath, [NullString]::Value)",
            "[System.IO.File]::Move($tmpPath, $TokenPath)",
            "[Array]::Clear($bytes, 0, $bytes.Length)",
            "$tokenHex = $null",
            "${ServiceAccount}:R",
            "*${callerSid}:R",
            "PathType Container",
            "C:\\Windows",
            "C:\\ProgramData",
            "C:\\Program Files",
            "C:\\Program Files (x86)",
            "C:\\Users",
            "$env:SystemRoot",
            "$env:TEMP",
            "$env:TMP",
        ]
        for frag in required_fragments:
            with self.subTest(fragment=frag):
                self.assertIn(frag, ps)

        # Ensure all 12 broad/privileged well-known SIDs are blocked
        for sid in (
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-32-544",
            "S-1-5-32-546",
            "S-1-5-7",
            "S-1-5-4",
            "S-1-5-14",
            "S-1-5-9",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
        ):
            with self.subTest(disallowed_sid=sid):
                self.assertIn(f"'{sid}'", ps)

        # Assert Assert-CallerDirNoUntrustedReadOrInheritAce is called on existing dir AND before $tmpPath write
        lines = ps.splitlines()
        ace_calls = [i for i, ln in enumerate(lines) if ln.strip() == "Assert-CallerDirNoUntrustedReadOrInheritAce -Path $CallerDir"]
        write_lines = [i for i, ln in enumerate(lines) if "WriteAllText($tmpPath" in ln]
        self.assertGreaterEqual(len(ace_calls), 2)
        self.assertTrue(write_lines)
        self.assertLess(ace_calls[-1], write_lines[0])

        # Assert printable-ASCII check on $Caller occurs before echoing $Caller in any error string
        ascii_idx = ps.index("$code -lt 33 -or $code -gt 126")
        echo_caller_idx = ps.index("Invalid -Caller '$Caller'")
        self.assertLess(ascii_idx, echo_caller_idx)

        # Never print or write the token variable via output cmdlets
        for line in ps.splitlines():
            if "Write-Output" in line or "Write-Host" in line or "Write-Warning" in line:
                self.assertNotIn("$tokenHex", line)
                self.assertNotIn("$bytes", line)


if __name__ == "__main__":
    unittest.main()
