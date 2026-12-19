from __future__ import annotations

import ast
import glob
import http.client
import http.server
import importlib.util
import os
import socket
import sys
import sysconfig
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import client as client_mod  # noqa: E402
import config as cfg_mod  # noqa: E402
import server as srv_mod  # noqa: E402


def _make_cfg() -> dict:
    return cfg_mod.validate_config(
        {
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
                "reader": {
                    "account": "alerts",
                    "imap_read": {
                        "allowed_folders": ["INBOX"],
                        "allow_list_folders": True,
                        "allow_search_query": True,
                        "allow_raw_rfc822": True,
                    },
                },
                "sender": {
                    "account": "alerts",
                    "smtp_send": {
                        "fixed_from": "alerts@example.com",
                        "allowed_recipients": ["dest@example.net"],
                        "max_sends_per_window": 1,
                        "window_seconds": 3600,
                    },
                },
            },
        }
    )


class TestClientSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key_dir = self.tmpdir.name
        with open(os.path.join(self.key_dir, "mail-main.key"), "w", encoding="utf-8") as f:
            f.write("valid-key-secret-123\n")
        with open(os.path.join(self.key_dir, "canary.key"), "w", encoding="utf-8") as f:
            f.write("0123456789abcdef0123456789abcdef\n")

        self.server = srv_mod.MailKeygateServer(
            ("127.0.0.1", 0),
            srv_mod.MailKeygateHandler,
            cfg=_make_cfg(),
            key_dir=self.key_dir,
        )
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.tmpdir.cleanup()

    def test_port_resolution_and_validation(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            c_def = client_mod.MailKeygateClient()
            self.assertEqual(c_def.port, 4196)
            self.assertEqual(c_def.base_url, "http://127.0.0.1:4196")

        with mock.patch.dict(os.environ, {"MAIL_KEYGATE_PORT": "4201"}, clear=True):
            c_env = client_mod.MailKeygateClient()
            self.assertEqual(c_env.port, 4201)
            c_arg = client_mod.MailKeygateClient(port=4300)
            self.assertEqual(c_arg.port, 4300)

        for bad_port in (80, 70000, True):
            with self.assertRaises(ValueError):
                client_mod.MailKeygateClient(port=bad_port)

        with mock.patch.dict(os.environ, {"MAIL_KEYGATE_PORT": "invalid"}, clear=True):
            with self.assertRaises(ValueError):
                client_mod.MailKeygateClient()

        with mock.patch.dict(os.environ, {"MAIL_KEYGATE_PORT": "80"}, clear=True):
            with self.assertRaises(ValueError):
                client_mod.MailKeygateClient()

        for bad_timeout in (4, 121, True):
            with self.assertRaises(ValueError):
                client_mod.MailKeygateClient(port=4196, default_timeout=bad_timeout)

    def test_all_sdk_methods_and_proxy_env_immunity(self) -> None:
        poisoned_env = {
            "HTTP_PROXY": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "ALL_PROXY": "socks5://127.0.0.1:9",
        }
        with mock.patch.dict(os.environ, poisoned_env):
            c = client_mod.MailKeygateClient(port=self.port, default_timeout=25)
            h = c.health()
            self.assertEqual(h["status"], "ok")
            cs = c.canary_status()
            self.assertEqual(cs, {"status": "present"})

            with mock.patch.object(
                srv_mod.imap_mod,
                "list_folders",
                return_value={"profile": "reader", "folders": [{"name": "INBOX", "flags": ""}]},
            ) as m_lf:
                lf = c.list_folders("reader", timeout=15)
                self.assertEqual(lf["folders"][0]["name"], "INBOX")
                self.assertEqual(m_lf.call_args.args[4], 15)

            with mock.patch.object(
                srv_mod.imap_mod,
                "search_messages",
                return_value={
                    "profile": "reader",
                    "folder": "INBOX",
                    "total_matched": 1,
                    "returned": 1,
                    "used_gm_msgid": True,
                    "uids": ["10"],
                    "messages": [{"uid": "10"}],
                },
            ):
                sr = c.search("reader", "INBOX", since_date="2026-12-01", limit=10)
                self.assertEqual(sr["uids"], ["10"])

            with mock.patch.object(
                srv_mod.imap_mod,
                "fetch_messages",
                return_value={
                    "profile": "reader",
                    "folder": "INBOX",
                    "returned": 1,
                    "used_gm_msgid": True,
                    "messages": [{"uid": "10", "text_body": "hello", "html_body": None, "truncated": False}],
                },
            ):
                ft = c.fetch("reader", "INBOX", ["10"])
                self.assertEqual(ft["messages"][0]["text_body"], "hello")

            with mock.patch("smtplib.SMTP_SSL") as smtp_cls:
                smtp_cls.return_value.login.return_value = (235, b"OK")
                smtp_cls.return_value.sendmail.return_value = {}
                smtp_cls.return_value.quit.return_value = (221, b"Bye")
                snd = c.send("sender", subject="Test", text_body="Hello")
                self.assertEqual(snd["recipient"], "dest@example.net")

    def test_typed_exception_mapping(self) -> None:
        c = client_mod.MailKeygateClient(port=self.port)

        with self.assertRaises(client_mod.PolicyRefusedError):
            c.list_folders("unknown-profile")

        with self.assertRaises(client_mod.PolicyRefusedError):
            c.search("reader", "Sent")

        with self.assertRaises(client_mod.BadRequestError):
            c.search("reader", "INBOX", order="sideways")

        with mock.patch("smtplib.SMTP_SSL") as smtp_cls:
            smtp_cls.return_value.login.return_value = (235, b"OK")
            smtp_cls.return_value.sendmail.return_value = {}
            smtp_cls.return_value.quit.return_value = (221, b"Bye")
            c.send("sender", subject="One", text_body="Body")
            with self.assertRaises(client_mod.RateLimitError) as rl_ctx:
                c.send("sender", subject="Two", text_body="Body")
            self.assertGreaterEqual(rl_ctx.exception.retry_after_seconds, 1)

        with mock.patch.object(
            srv_mod.imap_mod,
            "list_folders",
            side_effect=srv_mod.redact_mod.UpstreamTimeoutOperationError("timeout"),
        ):
            with self.assertRaises(client_mod.UpstreamMailError) as up_ctx:
                c.list_folders("reader")
            self.assertEqual(up_ctx.exception.status_code, 504)

        os.remove(os.path.join(self.key_dir, "canary.key"))
        with self.assertRaises(client_mod.ServiceUnavailableError):
            c.canary_status()

        # Closed port -> DaemonUnreachableError
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        c_down = client_mod.MailKeygateClient(port=closed_port, default_timeout=5)
        with self.assertRaises(client_mod.DaemonUnreachableError):
            c_down.health()

    def test_redirect_refused_and_http_exception_mapped(self) -> None:
        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/health":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:9/evil")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                # /v1/canary/status -> send malformed/incomplete response
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\npartial")
                self.wfile.flush()

        redir_srv = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        redir_port = redir_srv.server_port
        t = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t.start()
        try:
            c = client_mod.MailKeygateClient(port=redir_port, default_timeout=5)
            with self.assertRaises(client_mod.UpstreamMailError) as ctx_r:
                c.health()
            self.assertEqual(ctx_r.exception.error_code, "redirect_refused")

            with self.assertRaises(client_mod.UpstreamMailError) as ctx_i:
                c.canary_status()
            self.assertEqual(ctx_i.exception.error_code, "http_protocol_error")
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            t.join(timeout=3)

    def test_ast_stdlib_only_across_src(self) -> None:
        stdlib_dir = os.path.realpath(sysconfig.get_path("stdlib"))
        plat_dir = os.path.realpath(sysconfig.get_path("platstdlib"))
        local_modules = {
            os.path.splitext(os.path.basename(p))[0]
            for p in glob.glob(os.path.join(SRC_DIR, "*.py"))
        }

        for py_path in sorted(glob.glob(os.path.join(SRC_DIR, "*.py"))):
            with open(py_path, "r", encoding="utf-8") as f:
                src = f.read()
            self.assertIn("from __future__ import annotations", src, py_path)
            tree = ast.parse(src, filename=py_path)
            for node in ast.walk(tree):
                mod_name = None
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self._assert_stdlib(alias.name.split(".")[0], local_modules, stdlib_dir, plat_dir, py_path)
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        self._assert_stdlib(node.module.split(".")[0], local_modules, stdlib_dir, plat_dir, py_path)
                elif getattr(ast, "Match", None) is not None and isinstance(node, ast.Match):  # pragma: no cover
                    self.fail(f"Python 3.10+ match/case disallowed in {py_path}")

    def _assert_stdlib(
        self,
        top_name: str,
        local_modules: set[str],
        stdlib_dir: str,
        plat_dir: str,
        py_path: str,
    ) -> None:
        if top_name == "__future__" or top_name in sys.builtin_module_names or top_name in local_modules:
            return
        spec = importlib.util.find_spec(top_name)
        self.assertIsNotNone(spec, f"Unresolved import {top_name!r} in {py_path}")
        origin = spec.origin or ""
        if origin in ("built-in", "frozen"):
            return
        real_origin = os.path.realpath(origin)
        allowed_roots = [stdlib_dir, plat_dir]
        if sys.platform == "win32":
            allowed_roots.append(os.path.realpath(os.path.join(sys.base_prefix, "DLLs")))
        in_stdlib = any(real_origin.startswith(root + os.sep) for root in allowed_roots)
        self.assertTrue(in_stdlib, f"Non-stdlib import {top_name!r} ({real_origin}) in {py_path}")
        self.assertNotIn("site-packages", real_origin, f"Third-party import {top_name!r} in {py_path}")
        self.assertNotIn("dist-packages", real_origin, f"Third-party import {top_name!r} in {py_path}")


if __name__ == "__main__":
    unittest.main()
