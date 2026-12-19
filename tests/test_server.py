from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import config as cfg_mod  # noqa: E402
import server as srv_mod  # noqa: E402


def _make_cfg() -> dict:
    raw = {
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
                    "allow_any_folder": False,
                    "allow_list_folders": True,
                    "allow_search_query": True,
                    "allow_raw_rfc822": True,
                    "max_messages_per_request": 20,
                    "max_body_bytes": 8192,
                    "default_timeout_seconds": 30,
                },
            },
            "sender": {
                "account": "alerts",
                "smtp_send": {
                    "fixed_from": "alerts@example.com",
                    "allowed_recipients": ["dest@example.net"],
                    "allow_attachments": False,
                    "max_sends_per_window": 1,
                    "window_seconds": 3600,
                    "default_timeout_seconds": 30,
                },
            },
        },
    }
    return cfg_mod.validate_config(raw)


def _raw_http_exchange(port: int, raw_bytes: bytes) -> tuple[int, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(raw_bytes)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    full = b"".join(chunks)
    head, _, body = full.partition(b"\r\n\r\n")
    status_line = head.splitlines()[0].decode("ascii")
    status = int(status_line.split()[1])
    return status, body


class TestHttpServer(unittest.TestCase):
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

    def _request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {} if headers is None else dict(headers)
            if body is not None and "Content-Type" not in hdrs:
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_health_and_canary_status(self) -> None:
        status, data = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["accounts"], {"alerts": "present"})
        self.assertEqual(
            data["profiles"],
            {
                "reader": {"imap_read": True, "smtp_send": False},
                "sender": {"imap_read": False, "smtp_send": True},
            },
        )
        self.assertNotIn("alerts@example.com", json.dumps(data))

        status_c, data_c = self._request("GET", "/v1/canary/status")
        self.assertEqual(status_c, 200)
        self.assertEqual(data_c, {"status": "present"})

        os.remove(os.path.join(self.key_dir, "canary.key"))
        status_c2, data_c2 = self._request("GET", "/v1/canary/status")
        self.assertEqual(status_c2, 503)
        self.assertEqual(data_c2, {"status": "absent"})

    def test_host_origin_method_and_route_guards_403(self) -> None:
        # Bad Host
        st, _ = _raw_http_exchange(
            self.port,
            b"GET /health HTTP/1.1\r\nHost: evil.example:4196\r\nConnection: close\r\n\r\n",
        )
        self.assertEqual(st, 403)

        # Duplicate Host
        st, _ = _raw_http_exchange(
            self.port,
            (
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                f"Host: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n"
            ).encode("ascii"),
        )
        self.assertEqual(st, 403)

        # Browser Origin rejected
        st, _ = self._request("GET", "/health", headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)

        # Non-GET/POST methods, wrong methods on known paths, unknown routes/profiles -> 403
        for method, path in (
            ("PUT", "/health"),
            ("DELETE", "/v1/profiles/reader/imap/fetch"),
            ("PATCH", "/v1/profiles/sender/smtp/send"),
            ("OPTIONS", "/health"),
            ("POST", "/health"),
            ("POST", "/v1/canary/status"),
            ("GET", "/v1/profiles/reader/imap/list-folders"),
            ("GET", "/unknown"),
            ("POST", "/v1/profiles/unregistered/imap/fetch"),
            ("POST", "/v1/profiles/reader/imap/search?q=1"),
            ("POST", "/v1/profiles/reader/imap/../smtp/send"),
        ):
            with self.subTest(method=method, path=path):
                body = b"{}" if method == "POST" else None
                st, _ = self._request(method, path, body=body)
                self.assertEqual(st, 403)

    def test_smuggling_framing_json_and_timeout_guards(self) -> None:
        # Transfer-Encoding rejected (400)
        st, _ = _raw_http_exchange(
            self.port,
            (
                f"POST /v1/profiles/reader/imap/list-folders HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\nTransfer-Encoding: chunked\r\n"
                f"Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ).encode("ascii"),
        )
        self.assertEqual(st, 400)

        # Missing Content-Length rejected (400)
        st, _ = _raw_http_exchange(
            self.port,
            (
                f"POST /v1/profiles/reader/imap/list-folders HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n"
            ).encode("ascii"),
        )
        self.assertEqual(st, 400)

        # Duplicate Content-Length rejected (400)
        st, _ = _raw_http_exchange(
            self.port,
            (
                f"POST /v1/profiles/reader/imap/list-folders HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\nContent-Length: 2\r\nContent-Length: 2\r\n"
                f"Connection: close\r\n\r\n{{}}"
            ).encode("ascii"),
        )
        self.assertEqual(st, 400)

        # Negative Content-Length rejected (400)
        st, _ = _raw_http_exchange(
            self.port,
            (
                f"POST /v1/profiles/reader/imap/list-folders HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\nContent-Length: -1\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        self.assertEqual(st, 400)

        # > 10 MB request rejected (413)
        st, _ = _raw_http_exchange(
            self.port,
            (
                f"POST /v1/profiles/reader/imap/list-folders HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\nContent-Length: {srv_mod.MAX_REQ_BYTES + 1}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        self.assertEqual(st, 413)

        # Invalid X-Mail-Keygate-Timeout -> 400
        for bad_to in ("4", "121", "abc", "-5"):
            st, _ = self._request(
                "POST",
                "/v1/profiles/reader/imap/list-folders",
                body=b"{}",
                headers={"X-Mail-Keygate-Timeout": bad_to},
            )
            self.assertEqual(st, 400)

        # Strict JSON & unknown key rejection -> 400
        for bad_json in (b'{"folder":"INBOX","folder":"INBOX"}', b'{"limit": NaN}', b"[]", b'{"unknown":1}'):
            st, _ = self._request("POST", "/v1/profiles/reader/imap/search", body=bad_json)
            self.assertEqual(st, 400)

    def test_imap_and_smtp_dispatch_rate_limit_and_20mb_cap(self) -> None:
        with mock.patch.object(
            srv_mod.imap_mod,
            "list_folders",
            return_value={"profile": "reader", "folders": [{"name": "INBOX", "flags": "\\Inbox"}]},
        ) as m_list:
            st, data = self._request(
                "POST",
                "/v1/profiles/reader/imap/list-folders",
                body=b"{}",
                headers={"X-Mail-Keygate-Timeout": "45"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(data["folders"][0]["name"], "INBOX")
            self.assertEqual(m_list.call_args.args[4], 45)

        with mock.patch.object(
            srv_mod.imap_mod,
            "fetch_messages",
            return_value={"profile": "reader", "folder": "INBOX", "returned": 1, "used_gm_msgid": True, "messages": [{"blob": "x" * (srv_mod.MAX_RESP_BYTES + 100)}]},
        ):
            st, data = self._request(
                "POST",
                "/v1/profiles/reader/imap/fetch",
                body=json.dumps({"folder": "INBOX", "uids": ["1"]}).encode("utf-8"),
            )
            self.assertEqual(st, 502)
            self.assertEqual(data["error"], "response_too_large")

        with mock.patch("smtplib.SMTP_SSL") as smtp_cls:
            smtp_cls.return_value.login.return_value = (235, b"OK")
            smtp_cls.return_value.sendmail.return_value = {}
            smtp_cls.return_value.quit.return_value = (221, b"Bye")

            st1, d1 = self._request(
                "POST",
                "/v1/profiles/sender/smtp/send",
                body=json.dumps({"subject": "Hello", "text_body": "Body"}).encode("utf-8"),
            )
            self.assertEqual(st1, 200)
            self.assertEqual(d1["recipient"], "dest@example.net")

            st2, d2 = self._request(
                "POST",
                "/v1/profiles/sender/smtp/send",
                body=json.dumps({"subject": "Hello 2", "text_body": "Body"}).encode("utf-8"),
            )
            self.assertEqual(st2, 429)
            self.assertEqual(d2["error"], "rate_limit_exceeded")
            self.assertGreaterEqual(d2["retry_after_seconds"], 1)

    def test_concurrency_saturation_returns_fast_503(self) -> None:
        sat_server = srv_mod.MailKeygateServer(
            ("127.0.0.1", 0),
            srv_mod.MailKeygateHandler,
            cfg=_make_cfg(),
            key_dir=self.key_dir,
            max_concurrent=1,
        )
        sat_port = sat_server.server_port
        sat_thread = threading.Thread(target=sat_server.serve_forever, daemon=True)
        sat_thread.start()
        entered = threading.Event()
        release = threading.Event()

        def slow_list(*_args, **_kwargs):
            entered.set()
            release.wait(timeout=3)
            return {"profile": "reader", "folders": []}

        try:
            with mock.patch.object(srv_mod.imap_mod, "list_folders", side_effect=slow_list):
                t1_res: list[int] = []

                def first_call():
                    conn = http.client.HTTPConnection("127.0.0.1", sat_port, timeout=5)
                    conn.request("POST", "/v1/profiles/reader/imap/list-folders", body=b"{}", headers={"Content-Type": "application/json"})
                    t1_res.append(conn.getresponse().status)
                    conn.close()

                t1 = threading.Thread(target=first_call)
                t1.start()
                self.assertTrue(entered.wait(timeout=2))

                conn_busy = http.client.HTTPConnection("127.0.0.1", sat_port, timeout=5)
                try:
                    conn_busy.request("GET", "/health")
                    resp_busy = conn_busy.getresponse()
                    st_busy = resp_busy.status
                    body_busy = resp_busy.read()
                finally:
                    conn_busy.close()
                self.assertEqual(st_busy, 503)
                self.assertIn(b"server_busy", body_busy)
                release.set()
                t1.join(timeout=3)
                self.assertEqual(t1_res, [200])
        finally:
            release.set()
            sat_server.shutdown()
            sat_server.server_close()
            sat_thread.join(timeout=3)

    def test_audit_log_matches_actual_400_and_403_status(self) -> None:
        recorded: list[tuple[str, str, str, int]] = []

        def _capture_log(method: str, path: str, profile: str, status: int, _elapsed: int) -> None:
            recorded.append((method, path, profile, status))

        with mock.patch.object(srv_mod, "log_request", side_effect=_capture_log):
            # GET with query string -> 403 logged as 403
            st_q, _ = self._request("GET", "/health?x=1")
            self.assertEqual(st_q, 403)
            # POST with non-origin-form URL -> 400 logged as 400
            st_abs, _ = _raw_http_exchange(
                self.port,
                f"POST http://127.0.0.1:{self.port}/v1/profiles/reader/imap/list-folders HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}".encode("ascii"),
            )
            self.assertEqual(st_abs, 400)

        self.assertEqual(recorded[0][3], 403)
        self.assertEqual(recorded[1][3], 400)


if __name__ == "__main__":
    unittest.main()
