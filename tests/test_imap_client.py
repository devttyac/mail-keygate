from __future__ import annotations

import ast
import base64
import os
import quopri
import re
import ssl
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import imap_client  # noqa: E402
import redact  # noqa: E402


def _sample_account() -> dict:
    return {
        "username": "alerts@example.com",
        "key_id": "mail-main",
        "key_file": "mail-main.key",
        "imap": {"host": "imap.example.com", "port": 993},
        "smtp": None,
    }


def _sample_profile(
    *,
    allowed_folders: list[str] | None = None,
    allow_any_folder: bool = False,
    allow_list_folders: bool = True,
    allow_search_query: bool = True,
    allow_raw_rfc822: bool = True,
    max_messages: int = 10,
    max_body_bytes: int = 4096,
) -> dict:
    return {
        "account": "alerts",
        "imap_read": {
            "allowed_folders": ["INBOX"] if allowed_folders is None else allowed_folders,
            "allow_any_folder": allow_any_folder,
            "allow_list_folders": allow_list_folders,
            "allow_search_query": allow_search_query,
            "allow_raw_rfc822": allow_raw_rfc822,
            "max_messages_per_request": max_messages,
            "max_body_bytes": max_body_bytes,
            "default_timeout_seconds": 30,
        },
        "smtp_send": None,
    }


class _FakeIMAP:
    def __init__(self, *, examine_typ: str = "OK", support_gm_msgid: bool = True) -> None:
        self.examine_typ = examine_typ
        self.support_gm_msgid = support_gm_msgid
        self.is_readonly = False
        self.state = "AUTH"
        self.literal = None
        self.commands: list[tuple] = []
        self.logged_out = False
        self.messages_raw: dict[str, bytes] = {}
        self.list_entries: list = [
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\HasNoChildren) "/" "Work & Personal"',
            b'(\\HasNoChildren) "/" "Team-&JgU-"',
        ]
        self.search_uids: list[str] = ["10", "12", "15"]

    def login(self, user: str, password: str):
        self.commands.append(("LOGIN", user))
        return ("OK", [b"Logged in"])

    def _simple_command(self, name: str, *args):
        self.commands.append((name, args))
        if name == "EXAMINE":
            return (self.examine_typ, [b"Read-only"])
        return ("OK", [])

    def list(self, directory: str = '""', pattern: str = '"*"'):
        self.commands.append(("LIST", directory, pattern))
        return ("OK", self.list_entries)

    def uid(self, command: str, *args):
        captured_literal = self.literal
        self.literal = None
        self.commands.append(("UID", command, args, captured_literal))
        if command == "SEARCH":
            return ("OK", [" ".join(self.search_uids).encode("ascii")])
        if command == "FETCH":
            uid_set, spec = args[0], args[1]
            if "X-GM-MSGID" in spec and not self.support_gm_msgid:
                return ("BAD", [b"Unsupported X-GM-MSGID"])
            out = []
            for uid in uid_set.split(","):
                raw = self.messages_raw.get(
                    uid,
                    (
                        f"From: sender@example.net\r\n"
                        f"To: alerts@example.com\r\n"
                        f"Subject: Item {uid}\r\n"
                        f"Date: Sat, 19 Dec 2026 00:00:00 +0000\r\n"
                        f"Message-ID: <msg-{uid}@example.net>\r\n\r\n"
                        f"Hello body {uid}"
                    ).encode("utf-8"),
                )
                meta = f'1 (UID {uid} INTERNALDATE "19-Dec-2026 00:00:00 +0000"'
                if "X-GM-MSGID" in spec:
                    meta += f" X-GM-MSGID 9900{uid}"
                if "BODY.PEEK[]" in spec or "HEADER.FIELDS" in spec:
                    meta += " BODY[] {" + str(len(raw)) + "}"
                    out.append((meta.encode("ascii"), raw))
                    out.append(b")")
                else:
                    meta += ")"
                    out.append(meta.encode("ascii"))
            return ("OK", out)
        raise AssertionError(f"unexpected UID command: {command}")

    def logout(self):
        self.logged_out = True
        return ("BYE", [])


class TestRedactAndKeyLoader(unittest.TestCase):
    def test_load_key_file_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(redact.KeyMissingError):
                redact.load_key_file(td, "mail-main")

            short_path = os.path.join(td, "short.key")
            with open(short_path, "w", encoding="utf-8") as f:
                f.write("tooshort\n")
            with self.assertRaises(redact.KeyMissingError):
                redact.load_key_file(td, "short")

            canary_path = os.path.join(td, "canary.key")
            with open(canary_path, "w", encoding="utf-8") as f:
                f.write("a" * 32 + "\n")
            self.assertEqual(redact.load_key_file(td, "canary", is_canary=True), "a" * 32)

            sym_path = os.path.join(td, "sym.key")
            os.symlink(canary_path, sym_path)
            with self.assertRaises(redact.KeyMissingError):
                redact.load_key_file(td, "sym")

            big_path = os.path.join(td, "big.key")
            with open(big_path, "w", encoding="utf-8") as f:
                f.write("x" * (redact.MAX_KEY_BYTES + 1))
            with self.assertRaises(redact.KeyMissingError):
                redact.load_key_file(td, "big")

            reparse_path = os.path.join(td, "reparse.key")
            with open(reparse_path, "w", encoding="utf-8") as f:
                f.write("valid-secret-key-1234\n")
            real_lstat = os.lstat

            def _fake_lstat(p):
                st = real_lstat(p)
                if p == reparse_path:
                    return type(
                        "_FakeStat",
                        (),
                        {
                            "st_mode": st.st_mode,
                            "st_file_attributes": 0x400,
                        },
                    )()
                return st

            with mock.patch("os.lstat", side_effect=_fake_lstat):
                with self.assertRaises(redact.KeyMissingError):
                    redact.load_key_file(td, "reparse")

    def test_redact_secret_variants(self) -> None:
        secret = "s3cr3t+pass/word=123"
        b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        url_upper = urllib.parse.quote(secret, safe="")
        url_lower = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), url_upper)
        qp = quopri.encodestring(secret.encode("utf-8")).decode("ascii").strip()

        # Simulate AUTH PLAIN (\0user\0secret) at byte alignments 0, 1, 2
        auth_0 = base64.b64encode(b"\x00u1\x00" + secret.encode("utf-8")).decode("ascii")      # prefix len 4 -> off 1
        auth_1 = base64.b64encode(b"\x00usr1\x00" + secret.encode("utf-8")).decode("ascii")    # prefix len 6 -> off 0
        auth_2 = base64.b64encode(b"\x00us1\x00" + secret.encode("utf-8")).decode("ascii")     # prefix len 5 -> off 2
        auth_mid = base64.b64encode(b"\x00u1\x00" + secret.encode("utf-8") + b"\x00tail").decode("ascii")

        payload = {
            "raw": f"err: {secret}",
            "nested": [f"b64={b64}", f"url_u={url_upper}", f"url_l={url_lower}", f"qp={qp}"],
            "auth": [auth_0, auth_1, auth_2, auth_mid],
            "count": 3,
        }
        cleaned = redact.redact_secret(payload, secret)
        self.assertEqual(cleaned["raw"], "err: [REDACTED]")
        self.assertEqual(
            cleaned["nested"],
            ["b64=[REDACTED]", "url_u=[REDACTED]", "url_l=[REDACTED]", "qp=[REDACTED]"],
        )
        for item in cleaned["auth"]:
            self.assertIn("[REDACTED]", item)
        self.assertEqual(cleaned["count"], 3)


class TestImapClient(unittest.TestCase):
    def test_static_zero_smtplib_and_zero_mutating_imap(self) -> None:
        path = os.path.join(SRC_DIR, "imap_client.py")
        with open(path, "r", encoding="utf-8") as f:
            source = f.read()
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("smtplib", imported)
        for forbidden_cmd in ("STORE", "EXPUNGE", "APPEND", "COPY", "MOVE", "DELETE", "CREATE"):
            self.assertNotIn(f'"{forbidden_cmd}"', source)

    def test_folder_and_capability_gates_run_before_key_read(self) -> None:
        with tempfile.TemporaryDirectory() as empty_dir:
            # Missing key would return 503 if reached, but 403 policy gates must fire first
            with self.assertRaises(redact.PolicyRefusedOperationError):
                imap_client.search_messages(
                    "p1",
                    _sample_profile(allowed_folders=["INBOX"]),
                    _sample_account(),
                    empty_dir,
                    {"folder": "Sent"},
                    30,
                )
            with self.assertRaises(redact.PolicyRefusedOperationError):
                imap_client.search_messages(
                    "p1",
                    _sample_profile(allow_search_query=False),
                    _sample_account(),
                    empty_dir,
                    {"folder": "INBOX", "query": "from:test"},
                    30,
                )
            with self.assertRaises(redact.PolicyRefusedOperationError):
                imap_client.fetch_messages(
                    "p1",
                    _sample_profile(allow_raw_rfc822=False),
                    _sample_account(),
                    empty_dir,
                    {"folder": "INBOX", "uids": ["1"], "include_raw": True},
                    30,
                )
            with self.assertRaises(redact.PolicyRefusedOperationError):
                imap_client.fetch_messages(
                    "p1",
                    _sample_profile(max_messages=2),
                    _sample_account(),
                    empty_dir,
                    {"folder": "INBOX", "uids": ["1", "2", "3"]},
                    30,
                )

    def test_examine_failure_never_marks_selected_readonly(self) -> None:
        fake = _FakeIMAP(examine_typ="NO")
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write("valid-secret-key-1234\n")
            with mock.patch("imaplib.IMAP4_SSL", return_value=fake) as ctor:
                with self.assertRaises(redact.UpstreamOperationError):
                    imap_client.search_messages(
                        "p1",
                        _sample_profile(),
                        _sample_account(),
                        td,
                        {"folder": "INBOX"},
                        25,
                    )
            self.assertFalse(fake.is_readonly)
            self.assertEqual(fake.state, "AUTH")
            ctx = ctor.call_args.kwargs["ssl_context"]
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_list_search_utf7_utf8_and_redaction(self) -> None:
        secret = "my-secret-app-pw-99"
        b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        url = urllib.parse.quote(secret, safe="")

        fake = _FakeIMAP(support_gm_msgid=False)
        fake.messages_raw["15"] = (
            f"From: a@example.net\r\n"
            f"To: alerts@example.com\r\n"
            f"Subject: Leak {secret} {b64} {url}\r\n"
            f"Date: Sat, 19 Dec 2026 00:00:00 +0000\r\n"
            f"Message-ID: <15@example.net>\r\n\r\n"
            f"Body {secret}"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write(secret + "\n")
            with mock.patch("imaplib.IMAP4_SSL", return_value=fake):
                folders_res = imap_client.list_folders(
                    "p1", _sample_profile(allow_list_folders=True), _sample_account(), td, 20
                )
                self.assertEqual(
                    [x["name"] for x in folders_res["folders"]],
                    ["INBOX", "Work & Personal", "Team-\u2605"],
                )

                search_res = imap_client.search_messages(
                    "p1",
                    _sample_profile(allow_any_folder=True, allowed_folders=["*"]),
                    _sample_account(),
                    td,
                    {
                        "folder": "Work & Personal \u2605",
                        "since_date": "2026-12-01",
                        "query": "from:jobs \u2605",
                        "order": "desc",
                        "limit": 2,
                        "include_metadata": True,
                        "include_headers": True,
                    },
                    20,
                )
                self.assertTrue(fake.is_readonly)
                self.assertEqual(fake.state, "SELECTED")
                self.assertEqual(search_res["total_matched"], 3)
                self.assertEqual(search_res["returned"], 2)
                self.assertEqual(search_res["uids"], ["15", "12"])
                self.assertFalse(search_res["used_gm_msgid"])
                subj = search_res["messages"][0]["subject"]
                self.assertNotIn(secret, subj)
                self.assertNotIn(b64, subj)
                self.assertNotIn(url, subj)
                self.assertEqual(subj, "Leak [REDACTED] [REDACTED] [REDACTED]")

                examine_cmd = [c for c in fake.commands if c[0] == "EXAMINE"][0]
                self.assertEqual(examine_cmd[1], ('"Work &- Personal &JgU-"',))
                search_cmd = [c for c in fake.commands if c[0] == "UID" and c[1] == "SEARCH"][0]
                self.assertEqual(search_cmd[2][:2], ("CHARSET", "UTF-8"))
                self.assertEqual(search_cmd[3], "from:jobs \u2605".encode("utf-8"))

    def test_fetch_raw_2mib_omission_and_18mib_cap(self) -> None:
        fake = _FakeIMAP(support_gm_msgid=True)
        oversized_body = "A" * (imap_client.MAX_RAW_RFC822_BYTES + 200)
        fake.messages_raw["15"] = (
            "From: a@example.net\r\nTo: b@example.com\r\nSubject: Big\r\n\r\n" + oversized_body
        ).encode("ascii")

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write("valid-secret-key-1234\n")
            with mock.patch("imaplib.IMAP4_SSL", return_value=fake):
                res = imap_client.fetch_messages(
                    "p1",
                    _sample_profile(max_body_bytes=1024, allow_raw_rfc822=True),
                    _sample_account(),
                    td,
                    {"folder": "INBOX", "uids": ["15"], "include_raw": True},
                    30,
                )
                msg = res["messages"][0]
                self.assertTrue(res["used_gm_msgid"])
                self.assertTrue(msg["truncated"])
                self.assertEqual(len(msg["text_body"]), 1024)
                self.assertTrue(msg["raw_rfc822_omitted"])
                self.assertEqual(msg["raw_rfc822_reason"], "exceeds_2mib_cap")
                self.assertNotIn("raw_rfc822_b64", msg)

                with mock.patch.object(imap_client, "MAX_FETCH_CUMULATIVE_BYTES", 200):
                    with self.assertRaises(redact.UpstreamOperationError):
                        imap_client.fetch_messages(
                            "p1",
                            _sample_profile(max_body_bytes=1024),
                            _sample_account(),
                            td,
                            {"folder": "INBOX", "uids": ["15"]},
                            30,
                        )

    def test_malformed_from_unknown_charset_nested_rfc822_and_unicode_stripping(self) -> None:
        fake = _FakeIMAP(support_gm_msgid=True)
        fake.list_entries = [
            b'(\\HasNoChildren) "/" "IN\xc2\x85BOX\xe2\x80\xae"',
            b'(\\HasNoChildren) "/" "Work&AIU-&IC4-Box"',
        ]
        # Build multipart message with:
        # - From: <> (triggers IndexError in Python 3.9 email.policy.default)
        # - Unknown charset text/plain part (LookupError fallback)
        # - Cf / C1 / Tag characters in headers and body
        # - Nested message/rfc822 attachment whose body must NOT leak into top-level text_body
        boundary = "BOUNDARY_123"
        nested_eml = (
            "From: inner@example.org\r\n"
            "Subject: Attached EML\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            "NESTED_RFC822_BODY_SHOULD_NOT_FLATTEN\r\n"
        )
        raw_msg = (
            "From: <>\r\n"
            "To: alerts@example.com\r\n"
            "Subject: Alert\u202e\u200b\u0085\U000E0020Title\r\n"
            "Date: Sat, 19 Dec 2026 00:00:00 +0000\r\n"
            f"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
            f"--{boundary}\r\n"
            "Content-Type: text/plain; charset=\"x-unknown-999\"\r\n\r\n"
            "TopBody\u202e\u200b\u0085\U000E0021Line\r\n"
            f"--{boundary}\r\n"
            "Content-Type: message/rfc822\r\n"
            "Content-Disposition: attachment; filename=\"fwd.eml\"\r\n\r\n"
            f"{nested_eml}\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        fake.messages_raw["15"] = raw_msg

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write("valid-secret-key-1234\n")
            with mock.patch("imaplib.IMAP4_SSL", return_value=fake):
                lf = imap_client.list_folders(
                    "p1", _sample_profile(allow_list_folders=True), _sample_account(), td, 20
                )
                self.assertEqual(lf["folders"][0]["name"], "INBOX")
                self.assertEqual(lf["folders"][1]["name"], "WorkBox")

                res = imap_client.fetch_messages(
                    "p1",
                    _sample_profile(max_body_bytes=4096),
                    _sample_account(),
                    td,
                    {"folder": "INBOX", "uids": ["15", "15"]},
                    30,
                )
                self.assertEqual(res["returned"], 1)
                msg = res["messages"][0]
                self.assertEqual(msg["from"], "<>")
                self.assertEqual(msg["subject"], "AlertTitle")
                self.assertIn("TopBodyLine", msg["text_body"])
                self.assertNotIn("\u202e", msg["text_body"])
                self.assertNotIn("\u200b", msg["text_body"])
                self.assertNotIn("\u0085", msg["text_body"])
                self.assertNotIn("\U000E0021", msg["text_body"])
                self.assertNotIn("NESTED_RFC822_BODY_SHOULD_NOT_FLATTEN", msg["text_body"])

                # _has_control_chars rejects Cf, C1, line separators, and Tag block on folder & query
                for bad in ("INBOX\u202e", "INBOX\u0085", "INBOX\u2028", "INBOX\U000E0020"):
                    with self.assertRaises(redact.BadRequestOperationError):
                        imap_client.search_messages(
                            "p1",
                            _sample_profile(allow_any_folder=True, allowed_folders=["*"]),
                            _sample_account(),
                            td,
                            {"folder": bad},
                            20,
                        )
                    with self.assertRaises(redact.BadRequestOperationError):
                        imap_client.search_messages(
                            "p1",
                            _sample_profile(allow_search_query=True),
                            _sample_account(),
                            td,
                            {"folder": "INBOX", "query": f"from:{bad}"},
                            20,
                        )

    def test_include_raw_redacts_secret_at_all_byte_offsets_before_b64(self) -> None:
        secret = "raw-rfc822-secret-99"
        fake = _FakeIMAP(support_gm_msgid=True)
        for idx, prefix in enumerate(("", "A", "AB")):
            uid = str(20 + idx)
            fake.messages_raw[uid] = (
                f"From: a@example.net\r\nTo: b@example.com\r\nSubject: Offset {idx}\r\n\r\n{prefix}{secret}!"
            ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write(secret + "\n")
            with mock.patch("imaplib.IMAP4_SSL", return_value=fake):
                res = imap_client.fetch_messages(
                    "p1",
                    _sample_profile(allow_raw_rfc822=True),
                    _sample_account(),
                    td,
                    {"folder": "INBOX", "uids": ["20", "21", "22"], "include_raw": True},
                    30,
                )
        self.assertEqual(res["returned"], 3)
        for msg in res["messages"]:
            raw_b64 = msg["raw_rfc822_b64"]
            decoded_raw = base64.b64decode(raw_b64).decode("utf-8")
            self.assertNotIn(secret, decoded_raw)
            self.assertIn("[REDACTED]", decoded_raw)


if __name__ == "__main__":
    unittest.main()
