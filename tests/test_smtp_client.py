from __future__ import annotations

import base64
import email
import email.policy
import os
import smtplib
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

import redact  # noqa: E402
import smtp_client  # noqa: E402


def _sample_account() -> dict:
    return {
        "username": "sender@example.com",
        "key_id": "mail-main",
        "key_file": "mail-main.key",
        "imap": None,
        "smtp": {"host": "smtp.example.com", "port": 465},
    }


def _sample_profile(
    *,
    allowed_recipients: list[str] | None = None,
    allow_attachments: bool = True,
    allowed_mimes: list[str] | None = None,
    max_attachment_bytes: int = 1024,
    max_sends: int = 2,
    window_seconds: int = 3600,
) -> dict:
    return {
        "account": "sender",
        "imap_read": None,
        "smtp_send": {
            "fixed_from": "sender@example.com",
            "allowed_recipients": ["dest@example.net"] if allowed_recipients is None else allowed_recipients,
            "allow_attachments": allow_attachments,
            "allowed_attachment_mime_types": ["text/plain", "text/csv"] if allowed_mimes is None else allowed_mimes,
            "max_attachment_bytes": max_attachment_bytes,
            "max_sends_per_window": max_sends,
            "window_seconds": window_seconds,
            "default_timeout_seconds": 30,
        },
    }


class _FakeSMTP:
    def __init__(self, *, fail_msg: str | None = None) -> None:
        self.fail_msg = fail_msg
        self.sent: list[tuple[str, list[str], bytes]] = []
        self.quit_called = False

    def login(self, user: str, password: str):
        self.logged_in = (user, password)
        if self.fail_msg:
            raise smtplib.SMTPAuthenticationError(535, self.fail_msg.encode("utf-8"))
        return (235, b"OK")

    def sendmail(self, from_addr: str, to_addrs: list[str], msg_bytes: bytes):
        self.sent.append((from_addr, to_addrs, msg_bytes))
        return {}

    def quit(self):
        self.quit_called = True
        return (221, b"Bye")


class TestSmtpClient(unittest.TestCase):
    def test_static_zero_plain_smtp_or_starttls(self) -> None:
        path = os.path.join(SRC_DIR, "smtp_client.py")
        with open(path, "r", encoding="utf-8") as f:
            source = f.read()
        self.assertNotIn("starttls", source)
        self.assertNotIn("smtplib.SMTP(", source)

    def test_to_defaulting_and_policy_refusal(self) -> None:
        fake = _FakeSMTP()
        limiter = smtp_client._SendRateLimiter()
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write("valid-smtp-secret-99\n")
            with mock.patch("smtplib.SMTP_SSL", return_value=fake) as ctor:
                res = smtp_client.send_message(
                    "p-send",
                    _sample_profile(),
                    _sample_account(),
                    td,
                    {"subject": "Digest", "text_body": "Hello", "html_body": "<p>Hello</p>"},
                    25,
                    rate_limiter=limiter,
                )
            self.assertEqual(res["recipient"], "dest@example.net")
            self.assertIn("accepted_at", res)
            ctx = ctor.call_args.kwargs["context"]
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertEqual(len(fake.sent), 1)
            from_addr, to_addrs, raw_bytes = fake.sent[0]
            self.assertEqual(from_addr, "sender@example.com")
            self.assertEqual(to_addrs, ["dest@example.net"])
            parsed = email.message_from_bytes(raw_bytes, policy=email.policy.default)
            self.assertEqual(parsed.get("From"), "sender@example.com")
            self.assertEqual(parsed.get_all("To"), ["dest@example.net"])
            for h in ("Cc", "Bcc", "Reply-To", "In-Reply-To", "References", "Resent-From"):
                self.assertIsNone(parsed.get(h))

            # Multiple allowed recipients requires explicit 'to'
            with self.assertRaises(redact.BadRequestOperationError):
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(allowed_recipients=["a@example.net", "b@example.net"]),
                    _sample_account(),
                    td,
                    {"subject": "Digest", "text_body": "Hello"},
                    25,
                    rate_limiter=limiter,
                )

            # Disallowed recipient -> 403
            with self.assertRaises(redact.PolicyRefusedOperationError):
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(),
                    _sample_account(),
                    td,
                    {"to": "evil@example.org", "subject": "Digest", "text_body": "Hello"},
                    25,
                    rate_limiter=limiter,
                )

    def test_subject_and_attachment_guards(self) -> None:
        limiter = smtp_client._SendRateLimiter()
        with tempfile.TemporaryDirectory() as empty_dir:
            for bad_subj in ("", "line1\r\nCc: evil@example.org", "bad\x00", "rlo\u202esubj", "c1\u0085subj", "sep\u2028subj", "tag\U000E0020subj"):
                with self.assertRaises(redact.BadRequestOperationError):
                    smtp_client.send_message(
                        "p-send",
                        _sample_profile(),
                        _sample_account(),
                        empty_dir,
                        {"subject": bad_subj, "text_body": "hi"},
                        20,
                        rate_limiter=limiter,
                    )

            for bad_name in ("evil\u202etxt.csv", "bad\u0085.txt", "tag\U000E0020.txt"):
                with self.assertRaises(redact.BadRequestOperationError):
                    smtp_client.send_message(
                        "p-send",
                        _sample_profile(allow_attachments=True),
                        _sample_account(),
                        empty_dir,
                        {
                            "subject": "ok",
                            "text_body": "hi",
                            "attachments": [{"filename": bad_name, "content_type": "text/plain", "content": "x"}],
                        },
                        20,
                        rate_limiter=limiter,
                    )

            with self.assertRaises(redact.PolicyRefusedOperationError):
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(allow_attachments=False),
                    _sample_account(),
                    empty_dir,
                    {
                        "subject": "ok",
                        "text_body": "hi",
                        "attachments": [{"filename": "a.txt", "content_type": "text/plain", "content": "x"}],
                    },
                    20,
                    rate_limiter=limiter,
                )

            with self.assertRaises(redact.PolicyRefusedOperationError):
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(allow_attachments=True, allowed_mimes=["text/plain"]),
                    _sample_account(),
                    empty_dir,
                    {
                        "subject": "ok",
                        "text_body": "hi",
                        "attachments": [
                            {"filename": "a.csv", "content_type": "text/plain; charset=utf-8", "content": "x"}
                        ],
                    },
                    20,
                    rate_limiter=limiter,
                )

            with self.assertRaises(redact.PayloadTooLargeOperationError):
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(allow_attachments=True, max_attachment_bytes=5),
                    _sample_account(),
                    empty_dir,
                    {
                        "subject": "ok",
                        "text_body": "hi",
                        "attachments": [
                            {"filename": "a.txt", "content_type": "text/plain", "content": "123456"}
                        ],
                    },
                    20,
                    rate_limiter=limiter,
                )

    def test_key_missing_503_before_rate_limiter_and_429_enforced(self) -> None:
        limiter = smtp_client._SendRateLimiter()
        fake = _FakeSMTP()
        with tempfile.TemporaryDirectory() as td:
            # Missing key returns 503 multiple times without consuming rate limit quota
            for _ in range(5):
                with self.assertRaises(redact.KeyMissingError):
                    smtp_client.send_message(
                        "p-send",
                        _sample_profile(max_sends=2, window_seconds=3600),
                        _sample_account(),
                        td,
                        {"subject": "Digest", "text_body": "Hello"},
                        20,
                        rate_limiter=limiter,
                    )

            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write("valid-smtp-secret-99\n")

            with mock.patch("smtplib.SMTP_SSL", return_value=fake):
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(max_sends=2, window_seconds=3600),
                    _sample_account(),
                    td,
                    {"subject": "Digest 1", "text_body": "Hello"},
                    20,
                    rate_limiter=limiter,
                )
                smtp_client.send_message(
                    "p-send",
                    _sample_profile(max_sends=2, window_seconds=3600),
                    _sample_account(),
                    td,
                    {"subject": "Digest 2", "text_body": "Hello"},
                    20,
                    rate_limiter=limiter,
                )
                with self.assertRaises(redact.RateLimitOperationError) as ctx:
                    smtp_client.send_message(
                        "p-send",
                        _sample_profile(max_sends=2, window_seconds=3600),
                        _sample_account(),
                        td,
                        {"subject": "Digest 3", "text_body": "Hello"},
                        20,
                        rate_limiter=limiter,
                    )
                self.assertGreaterEqual(ctx.exception.retry_after_seconds, 1)

    def test_redacts_secret_variants_in_smtp_errors(self) -> None:
        secret = "smtp+secret/pass=42"
        b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        url = urllib.parse.quote(secret, safe="")
        fake = _FakeSMTP(fail_msg=f"auth failed raw={secret} b64={b64} url={url}")
        limiter = smtp_client._SendRateLimiter()
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "mail-main.key"), "w", encoding="utf-8") as f:
                f.write(secret + "\n")
            with mock.patch("smtplib.SMTP_SSL", return_value=fake):
                with self.assertRaises(redact.UpstreamOperationError) as ctx:
                    smtp_client.send_message(
                        "p-send",
                        _sample_profile(),
                        _sample_account(),
                        td,
                        {"subject": "Digest", "text_body": "Hello"},
                        20,
                        rate_limiter=limiter,
                    )
            msg = ctx.exception.message
            self.assertNotIn(secret, msg)
            self.assertNotIn(b64, msg)
            self.assertNotIn(url, msg)
            self.assertIn("[REDACTED]", msg)


if __name__ == "__main__":
    unittest.main()
