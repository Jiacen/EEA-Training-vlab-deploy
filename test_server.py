#!/usr/bin/env python3
"""Unit tests for server.py v3 (parsing, Aliyun PKCS#7 attestation, auto Demo ID & image-id resolution)."""

from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import time
import unittest
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import server


def _make_siemens_email(
    *,
    to_addr: str = "your-lab+vlab01@gmail.com",
    delivered_to: Optional[str] = None,
    from_addr: str = "Siemens ID <login@siemens.com>",
    subject: str = "Your verification code",
    plain_body: Optional[str] = None,
    html_body: Optional[str] = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = to_addr
    if delivered_to:
        msg["Delivered-To"] = delivered_to
    msg["Subject"] = subject
    msg["Date"] = "Thu, 26 Nov 2026 14:28:00 +0800"

    if html_body is not None:
        msg.set_content(html_body, subtype="html")
    else:
        msg.set_content(
            plain_body
            or (
                "SIEMENS\n2026-11-26\n\nYour verification code\n\n"
                "Use this code to finish signing in to your Siemens ID account:\n\n"
                "2 8 5 3 8 1\n\nThe code is valid for a short time.\n© Siemens 1996 - 2026\n"
            )
        )
    return msg.as_bytes()


class _DummyServer:
    def __init__(
        self,
        store: server.OtpStore,
        accounts: Dict[str, Dict[str, Any]],
        rate_limiter: server.SimpleRateLimiter,
        *,
        vps_master_token: str = "MASTER_SECRET_KEY",
        enable_public_web: bool = False,
        require_aliyun_attestation: bool = True,
        allowed_owner_account_ids: tuple[str, ...] = ("1234567890123456",),
        pkcs7_verifier: Any = None,
    ) -> None:
        self.store = store
        self.accounts = accounts
        self.rate_limiter = rate_limiter
        self.vps_master_token = vps_master_token
        self.enable_public_web = enable_public_web
        self.require_aliyun_attestation = require_aliyun_attestation
        self.allowed_owner_account_ids = set(allowed_owner_account_ids)
        self.allowed_image_ids: set[str] = set()
        self.aliyun_cert_pem = server.ALIYUN_ECS_CERT_PEM
        self.challenge_store = server.ChallengeStore(ttl_seconds=60)
        self.session_store = server.SessionStore(ttl_seconds=600)
        self.pkcs7_verifier = pkcs7_verifier or (lambda doc, p7, nonce, cert: (p7 == f"VALID:{nonce}", "bad sig"))


class _FakeRequestSocket:
    def __init__(self, raw_request: bytes) -> None:
        self._in = io.BytesIO(raw_request)
        self._out = io.BytesIO()

    def makefile(self, mode: str, *_args: Any, **_kwargs: Any) -> io.BytesIO:
        return self._in if "r" in mode else self._out

    def sendall(self, data: bytes) -> None:
        self._out.write(data)

    def get_raw_response(self) -> bytes:
        return self._out.getvalue()


class _BytesSocket:
    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def makefile(self, _mode: str) -> io.BytesIO:
        return self._buf


def _call_handler(
    srv: _DummyServer,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body_obj: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    hdrs = {"Host": "otp.your-domain.com"}
    if headers:
        hdrs.update(headers)
    body_bytes = b""
    if body_obj is not None:
        body_bytes = json.dumps(body_obj).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(body_bytes))
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    sock = _FakeRequestSocket(head.encode("utf-8") + body_bytes)
    server.OtpRequestHandler(sock, ("127.0.0.1", 54321), srv)  # type: ignore[arg-type]
    resp = http.client.HTTPResponse(_BytesSocket(sock.get_raw_response()))  # type: ignore[arg-type]
    resp.begin()
    return resp.status, {k: v for k, v in resp.getheaders()}, resp.read()


class TestSiemensEmailParser(unittest.TestCase):
    def setUp(self) -> None:
        self.allowlist = {
            "your-lab+vlab01@gmail.com": "vlab01",
            "your-lab+vlab02@gmail.com": "vlab02",
        }
        self.senders = ["login@siemens.com"]
        self.subjects = ["Your verification code"]

    def test_exact_siemens_spaced_code_plain(self) -> None:
        raw = _make_siemens_email()
        res = server.parse_siemens_otp_email(raw, 101, self.allowlist, self.senders, self.subjects, internal_ts=1700000000.0)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.account_id, "vlab01")
        self.assertEqual(res.code, "285381")

    def test_html_table_and_spans_code(self) -> None:
        html_doc = """
        <html><body>
          <h2>Your verification code</h2>
          <p>Use this code to finish signing in to your Siemens ID account:</p>
          <table><tr><td><span>2</span><span>8</span><span>5</span><span>3</span><span>8</span><span>1</span></td></tr></table>
          <footer>© Siemens 1996 - 2026</footer>
        </body></html>
        """
        raw = _make_siemens_email(to_addr="your-lab+vlab02@gmail.com", html_body=html_doc)
        res = server.parse_siemens_otp_email(raw, 102, self.allowlist, self.senders, self.subjects)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.account_id, "vlab02")
        self.assertEqual(res.code, "285381")

    def test_rejects_unlisted_and_wrong_subject_and_sender(self) -> None:
        self.assertIsNone(server.parse_siemens_otp_email(_make_siemens_email(to_addr="your-lab+04@gmail.com"), 1, self.allowlist, self.senders, self.subjects))
        self.assertIsNone(server.parse_siemens_otp_email(_make_siemens_email(subject="Reset password"), 2, self.allowlist, self.senders, self.subjects))
        self.assertIsNone(server.parse_siemens_otp_email(_make_siemens_email(from_addr="evil@example.com"), 3, self.allowlist, self.senders, self.subjects))


class TestUnifiedAutoMappingAndAttestation(unittest.TestCase):
    def setUp(self) -> None:
        self.store = server.OtpStore(code_ttl_seconds=300)
        self.store.set_imap_status(connected=True, synced=True)
        self.accounts = {
            "vlab01": {
                "email": "your-lab+vlab01@gmail.com",
                "token": "secret-token-1",
                "login_password": "Pwd1!",
                "demo_names": ["Eigen_Demo1", "Eigen_Demo_1"],
                "image_ids": ["m-img-vlab01"],
            },
            "vlab02": {
                "email": "your-lab+vlab02@gmail.com",
                "token": "secret-token-2",
                "login_password": "Pwd2!",
                "demo_names": ["Eigen_Demo2", "Eigen_Demo_2"],
                "image_ids": [],
            },
        }
        self.srv = _DummyServer(
            store=self.store,
            accounts=self.accounts,
            rate_limiter=server.SimpleRateLimiter(max_requests=100, window_seconds=60),
        )

    def test_challenge_returns_client_ip_from_cf_header(self) -> None:
        st, _, body = _call_handler(self.srv, "POST", "/api/vps/challenge", headers={"CF-Connecting-IP": "47.94.12.34"})
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertEqual(data["client_ip"], "47.94.12.34")

    def test_auto_resolve_by_demo_name_with_master_token(self) -> None:
        _, _, body = _call_handler(self.srv, "POST", "/api/vps/challenge")
        nonce = json.loads(body)["nonce"]
        doc = json.dumps({"instance-id": "i-new", "owner-account-id": "1234567890123456", "image-id": "m-unknown"})
        st, _, body = _call_handler(
            self.srv,
            "POST",
            "/api/vps/auth",
            body_obj={
                "master_token": "MASTER_SECRET_KEY",
                "demo_name": "Eigen_Demo2",
                "nonce": nonce,
                "document": doc,
                "pkcs7": f"VALID:{nonce}",
            },
        )
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertEqual(data["account_id"], "vlab02")
        self.assertEqual(data["email"], "your-lab+vlab02@gmail.com")
        self.assertEqual(data["login_password"], "Pwd2!")
        self.assertEqual(data["matched_by"], "demo_name")

    def test_auto_resolve_by_signed_image_id_without_booking(self) -> None:
        _, _, body = _call_handler(self.srv, "POST", "/api/vps/challenge")
        nonce = json.loads(body)["nonce"]
        doc = json.dumps({"instance-id": "i-test", "owner-account-id": "1234567890123456", "image-id": "m-img-vlab01"})
        st, _, body = _call_handler(
            self.srv,
            "POST",
            "/api/vps/auth",
            body_obj={
                "master_token": "MASTER_SECRET_KEY",
                "demo_name": "",
                "nonce": nonce,
                "document": doc,
                "pkcs7": f"VALID:{nonce}",
            },
        )
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertEqual(data["account_id"], "vlab01")
        self.assertEqual(data["matched_by"], "image_id")

    def test_unmapped_vps_returns_404_with_diagnostics(self) -> None:
        _, _, body = _call_handler(self.srv, "POST", "/api/vps/challenge")
        nonce = json.loads(body)["nonce"]
        doc = json.dumps({"instance-id": "i-test", "owner-account-id": "1234567890123456", "image-id": "m-other"})
        st, _, body = _call_handler(
            self.srv,
            "POST",
            "/api/vps/auth",
            body_obj={
                "master_token": "MASTER_SECRET_KEY",
                "demo_name": "S71200_Demo_1",
                "nonce": nonce,
                "document": doc,
                "pkcs7": f"VALID:{nonce}",
            },
        )
        self.assertEqual(st, 404)
        data = json.loads(body)
        self.assertEqual(data["error"], "account_not_mapped")
        self.assertEqual(data["image_id"], "m-other")
        self.assertEqual(data["demo_name"], "S71200_Demo_1")

    def test_rejects_bad_master_token_and_other_owner(self) -> None:
        _, _, body = _call_handler(self.srv, "POST", "/api/vps/challenge")
        nonce = json.loads(body)["nonce"]
        doc = json.dumps({"instance-id": "i-x", "owner-account-id": "1234567890123456"})
        st, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/vps/auth",
            body_obj={"master_token": "WRONG", "demo_name": "Eigen_Demo1", "nonce": nonce, "document": doc, "pkcs7": f"VALID:{nonce}"},
        )
        self.assertEqual(st, 403)

        bad_doc = json.dumps({"instance-id": "i-evil", "owner-account-id": "9999999999999999"})
        st2, _, body2 = _call_handler(
            self.srv,
            "POST",
            "/api/vps/auth",
            body_obj={"master_token": "MASTER_SECRET_KEY", "demo_name": "Eigen_Demo1", "nonce": nonce, "document": bad_doc, "pkcs7": f"VALID:{nonce}"},
        )
        self.assertEqual(st2, 403)
        self.assertEqual(json.loads(body2)["error"], "unauthorized_aliyun_account")

    def test_public_web_disabled(self) -> None:
        st, _, body = _call_handler(self.srv, "GET", "/v/vlab01?token=secret-token-1")
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"], "public_web_disabled")

    def test_classroom_pwd_reuses_master_token(self) -> None:
        # Not configured -> 404
        st0, _, body0 = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/pwd",
            headers={"Authorization": "Bearer MASTER_SECRET_KEY"},
            body_obj={"hostname": "CLASS-VM-01"},
        )
        self.assertEqual(st0, 404)
        self.assertEqual(json.loads(body0)["error"], "classroom_password_not_configured")

        # Configured -> works with unified vps_master_token
        self.srv.classroom_login_password = "SharedClassroomEigen#2026!"
        st_bad, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/pwd",
            headers={"Authorization": "Bearer WRONG_TOKEN"},
            body_obj={"hostname": "CLASS-VM-01"},
        )
        self.assertEqual(st_bad, 403)

        st_ok, hdrs, body_ok = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/pwd",
            headers={"Authorization": "Bearer MASTER_SECRET_KEY"},
            body_obj={"hostname": "CLASS-VM-01"},
        )
        self.assertEqual(st_ok, 200)
        self.assertIn("no-store", hdrs.get("Cache-Control", ""))
        self.assertEqual(json.loads(body_ok)["login_password"], "SharedClassroomEigen#2026!")

    def test_classroom_timed_access_window_4h_and_admin_console(self) -> None:
        self.srv.classroom_login_password = "SharedClassroomEigen#2026!"
        self.srv.classroom_window = server.ClassroomAccessWindow(
            require_window=True,
            default_hours=4.0,
            admin_tokens=["INSTRUCTOR_PASS_2026"],
        )

        # 1. Admin HTML page loads cleanly
        st_html, hdrs_html, body_html = _call_handler(self.srv, "GET", "/classroom-admin")
        self.assertEqual(st_html, 200)
        self.assertIn("text/html", hdrs_html.get("Content-Type", ""))
        self.assertIn("SITRAIN", body_html.decode("utf-8"))

        # 2. Closed by default -> /api/classroom/pwd returns 403 with Chinese message
        st_closed, _, body_closed = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/pwd",
            headers={"Authorization": "Bearer MASTER_SECRET_KEY"},
            body_obj={"hostname": "COPIED-HOME-VM"},
        )
        self.assertEqual(st_closed, 403)
        closed_data = json.loads(body_closed)
        self.assertEqual(closed_data["error"], "classroom_window_closed")
        self.assertIn("讲师", closed_data["message"])

        # 3. Admin auth rejects bad token & locks out after 5 consecutive failures from same IP
        for i in range(5):
            st_bad, _, body_bad = _call_handler(
                self.srv,
                "GET",
                "/api/classroom/admin/status",
                headers={"Authorization": "Bearer WRONG_ADMIN", "CF-Connecting-IP": "198.51.100.9"},
            )
            if i < 4:
                self.assertEqual(st_bad, 401)
            else:
                self.assertEqual(st_bad, 429)
                self.assertEqual(json.loads(body_bad)["error"], "locked_out")

        # 4. Valid admin opens default 4-hour window
        st_open, _, body_open = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/open",
            headers={"Authorization": "Bearer INSTRUCTOR_PASS_2026", "CF-Connecting-IP": "203.0.113.5"},
            body_obj={},
        )
        self.assertEqual(st_open, 200)
        open_data = json.loads(body_open)
        self.assertTrue(open_data["active"])
        self.assertGreaterEqual(open_data["remaining_seconds"], 4 * 3600 - 5)
        self.assertLessEqual(open_data["remaining_seconds"], 4 * 3600)

        # 5. While open, classroom client succeeds and is logged
        st_ok, _, body_ok = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/pwd",
            headers={"Authorization": "Bearer MASTER_SECRET_KEY", "CF-Connecting-IP": "203.0.113.10"},
            body_obj={"hostname": "CLASS-PC-05"},
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(json.loads(body_ok)["login_password"], "SharedClassroomEigen#2026!")

        # 6. Simulate 2 hours elapsed, then click Open again -> resets to full fresh 4 hours from now
        self.srv.classroom_window._expires_at -= 7200
        st_mid, _, body_mid = _call_handler(
            self.srv,
            "GET",
            "/api/classroom/admin/status",
            headers={"Authorization": "Bearer INSTRUCTOR_PASS_2026"},
        )
        self.assertEqual(st_mid, 200)
        self.assertLess(json.loads(body_mid)["remaining_seconds"], 2 * 3600 + 5)

        st_reopen, _, body_reopen = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/open",
            headers={"Authorization": "Bearer INSTRUCTOR_PASS_2026"},
            body_obj={"hours": 4},
        )
        self.assertEqual(st_reopen, 200)
        reopen_data = json.loads(body_reopen)
        self.assertTrue(reopen_data["active"])
        self.assertGreaterEqual(reopen_data["remaining_seconds"], 4 * 3600 - 5)

        # 7. Manual close immediately locks again
        st_close, _, body_close = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/close",
            headers={"Authorization": "Bearer INSTRUCTOR_PASS_2026"},
            body_obj={},
        )
        self.assertEqual(st_close, 200)
        close_data = json.loads(body_close)
        self.assertFalse(close_data["active"])
        self.assertEqual(close_data["remaining_seconds"], 0)
        # Verify audit logs captured blocked + granted + opened + closed events
        events = [row["event"] for row in close_data["logs"]]
        self.assertIn("blocked", events)
        self.assertIn("granted", events)
        self.assertIn("opened", events)
        self.assertIn("closed", events)

        st_after_close, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/pwd",
            headers={"Authorization": "Bearer MASTER_SECRET_KEY"},
            body_obj={"hostname": "COPIED-HOME-VM"},
        )
        self.assertEqual(st_after_close, 403)

    def test_classroom_admin_email_otp_allowlist_and_anti_abuse(self) -> None:
        sent_emails: list[tuple[str, str, str]] = []

        def fake_sender(to_email: str, code: str, client_ip: str) -> None:
            sent_emails.append((to_email, code, client_ip))

        self.srv.classroom_login_password = "SharedClassroomEigen#2026!"
        self.srv.classroom_window = server.ClassroomAccessWindow(
            require_window=True,
            default_hours=4.0,
            admin_emails=["Trainer.One@siemens.com"],
            admin_tokens=[],
            email_sender=fake_sender,
            email_cooldown_seconds=60,
            ip_send_limit=5,
        )

        # 1. Config endpoint exposes email_otp_enabled=True, token_login_enabled=False (no email leaked)
        st_cfg, _, body_cfg = _call_handler(self.srv, "GET", "/api/classroom/admin/config")
        self.assertEqual(st_cfg, 200)
        cfg_data = json.loads(body_cfg)
        self.assertTrue(cfg_data["email_otp_enabled"])
        self.assertFalse(cfg_data["token_login_enabled"])
        self.assertNotIn("siemens.com", body_cfg.decode("utf-8"))

        # 2. Unlisted email (even @siemens.com or gmail) -> neutral 200 response, ZERO emails sent!
        st_unlisted, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/request-otp",
            headers={"CF-Connecting-IP": "198.51.100.77"},
            body_obj={"email": "student@siemens.com"},
        )
        self.assertEqual(st_unlisted, 200)
        self.assertEqual(len(sent_emails), 0)

        # 3. Allowlisted email (case-insensitive) -> sends 6-digit OTP
        st_req, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/request-otp",
            headers={"CF-Connecting-IP": "203.0.113.20"},
            body_obj={"email": "trainer.one@SIEMENS.com"},
        )
        self.assertEqual(st_req, 200)
        self.assertEqual(len(sent_emails), 1)
        to_addr, otp_code, req_ip = sent_emails[0]
        self.assertEqual(to_addr, "trainer.one@siemens.com")
        self.assertEqual(len(otp_code), 6)
        self.assertTrue(otp_code.isdigit())
        self.assertEqual(req_ip, "203.0.113.20")

        # 4. Immediate resend hits 60s per-email cooldown (429)
        st_cd, _, body_cd = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/request-otp",
            headers={"CF-Connecting-IP": "203.0.113.20"},
            body_obj={"email": "trainer.one@siemens.com"},
        )
        self.assertEqual(st_cd, 429)
        self.assertEqual(json.loads(body_cd)["error"], "cooldown")

        # 5. Wrong code fails (401)
        st_wrong, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/verify-otp",
            headers={"CF-Connecting-IP": "203.0.113.20"},
            body_obj={"email": "trainer.one@siemens.com", "code": "000000" if otp_code != "000000" else "999999"},
        )
        self.assertEqual(st_wrong, 401)

        # 6. Correct code succeeds -> returns session token bound to instructor email
        st_ver, _, body_ver = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/verify-otp",
            headers={"CF-Connecting-IP": "203.0.113.20"},
            body_obj={"email": "trainer.one@siemens.com", "code": otp_code},
        )
        self.assertEqual(st_ver, 200)
        ver_data = json.loads(body_ver)
        sess_tok = ver_data["session_token"]
        self.assertEqual(ver_data["actor"], "trainer.one@siemens.com")

        # 7. OTP is single-use -> reusing the same code fails
        st_reuse, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/verify-otp",
            headers={"CF-Connecting-IP": "203.0.113.20"},
            body_obj={"email": "trainer.one@siemens.com", "code": otp_code},
        )
        self.assertEqual(st_reuse, 401)

        # 8. Session token opens 4h window and records instructor email in audit logs; VMware gets password twice (e.g. after restart)
        st_open, _, body_open = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/open",
            headers={"Authorization": f"Bearer {sess_tok}", "CF-Connecting-IP": "203.0.113.20"},
            body_obj={},
        )
        self.assertEqual(st_open, 200)
        open_data = json.loads(body_open)
        self.assertTrue(open_data["active"])
        self.assertEqual(open_data["logs"][0]["hostname"], "trainer.one@siemens.com")

        for vm_host in ("CLASS-VM-01", "CLASS-VM-01"):
            st_pwd, _, body_pwd = _call_handler(
                self.srv,
                "POST",
                "/api/classroom/pwd",
                headers={"Authorization": "Bearer MASTER_SECRET_KEY"},
                body_obj={"hostname": vm_host},
            )
            self.assertEqual(st_pwd, 200)
            self.assertEqual(json.loads(body_pwd)["login_password"], "SharedClassroomEigen#2026!")

        # 9. Logout revokes session token immediately
        st_out, _, _ = _call_handler(
            self.srv,
            "POST",
            "/api/classroom/admin/logout",
            headers={"Authorization": f"Bearer {sess_tok}"},
            body_obj={},
        )
        self.assertEqual(st_out, 200)
        st_after_out, _, _ = _call_handler(
            self.srv,
            "GET",
            "/api/classroom/admin/status",
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        self.assertEqual(st_after_out, 401)

        # 10. Per-IP send rate limit blocks abusive spamming after 5 requests
        for i in range(6):
            st_spam, _, body_spam = _call_handler(
                self.srv,
                "POST",
                "/api/classroom/admin/request-otp",
                headers={"CF-Connecting-IP": "198.51.100.88"},
                body_obj={"email": f"probe{i}@siemens.com"},
            )
            if i < 5:
                self.assertEqual(st_spam, 200)
            else:
                self.assertEqual(st_spam, 429)
                self.assertEqual(json.loads(body_spam)["error"], "rate_limited")

    def test_long_poll_wakes_immediately(self) -> None:
        def _deliver() -> None:
            time.sleep(0.12)
            self.store.update(server.ParsedOtpEmail("vlab02", "your-lab+vlab02@gmail.com", "778899", time.time(), 120))

        t = threading.Thread(target=_deliver, daemon=True)
        t.start()
        t0 = time.monotonic()
        self.store.wait_for_update("vlab02", last_uid=100, timeout_seconds=5.0)
        elapsed = time.monotonic() - t0
        t.join(timeout=1)
        self.assertLess(elapsed, 1.5)


class TestUpgradeConfigV3(unittest.TestCase):
    def test_upgrade_adds_master_token_and_demo_names_preserving_passwords(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            old = {
                "gmail_user": "your-lab@gmail.com",
                "gmail_app_password": "abcd efgh ijkl mnop",
                "listen_port": 8085,
                "accounts": {
                    "vlab01": {"email": "your-lab+vlab01@gmail.com", "token": "T1", "login_password": "KeepPassword1"},
                    "vlab04": {"email": "your-lab+vlab04@gmail.com", "token": "T4", "login_password": "KeepPassword4"},
                },
            }
            cfg_path.write_text(json.dumps(old), encoding="utf-8")
            rc = server.main(["--upgrade-config", "--config", str(cfg_path), "--owner-account-id", "1234567890123456"])
            self.assertEqual(rc, 0)
            new_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertTrue(len(new_cfg["vps_master_token"]) >= 24)
            self.assertEqual(new_cfg["accounts"]["vlab01"]["login_password"], "KeepPassword1")
            self.assertEqual(new_cfg["accounts"]["vlab01"]["demo_names"], ["Eigen_Demo1", "Eigen_Demo_1"])
            self.assertEqual(new_cfg["accounts"]["vlab04"]["demo_names"], ["Eigen_Demo4", "Eigen_Demo_4"])
            self.assertEqual(new_cfg["accounts"]["vlab01"]["image_ids"], [])


if __name__ == "__main__":
    unittest.main()
