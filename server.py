#!/usr/bin/env python3
"""
Eigen Engineering Agent (Siemens ID) Gmail OTP Relay Server (Hardened v3)
=========================================================================
Zero-dependency Python 3 service for Ubuntu (AWS / cloud server with Gmail IMAP access).

Features:
  - Direct Gmail IMAP SSL + IDLE real-time listener (~1-3s latency).
  - Strict Siemens ID login verification code parser (login@siemens.com + Your verification code).
  - Zero-trust Alibaba Cloud ECS PKCS#7 Hardware Attestation (owner-account-id + one-time nonce).
  - Zero-parameter unified VPS deployment via vps_master_token + automatic account resolution:
      Priority 1: Cryptographically signed Alibaba Cloud image-id (works even without active booking)
      Priority 2: Siemens RemoteLab GetUserInfo demo_name / pO_DNAME (e.g. Eigen_Demo1..4)
      Priority 3: Explicit (account_id, per-account token) override
  - Public browser pages (/v/<id>, /api/code/<id>) are DISABLED by default.
"""

from __future__ import annotations

import argparse
import base64
import collections
import datetime
import email
import email.policy
import email.utils
from email.message import EmailMessage
import hmac
import html
import html.parser
import imaplib
import json
import logging
import os
import re
import secrets
import select
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, quote, urlparse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("eigen-otp")

# Official Alibaba Cloud ECS Instance Identity Public Certificate (2018-02-23 to 2038-02-18)
ALIYUN_ECS_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIDdzCCAl+gAwIBAgIEZmbRhzANBgkqhkiG9w0BAQsFADBsMRAwDgYDVQQGEwdV
bmtub3duMRAwDgYDVQQIEwdVbmtub3duMRAwDgYDVQQHEwdVbmtub3duMRAwDgYD
VQQKEwdVbmtub3duMRAwDgYDVQQLEwdVbmtub3duMRAwDgYDVQQDEwdVbmtub3du
MB4XDTE4MDIyMzAxMjkzOFoXDTM4MDIxODAxMjkzOFowbDEQMA4GA1UEBhMHVW5r
bm93bjEQMA4GA1UECBMHVW5rbm93bjEQMA4GA1UEBxMHVW5rbm93bjEQMA4GA1UE
ChMHVW5rbm93bjEQMA4GA1UECxMHVW5rbm93bjEQMA4GA1UEAxMHVW5rbm93bjCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIJwy5sbZDiNyX4mvdP32pqM
YMK4k7+5lRnVR2Fky/5uwyGSPbddNXaXzwEm+u4wIsJiaAN3OZgJpYIoCGik+9lG
5gVAIr0+/3rZ61IbeVE+vDenDd8g/m/YIdYBfC2IbzgS9EVGAf/gJdtDODXrDfQj
Fk2rQsvpftVOUs3Vpl9O+jeCQLoRbZYm0c5v7jP/L2lK0MjhiywPF2kpDeisMtnD
/ArkSPIlg1qVYm3F19v3pa6ZioM2hnwXg5DibYlgVvsIBGhvYqdQ1KosNVcVGGQa
HCUuVGdS7vHJYp3byH0vQYYygzxUJT2TqvK7pD57eYMN5drc7e19oyRQvbPQ3kkC
AwEAAaMhMB8wHQYDVR0OBBYEFAwwrnHlRgFvPGo+UD5zS1xAkC91MA0GCSqGSIb3
DQEBCwUAA4IBAQBBLhDRgezd/OOppuYEVNB9+XiJ9dNmcuHUhjNTnjiKQWVk/YDA
v+T2V3t9yl8L8o61tRIVKQ++lDhjlVmur/mbBN25/UNRpJllfpUH6oOaqvQAze4a
nRgyTnBwVBZkdJ0d1sivL9NZ4pKelJF3Ylw6rp0YMqV+cwkt/vRtzRJ31ZEeBhs7
vKh7F6BiGCHL5ZAwEUYe8O3akQwjgrMUcfuiFs4/sAeDMnmgN6Uq8DFEBXDpAxVN
sV/6Hockdfinx85RV2AUwJGfClcVcu4hMhOvKROpcH27xu9bBIeMuY0vvzP2VyOm
DoJeqU7qZjyCaUBkPimsz/1eRod6d4P5qxTj
-----END CERTIFICATE-----
"""

# ---------------------------------------------------------------------------
# HTML to readable plain text (stdlib only)
# ---------------------------------------------------------------------------

_BLOCK_TAGS = frozenset(
    {
        "p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6",
        "section", "article", "header", "footer", "hr", "table",
    }
)
_SKIP_TAGS = frozenset({"style", "script", "head", "title"})


class _HTMLTextExtractor(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: List[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth == 0:
            self._chunks.append("\n" if t in _BLOCK_TAGS else " ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth == 0 and t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        return "".join(self._chunks)


def html_to_text(raw_html: str) -> str:
    parser = _HTMLTextExtractor()
    parser.feed(raw_html)
    parser.close()
    return parser.get_text()


# ---------------------------------------------------------------------------
# Strict Siemens ID Email Parsing
# ---------------------------------------------------------------------------

_SIX_DIGIT_RE = re.compile(r"(?<!\d)(\d(?:[ \t\u00a0]*\d){5})(?!\d)")
_STANDALONE_LINE_CODE_RE = re.compile(r"^\s*(\d(?:[ \t\u00a0]*\d){5})\s*$")
_CONTEXT_ANCHORS = (
    re.compile(r"finish\s+signing\s+in\s+to\s+your\s+siemens\s+id\s+account", re.IGNORECASE),
    re.compile(r"your\s+verification\s+code", re.IGNORECASE),
    re.compile(r"verification\s+code", re.IGNORECASE),
    re.compile(r"验证码"),
)


def extract_otp_code(text: str) -> Optional[str]:
    if not text:
        return None
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")

    for anchor_re in _CONTEXT_ANCHORS:
        for match in anchor_re.finditer(normalized):
            window = normalized[match.end() : match.end() + 400]
            for line in window.splitlines():
                m_line = _STANDALONE_LINE_CODE_RE.match(line)
                if m_line:
                    return re.sub(r"\s+", "", m_line.group(1))
            m_any = _SIX_DIGIT_RE.search(window)
            if m_any:
                return re.sub(r"\s+", "", m_any.group(1))

    for line in normalized.splitlines():
        m_line = _STANDALONE_LINE_CODE_RE.match(line)
        if m_line:
            return re.sub(r"\s+", "", m_line.group(1))

    return None


@dataclass(frozen=True)
class ParsedOtpEmail:
    account_id: str
    recipient_email: str
    code: str
    received_at: float
    uid: int


def _extract_body_texts(msg: email.message.Message) -> List[str]:
    plain_parts: List[str] = []
    html_parts: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            disp = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            ctype = (part.get_content_type() or "").lower()
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                charset = part.get_content_charset() or "utf-8"
                content = payload.decode(charset, errors="replace")
            if not isinstance(content, str):
                continue
            if ctype == "text/plain":
                plain_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(html_to_text(content))
    else:
        ctype = (msg.get_content_type() or "").lower()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            charset = msg.get_content_charset() or "utf-8"
            content = payload.decode(charset, errors="replace")
        if isinstance(content, str):
            if ctype == "text/html":
                html_parts.append(html_to_text(content))
            else:
                plain_parts.append(content)

    return plain_parts + html_parts


def _parse_email_timestamp(msg: email.message.Message, internal_ts: Optional[float]) -> float:
    if internal_ts is not None and internal_ts > 0:
        return float(internal_ts)
    date_header = msg.get("Date")
    if date_header:
        try:
            dt = email.utils.parsedate_to_datetime(date_header)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        except Exception:
            pass
    return time.time()


def parse_siemens_otp_email(
    raw_bytes: bytes,
    uid: int,
    email_to_account: Dict[str, str],
    allowed_senders: Sequence[str],
    allowed_subjects: Sequence[str],
    internal_ts: Optional[float] = None,
) -> Optional[ParsedOtpEmail]:
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)

    _, from_addr = email.utils.parseaddr(str(msg.get("From", "")))
    from_addr = from_addr.strip().lower()
    allowed_sender_set = {s.strip().lower() for s in allowed_senders if s.strip()}
    if allowed_sender_set and from_addr not in allowed_sender_set:
        return None

    subject = str(msg.get("Subject", "")).strip()
    subject_lower = subject.lower()
    allowed_subj_list = [s.strip().lower() for s in allowed_subjects if s.strip()]
    if allowed_subj_list and not any(sub in subject_lower for sub in allowed_subj_list):
        return None

    candidate_headers: List[str] = []
    for hdr in ("Delivered-To", "X-Original-To", "To", "Cc"):
        for val in msg.get_all(hdr, []):
            candidate_headers.append(str(val))

    matched_account: Optional[str] = None
    matched_email: Optional[str] = None
    for _, addr in email.utils.getaddresses(candidate_headers):
        norm = addr.strip().lower()
        if norm in email_to_account:
            matched_account = email_to_account[norm]
            matched_email = norm
            break

    if not matched_account or not matched_email:
        return None

    code: Optional[str] = None
    for body_text in _extract_body_texts(msg):
        code = extract_otp_code(body_text)
        if code:
            break

    if not code:
        logger.warning(
            "Matched sender/subject/account (%s) UID=%s, but failed to extract 6-digit code.",
            matched_account,
            uid,
        )
        return None

    received_at = _parse_email_timestamp(msg, internal_ts)
    return ParsedOtpEmail(
        account_id=matched_account,
        recipient_email=matched_email,
        code=code,
        received_at=received_at,
        uid=uid,
    )


# ---------------------------------------------------------------------------
# Alibaba Cloud ECS PKCS#7 Hardware Attestation & Account Auto-Resolution
# ---------------------------------------------------------------------------


def build_signed_document_bytes(raw_document: str, nonce: str) -> bytes:
    trimmed = raw_document.rstrip("\r\n")
    if not trimmed.startswith("{") or not trimmed.endswith("}"):
        raise ValueError("Invalid Alibaba Cloud instance identity document format")
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", nonce):
        raise ValueError("Invalid nonce format")
    return (trimmed[:-1] + f',"audience":"{nonce}"}}').encode("utf-8")


def verify_aliyun_pkcs7_openssl(
    raw_document: str,
    pkcs7_b64: str,
    nonce: str,
    cert_pem: str = ALIYUN_ECS_CERT_PEM,
) -> Tuple[bool, str]:
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return False, "openssl binary not found on server"

    try:
        signed_bytes = build_signed_document_bytes(raw_document, nonce)
    except ValueError as exc:
        return False, str(exc)

    cleaned_b64 = re.sub(r"\s+", "", pkcs7_b64 or "")
    cleaned_b64 = re.sub(r"-----(BEGIN|END)[A-Z0-9]+-----", "", cleaned_b64)
    if not cleaned_b64:
        return False, "empty pkcs7 signature"

    try:
        sig_der = base64.b64decode(cleaned_b64, validate=True)
    except Exception:
        return False, "invalid base64 pkcs7 signature"

    with tempfile.TemporaryDirectory(prefix="aliyun-verify-") as tmpdir:
        doc_path = Path(tmpdir) / "document.json"
        sig_path = Path(tmpdir) / "signature.der"
        cert_path = Path(tmpdir) / "aliyun_cert.pem"
        doc_path.write_bytes(signed_bytes)
        sig_path.write_bytes(sig_der)
        cert_path.write_text(cert_pem, encoding="utf-8")

        cmd = [
            openssl_bin,
            "smime",
            "-verify",
            "-inform",
            "DER",
            "-in",
            str(sig_path),
            "-content",
            str(doc_path),
            "-certfile",
            str(cert_path),
            "-nointern",
            "-noverify",
            "-out",
            os.devnull,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        except Exception as exc:
            return False, f"openssl execution error: {exc}"

        if proc.returncode == 0:
            return True, "ok"
        err_msg = (proc.stderr or proc.stdout or "verification failed").strip().splitlines()
        return False, err_msg[-1] if err_msg else "verification failed"


def _norm_demo_key(name: str) -> str:
    return re.sub(r"[\s_\-]+", "", name.strip().lower())


def resolve_account_auto(
    accounts: Dict[str, Dict[str, Any]],
    image_id: str,
    demo_name: str,
) -> Tuple[Optional[str], str]:
    """
    Resolve target account_id automatically:
      1. Match Alibaba Cloud cryptographically signed image_id against accounts[aid]["image_ids"].
      2. Match Siemens RemoteLab pO_DNAME (demo_name) against accounts[aid]["demo_names"]
         (exact case-insensitive first, then normalized ignoring spaces/underscores/hyphens).
    """
    img = (image_id or "").strip()
    if img:
        for aid, info in accounts.items():
            raw_imgs = info.get("image_ids") or []
            if isinstance(raw_imgs, str):
                raw_imgs = [raw_imgs]
            for configured in raw_imgs:
                if str(configured).strip() == img:
                    return aid, "image_id"

    demo = (demo_name or "").strip()
    if demo:
        demo_lower = demo.lower()
        # Pass 1: exact case-insensitive match
        for aid, info in accounts.items():
            raw_demos = info.get("demo_names") or []
            if isinstance(raw_demos, str):
                raw_demos = [raw_demos]
            for configured in raw_demos:
                if str(configured).strip().lower() == demo_lower:
                    return aid, "demo_name"
        # Pass 2: normalized match (handles Eigen_Demo1 vs Eigen_Demo_1 vs Eigen Demo 1)
        demo_norm = _norm_demo_key(demo)
        if demo_norm:
            for aid, info in accounts.items():
                raw_demos = info.get("demo_names") or []
                if isinstance(raw_demos, str):
                    raw_demos = [raw_demos]
                for configured in raw_demos:
                    if _norm_demo_key(str(configured)) == demo_norm:
                        return aid, "demo_name"

    return None, "unmapped"


class ChallengeStore:
    def __init__(self, ttl_seconds: int = 60, max_entries: int = 2000) -> None:
        self._lock = threading.Lock()
        self._ttl = max(15, int(ttl_seconds))
        self._max_entries = max_entries
        self._nonces: Dict[str, float] = {}

    def issue(self) -> Tuple[str, int]:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            if len(self._nonces) >= self._max_entries:
                oldest = min(self._nonces, key=self._nonces.__getitem__)
                del self._nonces[oldest]
            nonce = secrets.token_urlsafe(24)
            self._nonces[nonce] = now + self._ttl
            return nonce, self._ttl

    def consume(self, nonce: str) -> bool:
        if not nonce or len(nonce) > 128:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            expires_at = self._nonces.pop(nonce, None)
            return expires_at is not None and expires_at >= now

    def _prune(self, now: float) -> None:
        expired = [k for k, exp in self._nonces.items() if exp < now]
        for k in expired:
            del self._nonces[k]


@dataclass(frozen=True)
class SessionRecord:
    account_id: str
    instance_id: str
    owner_account_id: str
    expires_at: float


class SessionStore:
    def __init__(self, ttl_seconds: int = 1800, max_sessions: int = 1000) -> None:
        self._lock = threading.Lock()
        self._ttl = max(60, int(ttl_seconds))
        self._max_sessions = max_sessions
        self._sessions: Dict[str, SessionRecord] = {}

    def create(self, account_id: str, instance_id: str, owner_account_id: str) -> Tuple[str, int]:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            if len(self._sessions) >= self._max_sessions:
                oldest = min(self._sessions, key=lambda k: self._sessions[k].expires_at)
                del self._sessions[oldest]
            tok = secrets.token_urlsafe(32)
            self._sessions[tok] = SessionRecord(
                account_id=account_id,
                instance_id=instance_id,
                owner_account_id=owner_account_id,
                expires_at=now + self._ttl,
            )
            return tok, self._ttl

    def validate(self, session_token: str) -> Optional[SessionRecord]:
        if not session_token:
            return None
        now = time.monotonic()
        with self._lock:
            rec = self._sessions.get(session_token)
            if rec is None:
                return None
            if rec.expires_at < now:
                del self._sessions[session_token]
                return None
            return rec

    def _prune(self, now: float) -> None:
        expired = [k for k, rec in self._sessions.items() if rec.expires_at < now]
        for k in expired:
            del self._sessions[k]


# ---------------------------------------------------------------------------
# Thread-Safe In-Memory OTP Store
# ---------------------------------------------------------------------------


class OtpStore:
    def __init__(self, code_ttl_seconds: int = 600) -> None:
        self._cond = threading.Condition()
        self._records: Dict[str, ParsedOtpEmail] = {}
        self.code_ttl_seconds = max(30, int(code_ttl_seconds))
        self._imap_connected = False
        self._last_sync_at: Optional[float] = None
        self._last_error: Optional[str] = None

    def set_imap_status(
        self,
        connected: bool,
        synced: bool = False,
        error: Optional[str] = None,
    ) -> None:
        with self._cond:
            self._imap_connected = connected
            if synced:
                self._last_sync_at = time.time()
            self._last_error = error

    def get_health(self, public_web_enabled: bool = False, attestation_required: bool = True) -> Dict[str, Any]:
        with self._cond:
            return {
                "ok": True,
                "imap_connected": self._imap_connected,
                "last_sync_at": int(self._last_sync_at) if self._last_sync_at else None,
                "public_web_enabled": public_web_enabled,
                "aliyun_attestation_required": attestation_required,
            }

    def update(self, record: ParsedOtpEmail) -> bool:
        with self._cond:
            existing = self._records.get(record.account_id)
            if existing is not None:
                if (record.received_at, record.uid) <= (existing.received_at, existing.uid):
                    return False
            self._records[record.account_id] = record
            self._cond.notify_all()
            return True

    def wait_for_update(self, account_id: str, last_uid: Optional[int], timeout_seconds: float) -> None:
        timeout = max(0.0, min(float(timeout_seconds), 25.0))
        if timeout <= 0:
            return
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                rec = self._records.get(account_id)
                if rec is not None:
                    age = time.time() - rec.received_at
                    if age <= self.code_ttl_seconds and (last_uid is None or rec.uid != last_uid):
                        return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                self._cond.wait(timeout=remaining)

    def get_status(
        self,
        account_id: str,
        email_addr: str,
        now: Optional[float] = None,
        login_password: Optional[str] = None,
    ) -> Dict[str, Any]:
        now_ts = time.time() if now is None else now
        with self._cond:
            rec = self._records.get(account_id)
            imap_ok = self._imap_connected
            last_sync = int(self._last_sync_at) if self._last_sync_at else None

        base: Dict[str, Any] = {
            "account_id": account_id,
            "email": email_addr,
            "ttl_seconds": self.code_ttl_seconds,
            "imap_connected": imap_ok,
            "last_sync_at": last_sync,
            "server_time": int(now_ts),
        }
        if login_password is not None:
            base["login_password"] = login_password

        if rec is None:
            return {
                **base,
                "status": "waiting",
                "code": None,
                "received_at": None,
                "age_seconds": None,
                "expires_in": None,
                "uid": None,
            }

        age = max(0, int(now_ts - rec.received_at))
        if age > self.code_ttl_seconds:
            return {
                **base,
                "status": "expired",
                "code": None,
                "received_at": int(rec.received_at),
                "age_seconds": age,
                "expires_in": 0,
                "uid": rec.uid,
            }

        return {
            **base,
            "status": "ready",
            "code": rec.code,
            "received_at": int(rec.received_at),
            "age_seconds": age,
            "expires_in": max(0, self.code_ttl_seconds - age),
            "uid": rec.uid,
        }


# ---------------------------------------------------------------------------
# Per-IP Rate Limiter
# ---------------------------------------------------------------------------


class SimpleRateLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self._lock = threading.Lock()
        self._max_requests = max_requests
        self._window = window_seconds
        self._hits: Dict[str, collections.deque] = collections.defaultdict(collections.deque)

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits[client_ip]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self._max_requests:
                return False
            dq.append(now)
            if len(self._hits) > 2000:
                stale = [ip for ip, q in self._hits.items() if not q or q[-1] < cutoff]
                for ip in stale:
                    del self._hits[ip]
            return True


# ---------------------------------------------------------------------------
# Gmail IMAP SSL + IDLE Watcher
# ---------------------------------------------------------------------------

_INTERNALDATE_RE = re.compile(rb'INTERNALDATE "([^"]+)"')
_UID_RE = re.compile(rb"UID (\d+)")


def _parse_imap_internaldate(meta: bytes) -> Optional[float]:
    m = _INTERNALDATE_RE.search(meta)
    if not m:
        return None
    try:
        t_tuple = imaplib.Internaldate2tuple(b'INTERNALDATE "' + m.group(1) + b'"')
        if t_tuple:
            return time.mktime(t_tuple)
    except Exception:
        return None
    return None


def _parse_imap_uid(meta: bytes) -> Optional[int]:
    m = _UID_RE.search(meta)
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


class GmailImapWatcher:
    def __init__(
        self,
        config: Dict[str, Any],
        store: OtpStore,
        email_to_account: Dict[str, str],
    ) -> None:
        self._gmail_host = config.get("imap_host", "imap.gmail.com")
        self._gmail_port = int(config.get("imap_port", 993))
        self._gmail_user = str(config["gmail_user"]).strip()
        self._gmail_password = re.sub(r"\s+", "", str(config["gmail_app_password"]))
        self._mailbox = config.get("mailbox", "INBOX")
        self._allowed_senders = list(config.get("allowed_senders", ["login@siemens.com"]))
        self._allowed_subjects = list(config.get("allowed_subjects", ["Your verification code"]))
        self._idle_refresh_seconds = max(5, min(int(config.get("idle_refresh_seconds", 10)), 30))
        self._store = store
        self._email_to_account = email_to_account

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._active_conn_lock = threading.Lock()
        self._active_conn: Optional[imaplib.IMAP4_SSL] = None
        self._last_seen_uid: int = 0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run_loop, name="gmail-imap-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._active_conn_lock:
            conn = self._active_conn
        if conn is not None:
            try:
                if conn.sock is not None:
                    conn.sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _connect(self) -> imaplib.IMAP4_SSL:
        ctx = ssl.create_default_context()
        conn = imaplib.IMAP4_SSL(
            host=self._gmail_host,
            port=self._gmail_port,
            ssl_context=ctx,
            timeout=20,
        )
        try:
            conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except Exception:
            pass
        conn.login(self._gmail_user, self._gmail_password)
        # Use SELECT (not EXAMINE/readonly) so Gmail reliably pushes * EXISTS during IDLE.
        # We exclusively fetch with BODY.PEEK[] so email read/unread flags are never modified.
        status, _ = conn.select(self._mailbox, readonly=False)
        if status != "OK":
            raise RuntimeError(f"Failed to select mailbox '{self._mailbox}': {status}")
        return conn

    def _fetch_and_process_uids(self, conn: imaplib.IMAP4_SSL, uids: List[int]) -> None:
        if not uids:
            return
        uids = sorted(set(uids))[-30:]
        uid_set = ",".join(str(u) for u in uids)
        status, data = conn.uid("FETCH", uid_set, "(UID INTERNALDATE BODY.PEEK[])")
        if status != "OK" or not data:
            return

        for item in data:
            if not isinstance(item, tuple) or len(item) < 2:
                continue
            meta, raw_bytes = item[0], item[1]
            if not isinstance(raw_bytes, (bytes, bytearray)):
                continue
            uid = _parse_imap_uid(meta) or 0
            if uid > self._last_seen_uid:
                self._last_seen_uid = uid
            internal_ts = _parse_imap_internaldate(meta)
            parsed = parse_siemens_otp_email(
                raw_bytes=bytes(raw_bytes),
                uid=uid,
                email_to_account=self._email_to_account,
                allowed_senders=self._allowed_senders,
                allowed_subjects=self._allowed_subjects,
                internal_ts=internal_ts,
            )
            if parsed is not None:
                updated = self._store.update(parsed)
                if updated:
                    logger.info(
                        "New OTP captured for %s (%s) UID=%d",
                        parsed.account_id,
                        parsed.recipient_email,
                        parsed.uid,
                    )

    def _initial_sync(self, conn: imaplib.IMAP4_SSL) -> None:
        yesterday = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).strftime("%d-%b-%Y")
        uids: List[int] = []

        if len(self._allowed_senders) == 1:
            criteria = f'(SINCE {yesterday} FROM "{self._allowed_senders[0]}")'
        else:
            criteria = f"(SINCE {yesterday})"

        status, data = conn.uid("SEARCH", None, criteria)
        if status == "OK" and data and data[0]:
            for tok in data[0].split():
                try:
                    uids.append(int(tok))
                except ValueError:
                    pass

        if uids:
            self._fetch_and_process_uids(conn, uids)

        status_all, data_all = conn.uid("SEARCH", None, "ALL")
        if status_all == "OK" and data_all and data_all[0]:
            tokens = data_all[0].split()
            if tokens:
                try:
                    max_uid = int(tokens[-1])
                    if max_uid > self._last_seen_uid:
                        self._last_seen_uid = max_uid
                except ValueError:
                    pass

        self._store.set_imap_status(connected=True, synced=True)

    def _incremental_sync(self, conn: imaplib.IMAP4_SSL) -> None:
        if self._last_seen_uid <= 0:
            self._initial_sync(conn)
            return

        # Issue NOOP first so Gmail refreshes mailbox state before UID SEARCH
        conn.sock.settimeout(15)
        noop_status, _ = conn.noop()
        if noop_status != "OK":
            raise RuntimeError(f"IMAP NOOP failed: {noop_status}")

        next_uid = self._last_seen_uid + 1
        status, data = conn.uid("SEARCH", None, f"UID {next_uid}:*")
        if status != "OK":
            raise RuntimeError(f"IMAP UID SEARCH failed: {status}")

        uids: List[int] = []
        if data and data[0]:
            for tok in data[0].split():
                try:
                    u = int(tok)
                    if u >= next_uid:
                        uids.append(u)
                except ValueError:
                    pass

        if uids:
            self._fetch_and_process_uids(conn, uids)
        self._store.set_imap_status(connected=True, synced=True)

    def _idle_once(self, conn: imaplib.IMAP4_SSL) -> None:
        tag = conn._new_tag()
        conn.sock.settimeout(15)
        conn.send(tag + b" IDLE\r\n")

        saw_mail_before_plus = False
        while True:
            line = conn.readline()
            if not line:
                raise ConnectionError("IMAP connection closed while entering IDLE")
            upper = line.upper()
            if b"EXISTS" in upper or b"RECENT" in upper:
                saw_mail_before_plus = True
            if line.startswith(b"+"):
                break
            if line.startswith(tag + b" "):
                raise RuntimeError(f"IMAP server rejected IDLE: {line!r}")

        if not saw_mail_before_plus:
            deadline = time.monotonic() + self._idle_refresh_seconds
            use_select = hasattr(conn.sock, "fileno")
            while not self._stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if use_select:
                    has_ssl_buffered = False
                    try:
                        has_ssl_buffered = bool(getattr(conn.sock, "pending", lambda: 0)())
                    except Exception:
                        has_ssl_buffered = False
                    if not has_ssl_buffered:
                        wait_slice = min(1.0, remaining)
                        readable, _, _ = select.select([conn.sock], [], [], wait_slice)
                        if not readable:
                            continue
                conn.sock.settimeout(15)
                line = conn.readline()
                if not line:
                    raise ConnectionError("IMAP connection closed during IDLE")
                upper = line.upper()
                if b"EXISTS" in upper or b"RECENT" in upper:
                    logger.info("IMAP IDLE push received: %s", line.decode("utf-8", errors="replace").strip())
                    break
                if upper.startswith(b"* BYE"):
                    raise ConnectionError(f"IMAP server sent BYE: {line!r}")

        if self._stop_event.is_set():
            return

        conn.sock.settimeout(15)
        conn.send(b"DONE\r\n")
        while True:
            line = conn.readline()
            if not line:
                raise ConnectionError("IMAP connection closed while exiting IDLE")
            if line.startswith(tag + b" "):
                if b"OK" not in line.upper():
                    raise RuntimeError(f"IDLE termination error: {line!r}")
                break

    def test_once(self) -> Tuple[bool, str]:
        conn: Optional[imaplib.IMAP4_SSL] = None
        try:
            conn = self._connect()
            self._initial_sync(conn)
            return True, f"IMAP login OK ({self._gmail_user}), mailbox '{self._mailbox}', latest UID={self._last_seen_uid}"
        except Exception as exc:
            return False, f"IMAP test failed: {exc}"
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass

    def _run_loop(self) -> None:
        backoff = 3
        while not self._stop_event.is_set():
            conn: Optional[imaplib.IMAP4_SSL] = None
            try:
                logger.info("Connecting to %s:%d as %s ...", self._gmail_host, self._gmail_port, self._gmail_user)
                conn = self._connect()
                with self._active_conn_lock:
                    self._active_conn = conn
                logger.info("Connected to Gmail IMAP. Running initial sync...")
                self._initial_sync(conn)
                logger.info("Initial sync complete (latest UID=%d). Entering real-time IDLE mode.", self._last_seen_uid)
                backoff = 3

                while not self._stop_event.is_set():
                    self._idle_once(conn)
                    if self._stop_event.is_set():
                        break
                    self._incremental_sync(conn)

            except Exception as exc:
                if self._stop_event.is_set():
                    break
                logger.warning("IMAP watcher disconnected (%s). Reconnecting in %ds...", exc, backoff)
                self._store.set_imap_status(connected=False, error=str(exc))
                self._stop_event.wait(backoff)
                backoff = min(backoff * 2, 30)
            finally:
                with self._active_conn_lock:
                    self._active_conn = None
                if conn is not None:
                    try:
                        conn.logout()
                    except Exception:
                        try:
                            conn.shutdown()
                        except Exception:
                            pass


# ---------------------------------------------------------------------------
# Optional Legacy Web UI (DISABLED by default via enable_public_web=False)
# ---------------------------------------------------------------------------

_PAGE_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Eigen OTP - __ACCOUNT_ID__</title></head>
<body style="background:#0b1622;color:#eef5fa;font-family:sans-serif;padding:40px;text-align:center;">
<h2>__ACCOUNT_ID__ (__EMAIL__)</h2><h1 id="c">...</h1>
<script>const U=__API_URL_JSON__;async function f(){const r=await fetch(U,{cache:"no-store"});if(r.ok){const d=await r.json();document.getElementById("c").textContent=d.code||d.status;}}f();setInterval(f,3000);</script>
</body></html>"""


def render_otp_page(account_id: str, email_addr: str, token: str) -> bytes:
    api_url = f"/api/code/{quote(account_id, safe='')}?token={quote(token, safe='')}"
    page = (
        _PAGE_HTML.replace("__ACCOUNT_ID__", html.escape(account_id))
        .replace("__EMAIL__", html.escape(email_addr))
        .replace("__API_URL_JSON__", json.dumps(api_url))
    )
    return page.encode("utf-8")


# ---------------------------------------------------------------------------
# Classroom Timed Access Window, Email OTP Auth & Mobile Instructor Console
# ---------------------------------------------------------------------------


def send_classroom_admin_otp_email(
    *,
    smtp_host: str,
    smtp_port: int,
    gmail_user: str,
    gmail_app_password: str,
    to_email: str,
    code: str,
    client_ip: str = "",
    ttl_seconds: int = 300,
) -> None:
    """Send a 6-digit one-time login code to an allowlisted instructor email via Gmail SMTP."""
    clean_user = (gmail_user or "").strip()
    clean_pass = re.sub(r"\s+", "", gmail_app_password or "")
    if not clean_user or not clean_pass:
        raise RuntimeError("gmail_user or gmail_app_password not configured for SMTP")

    mins = max(1, int(round(ttl_seconds / 60.0)))
    now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    msg = EmailMessage()
    msg["From"] = f"SITRAIN Classroom Console <{clean_user}>"
    msg["To"] = to_email
    msg["Subject"] = f"[SITRAIN] 本地教室授权台验证码 / Login Code: {code}"
    msg.set_content(
        f"您好 / Hello,\n\n"
        f"您的 SITRAIN 本地教室 Eigen 填密授权台一次性登录验证码为：\n"
        f"Your one-time verification code for the SITRAIN Classroom Console is:\n\n"
        f"    {code}\n\n"
        f"• 有效期 / Valid for: {mins} 分钟 ({mins} minutes)，验证一次后立即失效 (single-use).\n"
        f"• 请求时间 / Time: {now_str}\n"
        f"• 请求来源 / Client IP: {client_ip or '-'}\n\n"
        f"如果这不是您本人的操作，请忽略此邮件。\n"
        f"If you did not request this code, you can safely ignore this email.\n"
    )

    ssl_ctx = ssl.create_default_context()
    if int(smtp_port) == 465:
        with smtplib.SMTP_SSL(smtp_host, int(smtp_port), timeout=15, context=ssl_ctx) as srv:
            srv.login(clean_user, clean_pass)
            srv.send_message(msg)
    else:
        with smtplib.SMTP(smtp_host, int(smtp_port), timeout=15) as srv:
            srv.ehlo()
            srv.starttls(context=ssl_ctx)
            srv.ehlo()
            srv.login(clean_user, clean_pass)
            srv.send_message(msg)


def _normalize_email_addr(raw: str) -> str:
    addr = (raw or "").strip().lower()
    if not addr or len(addr) > 160 or any(c in addr for c in "\r\n\t "):
        return ""
    if addr.count("@") != 1:
        return ""
    local, domain = addr.split("@", 1)
    if not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        return ""
    return addr


class ClassroomAccessWindow:
    """Controls time-limited classroom password access (default 4h per click) with Email-OTP allowlist auth."""

    def __init__(
        self,
        *,
        require_window: bool = False,
        default_hours: float = 4.0,
        admin_emails: Sequence[str] = (),
        admin_tokens: Sequence[str] = (),
        session_ttl_seconds: int = 8 * 3600,
        otp_ttl_seconds: int = 300,
        email_cooldown_seconds: int = 60,
        ip_send_limit: int = 5,
        ip_send_window_seconds: int = 600,
        email_sender: Optional[Callable[[str, str, str], None]] = None,
    ) -> None:
        self.require_window = bool(require_window)
        self.default_hours = max(0.25, min(24.0, float(default_hours)))
        self._admin_emails: set[str] = {
            norm for e in admin_emails if (norm := _normalize_email_addr(str(e)))
        }
        self._admin_tokens = [str(t).strip() for t in admin_tokens if str(t).strip()]
        self._session_ttl = max(300, int(session_ttl_seconds))
        self._otp_ttl = max(60, int(otp_ttl_seconds))
        self._email_cooldown = max(10, int(email_cooldown_seconds))
        self._ip_send_limit = max(1, int(ip_send_limit))
        self._ip_send_window = max(60, int(ip_send_window_seconds))
        self._email_sender = email_sender

        self._lock = threading.Lock()
        self._expires_at: float = 0.0
        self._opened_at: float = 0.0
        self._logs: collections.deque[Dict[str, Any]] = collections.deque(maxlen=40)
        self._admin_fails: Dict[str, collections.deque[float]] = {}
        self._admin_locked_until: Dict[str, float] = {}
        self._pending_otps: Dict[str, Tuple[str, float]] = {}  # email -> (code, expires_at)
        self._email_last_sent: Dict[str, float] = {}  # email -> monotonic/unix ts
        self._ip_send_hits: Dict[str, collections.deque[float]] = {}
        self._admin_sessions: Dict[str, Tuple[str, float]] = {}  # session_token -> (actor, expires_at)

    def get_auth_config(self) -> Dict[str, Any]:
        return {
            "email_otp_enabled": bool(self._admin_emails and self._email_sender is not None),
            "token_login_enabled": bool(self._admin_tokens),
            "require_window": self.require_window,
            "default_hours": self.default_hours,
        }

    def _record_admin_fail_locked(self, client_ip: str, now: float) -> Tuple[bool, str]:
        if client_ip:
            q = self._admin_fails.setdefault(client_ip, collections.deque())
            cutoff = now - 300.0
            while q and q[0] < cutoff:
                q.popleft()
            q.append(now)
            if len(q) >= 5:
                self._admin_locked_until[client_ip] = now + 300.0
                q.clear()
                return False, "locked_out:300"
        return False, "invalid_credentials"

    def request_email_otp(self, email_raw: str, client_ip: str = "") -> Tuple[bool, str, int]:
        if not self._admin_emails or self._email_sender is None:
            return False, "email_otp_disabled", 0

        email_norm = _normalize_email_addr(email_raw)
        if not email_norm:
            return False, "invalid_email", 0

        now = time.time()
        with self._lock:
            lock_until = self._admin_locked_until.get(client_ip, 0.0)
            if lock_until > now:
                return False, "locked_out", max(1, int(lock_until - now))

            if client_ip:
                hits = self._ip_send_hits.setdefault(client_ip, collections.deque())
                cutoff = now - float(self._ip_send_window)
                while hits and hits[0] < cutoff:
                    hits.popleft()
                if len(hits) >= self._ip_send_limit:
                    retry_after = max(1, int(self._ip_send_window - (now - hits[0])))
                    return False, "rate_limited", retry_after
                hits.append(now)

            if email_norm not in self._admin_emails:
                self._logs.appendleft(
                    {
                        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                        "event": "blocked",
                        "status": "未授权邮箱请求",
                        "hostname": email_norm[:48],
                        "ip": client_ip or "-",
                    }
                )
                logger.warning("Classroom admin OTP denied (not in allowlist): email=%s ip=%s", email_norm, client_ip)
                # Return neutral success so attackers cannot enumerate allowlisted emails.
                return True, "sent_if_authorized", 0

            last_sent = self._email_last_sent.get(email_norm, 0.0)
            remain_cd = int(self._email_cooldown - (now - last_sent))
            if remain_cd > 0:
                return False, "cooldown", remain_cd

            code = f"{secrets.randbelow(1000000):06d}"
            self._pending_otps[email_norm] = (code, now + float(self._otp_ttl))
            self._email_last_sent[email_norm] = now

        try:
            self._email_sender(email_norm, code, client_ip)
        except Exception as exc:
            logger.error("Failed to send classroom admin OTP email to %s: %s", email_norm, exc)
            with self._lock:
                self._pending_otps.pop(email_norm, None)
                self._email_last_sent.pop(email_norm, None)
            return False, "smtp_error", 0

        with self._lock:
            self._logs.appendleft(
                {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time())),
                    "event": "otp_sent",
                    "status": "已发登录验证码",
                    "hostname": email_norm,
                    "ip": client_ip or "-",
                }
            )
        logger.info("Classroom admin OTP email sent to %s (ip=%s)", email_norm, client_ip)
        return True, "sent_if_authorized", self._email_cooldown

    def verify_email_otp(
        self, email_raw: str, code_raw: str, client_ip: str = ""
    ) -> Tuple[bool, str, Optional[str], int, str]:
        if not self._admin_emails or self._email_sender is None:
            return False, "email_otp_disabled", None, 0, ""

        email_norm = _normalize_email_addr(email_raw)
        code_clean = re.sub(r"\s+", "", code_raw or "")
        now = time.time()

        with self._lock:
            lock_until = self._admin_locked_until.get(client_ip, 0.0)
            if lock_until > now:
                return False, f"locked_out:{max(1, int(lock_until - now))}", None, 0, ""

            rec = self._pending_otps.get(email_norm) if email_norm in self._admin_emails else None
            if rec is None:
                _, err = self._record_admin_fail_locked(client_ip, now)
                return False, err if err.startswith("locked_out:") else "invalid_or_expired_code", None, 0, ""

            expected_code, exp_at = rec
            if now > exp_at:
                self._pending_otps.pop(email_norm, None)
                _, err = self._record_admin_fail_locked(client_ip, now)
                return False, err if err.startswith("locked_out:") else "invalid_or_expired_code", None, 0, ""

            if not code_clean or not hmac.compare_digest(code_clean, expected_code):
                _, err = self._record_admin_fail_locked(client_ip, now)
                return False, err if err.startswith("locked_out:") else "invalid_or_expired_code", None, 0, ""

            # Single-use OTP: invalidate immediately upon match
            self._pending_otps.pop(email_norm, None)
            self._admin_fails.pop(client_ip, None)

            # Prune expired admin sessions
            expired_sessions = [k for k, (_, exp) in self._admin_sessions.items() if exp < now]
            for k in expired_sessions:
                del self._admin_sessions[k]

            session_tok = secrets.token_urlsafe(32)
            self._admin_sessions[session_tok] = (email_norm, now + float(self._session_ttl))
            self._logs.appendleft(
                {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                    "event": "login",
                    "status": "讲师邮箱登录",
                    "hostname": email_norm,
                    "ip": client_ip or "-",
                }
            )
            logger.info("Classroom admin logged in via email OTP: email=%s ip=%s", email_norm, client_ip)
            return True, "", session_tok, self._session_ttl, email_norm

    def revoke_session(self, token: str) -> None:
        if not token:
            return
        with self._lock:
            self._admin_sessions.pop(token, None)

    def verify_admin(self, token: str, client_ip: str = "") -> Tuple[bool, str, str]:
        now = time.time()
        with self._lock:
            lock_until = self._admin_locked_until.get(client_ip, 0.0)
            if lock_until > now:
                return False, f"locked_out:{max(1, int(lock_until - now))}", ""

            if token:
                sess = self._admin_sessions.get(token)
                if sess is not None:
                    actor, exp_at = sess
                    if exp_at >= now:
                        self._admin_fails.pop(client_ip, None)
                        return True, "", actor
                    del self._admin_sessions[token]

                if any(hmac.compare_digest(token, exp) for exp in self._admin_tokens):
                    self._admin_fails.pop(client_ip, None)
                    return True, "", "备用口令管理员"

            _, err = self._record_admin_fail_locked(client_ip, now)
            return False, err if err.startswith("locked_out:") else "invalid_admin_token", ""

    def open_window(self, hours: Optional[float] = None, *, admin_ip: str = "", actor: str = "") -> Dict[str, Any]:
        dur_h = self.default_hours if hours is None else max(0.25, min(24.0, float(hours)))
        now = time.time()
        with self._lock:
            self._opened_at = now
            self._expires_at = now + dur_h * 3600.0
            self._logs.appendleft(
                {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                    "event": "opened",
                    "status": f"讲师开启 ({dur_h:g} 小时)",
                    "hostname": actor or "-",
                    "ip": admin_ip or "-",
                }
            )
            return self._status_locked(now, actor=actor)

    def close_window(self, *, admin_ip: str = "", actor: str = "") -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            self._expires_at = 0.0
            self._logs.appendleft(
                {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                    "event": "closed",
                    "status": "讲师手动关闭",
                    "hostname": actor or "-",
                    "ip": admin_ip or "-",
                }
            )
            return self._status_locked(now, actor=actor)

    def check_and_log_access(self, *, ip: str, hostname: str) -> Tuple[bool, int]:
        now = time.time()
        with self._lock:
            if not self.require_window:
                self._logs.appendleft(
                    {
                        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                        "event": "granted",
                        "status": "已放行(常开模式)",
                        "hostname": hostname,
                        "ip": ip,
                    }
                )
                return True, 0
            remain = int(self._expires_at - now)
            if remain > 0:
                self._logs.appendleft(
                    {
                        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                        "event": "granted",
                        "status": "已放行",
                        "hostname": hostname,
                        "ip": ip,
                    }
                )
                return True, remain
            self._logs.appendleft(
                {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                    "event": "blocked",
                    "status": "已拦截(未开启)",
                    "hostname": hostname,
                    "ip": ip,
                }
            )
            return False, 0

    def get_status(self, *, actor: str = "") -> Dict[str, Any]:
        with self._lock:
            return self._status_locked(time.time(), actor=actor)

    def _status_locked(self, now: float, *, actor: str = "") -> Dict[str, Any]:
        remain = max(0, int(self._expires_at - now))
        active = (not self.require_window) or (remain > 0)
        return {
            "require_window": self.require_window,
            "active": active,
            "remaining_seconds": remain,
            "default_hours": self.default_hours,
            "expires_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self._expires_at)) if remain > 0 else "",
            "server_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "actor": actor,
            "logs": list(self._logs),
        }


_CLASSROOM_ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>SITRAIN 本地教室 Eigen 自动填密授权台</title>
<style>
  :root{--bg:#0b1622;--card:#122234;--line:#233952;--teal:#00c4b3;--teal-d:#009999;--text:#eef5fa;--muted:#94a3b8;--red:#ef4444;--ok:#22c55e;}
  *{box-sizing:border-box;}
  body{margin:0;background:var(--bg);color:var(--text);font-family:"Microsoft YaHei","PingFang SC",-apple-system,sans-serif;padding:18px 14px 40px;}
  .wrap{max-width:640px;margin:0 auto;}
  .hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:12px;margin-bottom:16px;gap:10px;}
  .brand{font-size:17px;font-weight:700;color:var(--teal);}
  .sub{font-size:12px;color:var(--muted);margin-top:2px;}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px;}
  h3{margin:0 0 12px 0;font-size:15px;color:#fff;}
  label{display:block;font-size:12px;color:var(--muted);margin:8px 0 4px;}
  input{width:100%;padding:11px 12px;border-radius:8px;border:1px solid #304966;background:#0a1521;color:#fff;font-size:14px;outline:none;}
  input:focus{border-color:var(--teal);}
  .row{display:flex;gap:8px;align-items:stretch;}
  .row input{flex:1;min-width:0;}
  .btn-send{width:auto;white-space:nowrap;padding:0 14px;background:#16314c;border:1px solid #2e5a85;color:#7dd3fc;font-size:13px;font-weight:700;border-radius:8px;cursor:pointer;}
  .btn-send:disabled{opacity:.55;cursor:not-allowed;}
  .status-box{border-radius:10px;padding:16px;text-align:center;margin-bottom:14px;}
  .status-off{background:rgba(239,68,68,.12);border:1.5px solid rgba(239,68,68,.55);}
  .status-on{background:rgba(0,196,179,.12);border:1.5px solid var(--teal);}
  .st-title{font-size:18px;font-weight:800;margin-bottom:6px;}
  .st-timer{font-family:Consolas,"Courier New",monospace;font-size:34px;font-weight:800;letter-spacing:2px;color:#fff;margin:6px 0;}
  .st-sub{font-size:12.5px;color:#cbd5e1;}
  .btn{border:none;border-radius:9px;padding:13px 16px;font-size:15px;font-weight:700;cursor:pointer;width:100%;transition:opacity .15s;}
  .btn:hover{opacity:.92;}
  .btn:disabled{opacity:.55;cursor:not-allowed;}
  .btn-primary{background:linear-gradient(135deg,var(--teal-d),var(--teal));color:#04151a;}
  .btn-danger{background:rgba(239,68,68,.16);border:1px solid rgba(239,68,68,.55);color:#fca5a5;margin-top:10px;padding:10px 14px;font-size:13.5px;}
  .btn-ghost{background:transparent;border:1px solid var(--line);color:var(--muted);padding:6px 10px;font-size:12px;width:auto;white-space:nowrap;}
  .link-btn{background:none;border:none;color:var(--muted);font-size:12.5px;text-decoration:underline;cursor:pointer;padding:6px 0;margin-top:8px;display:inline-block;}
  .dur-row{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:12px;}
  .dur-btn{padding:8px 0;border-radius:8px;border:1px solid #2e4c6d;background:#0f2033;color:#cbd5e1;font-size:13px;font-weight:600;cursor:pointer;}
  .dur-btn.act{background:rgba(0,196,179,.2);border-color:var(--teal);color:#5eead4;}
  .msg-err{color:#fca5a5;font-size:13px;margin-top:8px;min-height:18px;}
  .msg-ok{color:#5eead4;font-size:13px;margin-top:8px;min-height:18px;}
  table{width:100%;border-collapse:collapse;font-size:12px;}
  th,td{text-align:left;padding:7px 5px;border-bottom:1px solid rgba(148,163,184,.15);word-break:break-all;}
  th{color:var(--muted);}
  .tag-ok{color:#4ade80;font-weight:700;}
  .tag-blk{color:#f87171;font-weight:700;}
  .tag-adm{color:#38bdf8;font-weight:600;}
  .hide{display:none!important;}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <div class="brand">SIEMENS SITRAIN · 本地教室填密授权台</div>
      <div id="hdrSub" class="sub">默认锁定 · 每次点击授权 4 小时 · 到期自动关闭防外泄</div>
    </div>
    <button id="btnOut" class="btn btn-ghost hide" onclick="logout()">退出</button>
  </div>

  <div id="loginCard" class="card">
    <h3>讲师身份验证</h3>

    <div id="emailPanel" class="hide">
      <label>授权讲师邮箱（仅白名单邮箱可接收验证码）</label>
      <div class="row">
        <input id="emailInp" type="email" autocomplete="email" placeholder="name@siemens.com" onkeydown="if(event.key==='Enter')sendOtp()">
        <button id="btnSendOtp" class="btn-send" onclick="sendOtp()">发送验证码</button>
      </div>
      <label>6 位一次性邮件验证码（5 分钟内有效）</label>
      <input id="otpInp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="请输入邮件收到的 6 位数字" onkeydown="if(event.key==='Enter')verifyOtp()">
      <button id="btnVerifyOtp" class="btn btn-primary" style="margin-top:12px;" onclick="verifyOtp()">验证并登录授权台</button>
      <div id="emsg" class="msg-ok"></div>
    </div>

    <div id="tokenPanel" class="hide">
      <label>管理员口令（classroom_admin_token）</label>
      <input id="tok" type="password" placeholder="请输入管理员口令" onkeydown="if(event.key==='Enter')loginToken()">
      <button class="btn btn-primary" style="margin-top:12px;" onclick="loginToken()">使用口令登录</button>
    </div>

    <div id="lerr" class="msg-err"></div>
    <button id="btnSwitchMode" class="link-btn hide" onclick="toggleAuthMode()">使用备用管理员口令登录</button>
  </div>

  <div id="appCard" class="hide">
    <div class="card">
      <div id="stBox" class="status-box status-off">
        <div id="stTitle" class="st-title">加载中...</div>
        <div id="stTimer" class="st-timer">--:--:--</div>
        <div id="stSub" class="st-sub"></div>
      </div>

      <div class="dur-row">
        <button class="dur-btn" data-h="1" onclick="pickH(1)">1 小时</button>
        <button class="dur-btn" data-h="2" onclick="pickH(2)">2 小时</button>
        <button class="dur-btn act" data-h="4" onclick="pickH(4)">4 小时</button>
        <button class="dur-btn" data-h="8" onclick="pickH(8)">8 小时</button>
      </div>
      <button id="btnOpen" class="btn btn-primary" onclick="openWin()">一键开启 / 重新计时 4 小时</button>
      <button class="btn btn-danger" onclick="closeWin()">立即关闭锁定（停止下发教室密码）</button>
      <div id="oerr" class="msg-err"></div>
    </div>

    <div class="card">
      <h3>最近访问与操作审计</h3>
      <table>
        <thead><tr><th>时间</th><th>状态</th><th>讲师 / 电脑名</th><th>来源 IP</th></tr></thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </div>
</div>
<script>
let TOK=sessionStorage.getItem("sitrain_cls_admin_tok")||"";
let HOURS=4, remainSec=0, active=false, reqWin=true, tickId=null, pollId=null, cdId=null, cdSec=0;
let AUTH_CFG={email_otp_enabled:false, token_login_enabled:true}, showingTokenFallback=false;

function esc(s){return String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmtHMS(s){s=Math.max(0,Math.floor(s));const h=Math.floor(s/3600),m=Math.floor((s%3600)/60),r=s%60;return `${String(h).padStart(2,"0")}:${String(m).padStart(2,"0")}:${String(r).padStart(2,"0")}`;}
function pickH(h){
  HOURS=h;
  document.querySelectorAll(".dur-btn").forEach(b=>b.classList.toggle("act",Number(b.dataset.h)===h));
  document.getElementById("btnOpen").textContent=`一键开启 / 重新计时 ${h} 小时`;
}
async function api(p,m="GET",b=null,withAuth=true){
  const headers={};
  if(withAuth && TOK) headers["Authorization"]="Bearer "+TOK;
  const o={method:m,headers,cache:"no-store"};
  if(b!==null){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(b);}
  const r=await fetch(p,o);
  const d=await r.json().catch(()=>({}));
  return {ok:r.ok,status:r.status,data:d};
}
function applyAuthPanels(){
  const ep=document.getElementById("emailPanel");
  const tp=document.getElementById("tokenPanel");
  const sw=document.getElementById("btnSwitchMode");
  document.getElementById("lerr").textContent="";
  if(AUTH_CFG.email_otp_enabled && !showingTokenFallback){
    ep.classList.remove("hide");
    tp.classList.add("hide");
    if(AUTH_CFG.token_login_enabled){
      sw.classList.remove("hide");
      sw.textContent="使用备用管理员口令登录";
    }else{
      sw.classList.add("hide");
    }
  }else if(AUTH_CFG.token_login_enabled){
    ep.classList.add("hide");
    tp.classList.remove("hide");
    if(AUTH_CFG.email_otp_enabled){
      sw.classList.remove("hide");
      sw.textContent="返回邮箱验证码登录";
    }else{
      sw.classList.add("hide");
    }
  }else{
    ep.classList.add("hide");
    tp.classList.add("hide");
    sw.classList.add("hide");
    document.getElementById("lerr").textContent="服务端尚未配置讲师邮箱白名单（classroom_admin_emails）或管理员口令";
  }
}
function toggleAuthMode(){
  showingTokenFallback=!showingTokenFallback;
  applyAuthPanels();
}
function startCooldown(sec){
  clearInterval(cdId);
  cdSec=Math.max(1,Math.floor(sec||60));
  const btn=document.getElementById("btnSendOtp");
  const upd=()=>{
    if(cdSec<=0){clearInterval(cdId);btn.disabled=false;btn.textContent="发送验证码";return;}
    btn.disabled=true;btn.textContent=`${cdSec}s 后重发`;cdSec--;
  };
  upd();
  cdId=setInterval(upd,1000);
}
async function sendOtp(){
  const em=document.getElementById("emailInp").value.trim();
  const lerr=document.getElementById("lerr"), emsg=document.getElementById("emsg");
  lerr.textContent=""; emsg.textContent="";
  if(!em || !em.includes("@")){lerr.textContent="请输入有效的讲师邮箱地址";return;}
  localStorage.setItem("sitrain_cls_admin_email",em);
  const btn=document.getElementById("btnSendOtp");
  btn.disabled=true; btn.textContent="发送中...";
  const r=await api("/api/classroom/admin/request-otp","POST",{email:em},false);
  if(!r.ok){
    btn.disabled=false; btn.textContent="发送验证码";
    if(r.data.error==="cooldown"){
      startCooldown(r.data.retry_after||60);
      lerr.textContent=`发送过于频繁，请 ${r.data.retry_after||60} 秒后再试`;
    }else if(r.status===429){
      lerr.textContent="请求过于频繁，请稍后再试";
    }else if(r.data.error==="smtp_error"){
      lerr.textContent="邮件发送失败，请检查云端 Gmail SMTP 配置或网络";
    }else{
      lerr.textContent="请输入有效的讲师邮箱地址";
    }
    return;
  }
  emsg.textContent="如该邮箱在讲师白名单中，6 位验证码已发送至邮箱（5 分钟内有效）";
  startCooldown(r.data.cooldown_seconds||60);
  document.getElementById("otpInp").focus();
}
async function verifyOtp(){
  const em=document.getElementById("emailInp").value.trim();
  const code=document.getElementById("otpInp").value.trim();
  const lerr=document.getElementById("lerr");
  lerr.textContent="";
  if(!em||!code){lerr.textContent="请输入邮箱和 6 位验证码";return;}
  localStorage.setItem("sitrain_cls_admin_email",em);
  const btn=document.getElementById("btnVerifyOtp");
  btn.disabled=true; btn.textContent="验证中...";
  const r=await api("/api/classroom/admin/verify-otp","POST",{email:em,code},false);
  btn.disabled=false; btn.textContent="验证并登录授权台";
  if(!r.ok){
    lerr.textContent=r.status===429?"输错过多，请 5 分钟后再试":"验证码错误或已过期，请重新获取";
    return;
  }
  TOK=r.data.session_token||"";
  sessionStorage.setItem("sitrain_cls_admin_tok",TOK);
  document.getElementById("otpInp").value="";
  document.getElementById("emsg").textContent="";
  enter(r.data.status);
}
async function loginToken(){
  const v=document.getElementById("tok").value.trim();
  if(!v)return;
  TOK=v;
  const r=await api("/api/classroom/admin/status");
  if(!r.ok){
    TOK="";
    document.getElementById("lerr").textContent=r.status===429?"输错过多，请 5 分钟后再试":"口令错误";
    return;
  }
  sessionStorage.setItem("sitrain_cls_admin_tok",TOK);
  document.getElementById("lerr").textContent="";
  enter(r.data);
}
async function logout(){
  if(TOK){try{await api("/api/classroom/admin/logout","POST",{});}catch(e){}}
  TOK="";sessionStorage.removeItem("sitrain_cls_admin_tok");
  clearInterval(tickId);clearInterval(pollId);
  document.getElementById("hdrSub").textContent="默认锁定 · 每次点击授权 4 小时 · 到期自动关闭防外泄";
  document.getElementById("appCard").classList.add("hide");
  document.getElementById("btnOut").classList.add("hide");
  document.getElementById("loginCard").classList.remove("hide");
  applyAuthPanels();
}
function enter(d){
  document.getElementById("loginCard").classList.add("hide");
  document.getElementById("appCard").classList.remove("hide");
  document.getElementById("btnOut").classList.remove("hide");
  if(d.default_hours && [1,2,4,8].includes(Number(d.default_hours))) pickH(Number(d.default_hours));
  render(d);
  clearInterval(tickId);clearInterval(pollId);
  tickId=setInterval(()=>{if(reqWin && remainSec>0){remainSec--;updateTimer();}else if(reqWin && active){refresh();}},1000);
  pollId=setInterval(refresh,5000);
}
async function refresh(){
  if(!TOK)return;
  const r=await api("/api/classroom/admin/status");
  if(r.status===401||r.status===403){logout();return;}
  if(r.ok)render(r.data);
}
function updateTimer(){
  document.getElementById("stTimer").textContent=reqWin?(remainSec>0?fmtHMS(remainSec):"已关闭"):"常开";
}
function render(d){
  reqWin=!!d.require_window;
  active=!!d.active;
  remainSec=Number(d.remaining_seconds||0);
  if(d.actor){
    document.getElementById("hdrSub").textContent=`当前讲师：${d.actor} · 每次开启计时 ${HOURS} 小时`;
  }
  const box=document.getElementById("stBox");
  box.className="status-box "+(active?"status-on":"status-off");
  if(!reqWin){
    document.getElementById("stTitle").textContent="⚠️ 常开模式（未启用限时开关）";
    document.getElementById("stSub").textContent="如需启用默认锁定，请在 config.json 设置 classroom_require_window: true";
  }else if(active && remainSec>0){
    document.getElementById("stTitle").textContent="🟢 已开启授课授权（允许教室自动填密）";
    document.getElementById("stSub").textContent=`到期自动关闭时间：${d.expires_at} · 再次点击下方按钮可重新计时 ${HOURS} 小时`;
  }else{
    document.getElementById("stTitle").textContent="🔴 已锁定关闭（拒绝所有自动填密请求）";
    document.getElementById("stSub").textContent=`上课前点击下方按钮即可开启 ${HOURS} 小时授权窗口`;
  }
  updateTimer();
  const logs=d.logs||[];
  document.getElementById("logBody").innerHTML=logs.length?logs.map(l=>{
    const cls=l.event==="granted"?"tag-ok":(l.event==="blocked"?"tag-blk":"tag-adm");
    return `<tr><td>${esc(l.time)}</td><td class="${cls}">${esc(l.status)}</td><td>${esc(l.hostname)}</td><td style="color:#94a3b8;">${esc(l.ip)}</td></tr>`;
  }).join(""):'<tr><td colspan="4" style="text-align:center;color:#64748b;padding:14px;">暂无记录</td></tr>';
}
async function openWin(){
  document.getElementById("oerr").textContent="";
  const r=await api("/api/classroom/admin/open","POST",{hours:HOURS});
  if(!r.ok){document.getElementById("oerr").textContent=r.data.error||"开启失败";return;}
  render(r.data);
}
async function closeWin(){
  document.getElementById("oerr").textContent="";
  const r=await api("/api/classroom/admin/close","POST",{});
  if(!r.ok){document.getElementById("oerr").textContent=r.data.error||"关闭失败";return;}
  render(r.data);
}
(async function init(){
  const savedEm=localStorage.getItem("sitrain_cls_admin_email")||"";
  if(savedEm) document.getElementById("emailInp").value=savedEm;
  const cfg=await api("/api/classroom/admin/config","GET",null,false);
  if(cfg.ok && cfg.data) AUTH_CFG=cfg.data;
  if(AUTH_CFG.default_hours && [1,2,4,8].includes(Number(AUTH_CFG.default_hours))) pickH(Number(AUTH_CFG.default_hours));
  if(TOK){
    const r=await api("/api/classroom/admin/status");
    if(r.ok){enter(r.data);return;}
    TOK="";sessionStorage.removeItem("sitrain_cls_admin_tok");
  }
  applyAuthPanels();
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------

VerifierFunc = Callable[[str, str, str, str], Tuple[bool, str]]


class OtpHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        store: OtpStore,
        accounts: Dict[str, Dict[str, Any]],
        rate_limiter: SimpleRateLimiter,
        *,
        vps_master_token: str = "",
        enable_public_web: bool = False,
        require_aliyun_attestation: bool = True,
        allowed_owner_account_ids: Sequence[str] = (),
        allowed_image_ids: Sequence[str] = (),
        aliyun_cert_pem: str = ALIYUN_ECS_CERT_PEM,
        challenge_store: Optional[ChallengeStore] = None,
        session_store: Optional[SessionStore] = None,
        pkcs7_verifier: VerifierFunc = verify_aliyun_pkcs7_openssl,
        classroom_login_password: str = "",
        classroom_token: str = "",
        classroom_window: Optional[ClassroomAccessWindow] = None,
    ) -> None:
        self.store = store
        self.accounts = accounts
        self.rate_limiter = rate_limiter
        self.vps_master_token = vps_master_token.strip()
        self.classroom_login_password = str(classroom_login_password or "")
        self.classroom_token = str(classroom_token or "").strip()
        self.classroom_window = classroom_window or ClassroomAccessWindow(
            require_window=False,
            default_hours=4.0,
            admin_tokens=[self.vps_master_token] if self.vps_master_token else (),
        )
        self.enable_public_web = bool(enable_public_web)
        self.require_aliyun_attestation = bool(require_aliyun_attestation)
        self.allowed_owner_account_ids = {str(x).strip() for x in allowed_owner_account_ids if str(x).strip()}
        self.allowed_image_ids = {str(x).strip() for x in allowed_image_ids if str(x).strip()}
        self.aliyun_cert_pem = aliyun_cert_pem
        self.challenge_store = challenge_store or ChallengeStore()
        self.session_store = session_store or SessionStore()
        self.pkcs7_verifier = pkcs7_verifier
        super().__init__(server_address, OtpRequestHandler)


class OtpRequestHandler(BaseHTTPRequestHandler):
    server: OtpHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        safe_path = urlparse(self.path).path
        logger.info("%s - %s %s", self._client_ip(), self.command, safe_path)

    def _client_ip(self) -> str:
        cf_ip = self.headers.get("CF-Connecting-IP")
        if cf_ip and cf_ip.strip():
            return cf_ip.strip()
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _send_common_headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(self, status: HTTPStatus, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_common_headers("application/json; charset=utf-8", len(body))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: HTTPStatus, body: bytes) -> None:
        self.send_response(status)
        self._send_common_headers("text/html; charset=utf-8", len(body))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self, max_bytes: int = 32768) -> Optional[Dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
            return None
        if length <= 0:
            return {}
        if length > max_bytes:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
            return None
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return None
        if not isinstance(obj, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_object_required"})
            return None
        return obj

    def _authorize_legacy(self, account_id: str, token: str) -> Optional[Dict[str, Any]]:
        acct = self.server.accounts.get(account_id)
        if acct is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return None
        expected = str(acct.get("token", ""))
        if not expected or not hmac.compare_digest(token, expected):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
            return None
        return acct

    def _extract_bearer_token(self) -> str:
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def do_POST(self) -> None:
        ip = self._client_ip()
        if not self.server.rate_limiter.allow(ip):
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate_limited"})
            return

        path = urlparse(self.path).path.rstrip("/") or "/"

        if path == "/api/vps/challenge":
            nonce, ttl = self.server.challenge_store.issue()
            self._send_json(HTTPStatus.OK, {"nonce": nonce, "expires_in": ttl, "client_ip": ip})
            return

        if path == "/api/vps/auth":
            self._handle_vps_auth(ip)
            return

        if path == "/api/classroom/pwd":
            self._handle_classroom_pwd(ip)
            return

        if path == "/api/classroom/admin/request-otp":
            self._handle_classroom_admin_request_otp(ip)
            return

        if path == "/api/classroom/admin/verify-otp":
            self._handle_classroom_admin_verify_otp(ip)
            return

        if path == "/api/classroom/admin/logout":
            self._handle_classroom_admin_logout()
            return

        if path == "/api/classroom/admin/open":
            self._handle_classroom_admin_open(ip)
            return

        if path == "/api/classroom/admin/close":
            self._handle_classroom_admin_close(ip)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _require_classroom_admin(self, client_ip: str) -> Optional[Tuple[ClassroomAccessWindow, str]]:
        win: Optional[ClassroomAccessWindow] = getattr(self.server, "classroom_window", None)
        if win is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return None
        tok = self._extract_bearer_token()
        ok, err, actor = win.verify_admin(tok, client_ip=client_ip)
        if not ok:
            if err.startswith("locked_out:"):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "locked_out", "retry_after": int(err.split(":")[1])})
            else:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_admin_token"})
            return None
        return win, actor

    def _handle_classroom_admin_request_otp(self, client_ip: str) -> None:
        win: Optional[ClassroomAccessWindow] = getattr(self.server, "classroom_window", None)
        if win is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        body = self._read_json_body()
        if body is None:
            return
        email_raw = str(body.get("email", "")).strip()
        ok, code_str, sec = win.request_email_otp(email_raw, client_ip=client_ip)
        if not ok:
            if code_str in ("rate_limited", "locked_out", "cooldown"):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": code_str, "retry_after": sec})
            elif code_str == "smtp_error":
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "smtp_error"})
            elif code_str == "email_otp_disabled":
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "email_otp_disabled"})
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_email"})
            return
        self._send_json(HTTPStatus.OK, {"ok": True, "status": code_str, "cooldown_seconds": sec or 60})

    def _handle_classroom_admin_verify_otp(self, client_ip: str) -> None:
        win: Optional[ClassroomAccessWindow] = getattr(self.server, "classroom_window", None)
        if win is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        body = self._read_json_body()
        if body is None:
            return
        email_raw = str(body.get("email", "")).strip()
        otp_code = str(body.get("code", "")).strip()
        ok, err, sess_tok, expires_in, actor = win.verify_email_otp(email_raw, otp_code, client_ip=client_ip)
        if not ok or not sess_tok:
            if err.startswith("locked_out:"):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "locked_out", "retry_after": int(err.split(":")[1])})
            else:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": err or "invalid_or_expired_code"})
            return
        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "session_token": sess_tok,
                "expires_in": expires_in,
                "actor": actor,
                "status": win.get_status(actor=actor),
            },
        )

    def _handle_classroom_admin_logout(self) -> None:
        win: Optional[ClassroomAccessWindow] = getattr(self.server, "classroom_window", None)
        if win is not None:
            win.revoke_session(self._extract_bearer_token())
        self._send_json(HTTPStatus.OK, {"ok": True})

    def _handle_classroom_admin_open(self, client_ip: str) -> None:
        auth = self._require_classroom_admin(client_ip)
        if auth is None:
            return
        win, actor = auth
        body = self._read_json_body()
        if body is None:
            return
        hours: Optional[float] = None
        if "hours" in body and body["hours"] is not None:
            try:
                hours = float(body["hours"])
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_hours"})
                return
        st = win.open_window(hours=hours, admin_ip=client_ip, actor=actor)
        logger.info("Classroom window opened by actor=%s ip=%s until=%s", actor, client_ip, st["expires_at"])
        self._send_json(HTTPStatus.OK, st)

    def _handle_classroom_admin_close(self, client_ip: str) -> None:
        auth = self._require_classroom_admin(client_ip)
        if auth is None:
            return
        win, actor = auth
        st = win.close_window(admin_ip=client_ip, actor=actor)
        logger.info("Classroom window closed by actor=%s ip=%s", actor, client_ip)
        self._send_json(HTTPStatus.OK, st)

    def _handle_classroom_pwd(self, client_ip: str) -> None:
        body = self._read_json_body()
        if body is None:
            return

        provided = self._extract_bearer_token()
        if not provided:
            provided = str(body.get("master_token") or body.get("classroom_token") or "").strip()

        expected = (getattr(self.server, "classroom_token", "") or "").strip() or (
            getattr(self.server, "vps_master_token", "") or ""
        ).strip()
        hostname = str(body.get("hostname", "")).strip()[:64] or "unknown-vm"

        if not provided or not expected or not hmac.compare_digest(provided, expected):
            logger.warning("Classroom pwd rejected (bad token) ip=%s host=%s", client_ip, hostname)
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_credentials"})
            return

        pwd = str(getattr(self.server, "classroom_login_password", "") or "")
        if not pwd:
            logger.warning("Classroom pwd requested but classroom_login_password is empty (ip=%s host=%s)", client_ip, hostname)
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "classroom_password_not_configured"})
            return

        win: Optional[ClassroomAccessWindow] = getattr(self.server, "classroom_window", None)
        if win is not None:
            allowed, remain = win.check_and_log_access(ip=client_ip, hostname=hostname)
            if not allowed:
                logger.warning("Classroom pwd blocked (window closed) ip=%s host=%s", client_ip, hostname)
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "error": "classroom_window_closed",
                        "message": "当前未在授课授权时段，请联系讲师开启",
                    },
                )
                return

        logger.info("Classroom pwd served: ip=%s host=%s", client_ip, hostname)
        self._send_json(HTTPStatus.OK, {"login_password": pwd})

    def _handle_vps_auth(self, client_ip: str) -> None:
        body = self._read_json_body()
        if body is None:
            return

        req_account_id = str(body.get("account_id", "")).strip()
        per_acct_token = str(body.get("token", "")).strip()
        master_token = str(body.get("master_token", "")).strip()
        demo_name = str(body.get("demo_name", "")).strip()
        nonce = str(body.get("nonce", "")).strip()
        raw_document = body.get("document")
        pkcs7 = body.get("pkcs7")

        # 1. Authenticate either via unified vps_master_token OR explicit per-account token
        using_master = False
        if master_token and self.server.vps_master_token and hmac.compare_digest(master_token, self.server.vps_master_token):
            using_master = True
        else:
            acct_check = self.server.accounts.get(req_account_id)
            expected_tok = str(acct_check.get("token", "")) if acct_check else ""
            if not acct_check or not expected_tok or not hmac.compare_digest(per_acct_token, expected_tok):
                logger.warning("VPS auth rejected (bad credentials) ip=%s account=%s demo=%s", client_ip, req_account_id, demo_name)
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_credentials"})
                return

        instance_id = "unverified"
        owner_id = "unverified"
        image_id = ""

        # 2. Alibaba Cloud ECS PKCS#7 Hardware Attestation
        if self.server.require_aliyun_attestation:
            if not self.server.challenge_store.consume(nonce):
                logger.warning("VPS auth rejected (invalid/expired nonce) ip=%s demo=%s", client_ip, demo_name)
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_or_expired_nonce"})
                return

            if not isinstance(raw_document, str) or not isinstance(pkcs7, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing_attestation_fields"})
                return

            ok, reason = self.server.pkcs7_verifier(raw_document, pkcs7, nonce, self.server.aliyun_cert_pem)
            if not ok:
                logger.warning("VPS auth rejected (PKCS7 failed: %s) ip=%s demo=%s", reason, client_ip, demo_name)
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_aliyun_signature"})
                return

            try:
                doc_obj = json.loads(raw_document)
            except Exception:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_document_json"})
                return

            owner_id = str(doc_obj.get("owner-account-id", "")).strip()
            instance_id = str(doc_obj.get("instance-id", "")).strip()
            image_id = str(doc_obj.get("image-id", "")).strip()

            if owner_id not in self.server.allowed_owner_account_ids:
                logger.warning(
                    "VPS auth rejected (unauthorized owner-account-id=%s) ip=%s instance=%s",
                    owner_id,
                    client_ip,
                    instance_id,
                )
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "unauthorized_aliyun_account"})
                return

            if self.server.allowed_image_ids and image_id not in self.server.allowed_image_ids:
                logger.warning(
                    "VPS auth rejected (unauthorized image-id=%s) ip=%s instance=%s",
                    image_id,
                    client_ip,
                    instance_id,
                )
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "unauthorized_aliyun_image"})
                return

        # 3. Resolve target account_id
        matched_by = "explicit"
        resolved_account_id: Optional[str] = None
        if not using_master or (req_account_id and req_account_id.lower() != "auto"):
            if req_account_id in self.server.accounts:
                resolved_account_id = req_account_id
                matched_by = "explicit"
        if resolved_account_id is None:
            resolved_account_id, matched_by = resolve_account_auto(
                self.server.accounts,
                image_id=image_id,
                demo_name=demo_name,
            )

        if not resolved_account_id or resolved_account_id not in self.server.accounts:
            logger.warning(
                "VPS attested OK but no account mapping matched: image_id=%s demo_name=%s instance=%s ip=%s",
                image_id,
                demo_name,
                instance_id,
                client_ip,
            )
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {
                    "error": "account_not_mapped",
                    "image_id": image_id,
                    "demo_name": demo_name,
                },
            )
            return

        acct = self.server.accounts[resolved_account_id]
        session_token, expires_in = self.server.session_store.create(
            account_id=resolved_account_id,
            instance_id=instance_id,
            owner_account_id=owner_id,
        )
        logger.info(
            "VPS attested OK: account=%s matched_by=%s demo=%s image=%s instance=%s ip=%s",
            resolved_account_id,
            matched_by,
            demo_name,
            image_id,
            instance_id,
            client_ip,
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "session_token": session_token,
                "expires_in": expires_in,
                "account_id": resolved_account_id,
                "email": str(acct["email"]),
                "login_password": str(acct.get("login_password", "")),
                "instance_id": instance_id,
                "matched_by": matched_by,
            },
        )

    def do_GET(self) -> None:
        ip = self._client_ip()
        if not self.server.rate_limiter.allow(ip):
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate_limited"})
            return

        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)

        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                self.server.store.get_health(
                    public_web_enabled=self.server.enable_public_web,
                    attestation_required=self.server.require_aliyun_attestation,
                ),
            )
            return

        if path == "/classroom-admin":
            self._send_html(HTTPStatus.OK, _CLASSROOM_ADMIN_HTML.encode("utf-8"))
            return

        if path == "/api/classroom/admin/config":
            win: Optional[ClassroomAccessWindow] = getattr(self.server, "classroom_window", None)
            if win is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            self._send_json(HTTPStatus.OK, win.get_auth_config())
            return

        if path == "/api/classroom/admin/status":
            auth = self._require_classroom_admin(ip)
            if auth is None:
                return
            win, actor = auth
            self._send_json(HTTPStatus.OK, win.get_status(actor=actor))
            return

        if path == "/api/vps/challenge":
            nonce, ttl = self.server.challenge_store.issue()
            self._send_json(HTTPStatus.OK, {"nonce": nonce, "expires_in": ttl, "client_ip": ip})
            return

        if path == "/api/vps/state":
            bearer = self._extract_bearer_token()
            sess = self.server.session_store.validate(bearer)
            if sess is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_or_expired_session"})
                return
            acct = self.server.accounts.get(sess.account_id)
            if acct is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "account_removed"})
                return

            wait_sec = 0.0
            last_uid: Optional[int] = None
            try:
                if "wait" in qs:
                    wait_sec = float(qs["wait"][0])
                if "last_uid" in qs and qs["last_uid"][0]:
                    last_uid = int(qs["last_uid"][0])
            except ValueError:
                pass

            if wait_sec > 0:
                self.server.store.wait_for_update(sess.account_id, last_uid, wait_sec)

            payload = self.server.store.get_status(
                sess.account_id,
                str(acct["email"]),
                login_password=str(acct.get("login_password", "")),
            )
            self._send_json(HTTPStatus.OK, payload)
            return

        if path.startswith("/v/") or path.startswith("/api/code/"):
            if not self.server.enable_public_web:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "public_web_disabled"})
                return

            token = (qs.get("token") or [""])[0]
            if path.startswith("/v/"):
                account_id = path[len("/v/") :]
                if "/" in account_id or not account_id:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    return
                acct = self._authorize_legacy(account_id, token)
                if acct is None:
                    return
                self._send_html(HTTPStatus.OK, render_otp_page(account_id, str(acct["email"]), token))
                return

            account_id = path[len("/api/code/") :]
            if "/" in account_id or not account_id:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            acct = self._authorize_legacy(account_id, token)
            if acct is None:
                return
            self._send_json(HTTPStatus.OK, self.server.store.get_status(account_id, str(acct["email"])))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})


# ---------------------------------------------------------------------------
# Configuration Helpers & CLI Entry Point
# ---------------------------------------------------------------------------


def _default_demo_names_for(account_id: str) -> List[str]:
    m = re.search(r"(\d+)$", account_id)
    if m:
        num = int(m.group(1))
        return [f"Eigen_Demo{num}", f"Eigen_Demo_{num}"]
    return []


def build_default_config(owner_account_id: str = "YOUR_ALIYUN_ACCOUNT_UID") -> Dict[str, Any]:
    accounts = {}
    for i in range(1, 5):
        aid = f"vlab{i:02d}"
        accounts[aid] = {
            "email": f"your-lab+{aid}@gmail.com",
            "token": secrets.token_urlsafe(24),
            "login_password": "",
            "demo_names": [f"Eigen_Demo{i}", f"Eigen_Demo_{i}"],
            "image_ids": [],
        }
    return {
        "gmail_user": "your-lab@gmail.com",
        "gmail_app_password": "REPLACE_WITH_16_CHAR_GMAIL_APP_PASSWORD",
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "mailbox": "INBOX",
        "allowed_senders": ["login@siemens.com"],
        "allowed_subjects": ["Your verification code"],
        "code_ttl_seconds": 300,
        "idle_refresh_seconds": 10,
        "listen_host": "0.0.0.0",
        "listen_port": 8085,
        "enable_public_web": False,
        "require_aliyun_attestation": True,
        "aliyun_owner_account_ids": [owner_account_id] if owner_account_id else [],
        "aliyun_allowed_image_ids": [],
        "session_ttl_seconds": 1800,
        "vps_master_token": secrets.token_urlsafe(24),
        "classroom_login_password": "",
        "classroom_require_window": True,
        "classroom_window_hours": 4,
        "classroom_admin_emails": ["trainer1@siemens.com"],
        "classroom_admin_token": "",
        "accounts": accounts,
    }


def upgrade_existing_config(config_path: Path, owner_account_id: str) -> Dict[str, Any]:
    """Safely upgrade existing config.json to v3 (adds vps_master_token, demo_names, image_ids)."""
    raw_text = config_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)

    backup_path = config_path.with_suffix(".json.bak")
    backup_path.write_text(raw_text, encoding="utf-8")
    try:
        os.chmod(backup_path, 0o600)
    except Exception:
        pass

    data["enable_public_web"] = False
    data["require_aliyun_attestation"] = True
    data["idle_refresh_seconds"] = 10
    if int(data.get("code_ttl_seconds", 600)) > 300:
        data["code_ttl_seconds"] = 300
    existing_owners = data.get("aliyun_owner_account_ids")
    if not isinstance(existing_owners, list):
        existing_owners = []
    if owner_account_id and owner_account_id not in existing_owners:
        existing_owners.append(owner_account_id)
    data["aliyun_owner_account_ids"] = existing_owners
    data.setdefault("aliyun_allowed_image_ids", [])
    data.setdefault("session_ttl_seconds", 1800)
    if not data.get("vps_master_token"):
        data["vps_master_token"] = secrets.token_urlsafe(24)
    data.setdefault("classroom_login_password", "")

    accounts = data.get("accounts", {})
    if isinstance(accounts, dict):
        for aid, info in accounts.items():
            if isinstance(info, dict):
                info.setdefault("login_password", "")
                if not info.get("demo_names"):
                    info["demo_names"] = _default_demo_names_for(aid)
                info.setdefault("image_ids", [])

    config_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(config_path, 0o600)
    except Exception:
        pass
    return data


def _extract_owner_ids(data: Dict[str, Any]) -> List[str]:
    owners: List[str] = []
    single = data.get("aliyun_owner_account_id")
    if single:
        owners.append(str(single).strip())
    multi = data.get("aliyun_owner_account_ids")
    if isinstance(multi, list):
        for item in multi:
            s = str(item).strip()
            if s and s not in owners:
                owners.append(s)
    return owners


def load_config(config_path: Path) -> Tuple[Dict[str, Any], Dict[str, str]]:
    if not config_path.exists():
        raise FileNotFoundError(
            f"Config file not found: {config_path}\n"
            f"Run: python3 server.py --init-config --config {config_path}"
        )
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not data.get("gmail_user") or not data.get("gmail_app_password"):
        raise ValueError("gmail_user and gmail_app_password must be set in config.json")
    if "REPLACE_WITH" in str(data["gmail_app_password"]):
        raise ValueError("Please replace gmail_app_password in config.json with your real Gmail App Password.")

    accounts = data.get("accounts")
    if not isinstance(accounts, dict) or not accounts:
        raise ValueError("config.json must define a non-empty 'accounts' object.")

    email_to_account: Dict[str, str] = {}
    for aid, info in accounts.items():
        addr = str(info.get("email", "")).strip().lower()
        tok = str(info.get("token", "")).strip()
        if not addr or not tok:
            raise ValueError(f"Account '{aid}' must define non-empty 'email' and 'token'.")
        email_to_account[addr] = aid

    require_att = bool(data.get("require_aliyun_attestation", True))
    owners = _extract_owner_ids(data)
    if require_att and not owners:
        raise ValueError(
            "require_aliyun_attestation is true, but aliyun_owner_account_ids is empty. "
            "Run --upgrade-config --owner-account-id <YOUR_UID>."
        )

    return data, email_to_account


def print_account_info(config: Dict[str, Any], public_url: str) -> None:
    master = config.get("vps_master_token", "")
    print("\n=== 统一安装密钥（所有阿里云 VPS 共用同一条安装命令，自动识别 Demo ID / Image ID）===")
    print(f"  vps_master_token = {master}")
    if master:
        print(f'  VPS 一键安装命令: powershell -ExecutionPolicy Bypass -File .\\install_vps.ps1 -ServerUrl "{public_url}" -MasterToken "{master}"')
    print("\n=== 各账号自动映射配置 ===")
    for aid, info in config.get("accounts", {}).items():
        pw_state = "已填密码" if info.get("login_password") else "未填 login_password"
        demos = ", ".join(info.get("demo_names") or [])
        imgs = ", ".join(info.get("image_ids") or []) or "(未绑 image_id，将按 Demo 名匹配)"
        print(f"  [{aid}] email={info['email']} | {pw_state}")
        print(f"    demo_names : {demos}")
        print(f"    image_ids  : {imgs}")
    print()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Eigen Gmail OTP Relay Server (AWS Ubuntu, Hardened v3)")
    parser.add_argument("--config", default="config.json", help="Path to config JSON file (default: config.json)")
    parser.add_argument("--init-config", action="store_true", help="Generate new config.json with random secure tokens")
    parser.add_argument(
        "--upgrade-config",
        action="store_true",
        help="Upgrade existing config.json to v3 (adds vps_master_token + Eigen_Demo1..4 auto mapping)",
    )
    parser.add_argument(
        "--owner-account-id",
        default="YOUR_ALIYUN_ACCOUNT_UID",
        help="Alibaba Cloud owner-account-id to allow (required for attestation)",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing config.json when using --init-config")
    parser.add_argument("--show-urls", action="store_true", help="Print unified master token & account mappings")
    parser.add_argument("--public-url", default="https://otp.your-domain.com", help="Public base URL")
    parser.add_argument("--test-imap", action="store_true", help="Test Gmail IMAP login and OpenSSL readiness, then exit")
    args = parser.parse_args(argv)

    config_path = Path(args.config)

    if args.init_config:
        if config_path.exists() and not args.force:
            print(f"[ERROR] {config_path} already exists. Pass --force or use --upgrade-config.", file=sys.stderr)
            return 1
        cfg = build_default_config(owner_account_id=args.owner_account_id)
        config_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            os.chmod(config_path, 0o600)
        except Exception:
            pass
        print(f"[OK] Generated {config_path} (public web disabled, Aliyun attestation enabled for {args.owner_account_id}).")
        print_account_info(cfg, args.public_url)
        return 0

    if args.upgrade_config:
        if not config_path.exists():
            print(f"[ERROR] {config_path} does not exist. Use --init-config instead.", file=sys.stderr)
            return 1
        cfg = upgrade_existing_config(config_path, owner_account_id=args.owner_account_id)
        print(f"[OK] Upgraded {config_path} to v3 (backup saved to {config_path.with_suffix('.json.bak')}).")
        print_account_info(cfg, args.public_url)
        return 0

    if args.show_urls:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        print_account_info(cfg, args.public_url)
        return 0

    try:
        config, email_to_account = load_config(config_path)
    except Exception as exc:
        logger.error("%s", exc)
        return 1

    store = OtpStore(code_ttl_seconds=int(config.get("code_ttl_seconds", 600)))
    watcher = GmailImapWatcher(config=config, store=store, email_to_account=email_to_account)

    if args.test_imap:
        openssl_path = shutil.which("openssl")
        if config.get("require_aliyun_attestation", True):
            if openssl_path:
                print(f"[OK] OpenSSL found: {openssl_path}")
            else:
                print("[FAIL] OpenSSL not found! Install via: sudo apt install -y openssl")
                return 1
        ok, msg = watcher.test_once()
        print(("[OK] " if ok else "[FAIL] ") + msg)
        return 0 if ok else 1

    listen_host = str(config.get("listen_host", "0.0.0.0"))
    listen_port = int(config.get("listen_port", 8085))
    rate_limiter = SimpleRateLimiter(
        max_requests=int(config.get("rate_limit_per_min", 120)),
        window_seconds=60,
    )

    cert_pem = ALIYUN_ECS_CERT_PEM
    custom_cert_path = config.get("aliyun_cert_path")
    if custom_cert_path:
        cert_pem = Path(custom_cert_path).read_text(encoding="utf-8")

    enable_public_web = bool(config.get("enable_public_web", False))
    require_attestation = bool(config.get("require_aliyun_attestation", True))
    allowed_owners = _extract_owner_ids(config)
    allowed_images = list(config.get("aliyun_allowed_image_ids", []))
    session_ttl = int(config.get("session_ttl_seconds", 1800))
    master_token = str(config.get("vps_master_token", "")).strip()
    classroom_pwd = str(config.get("classroom_login_password", ""))
    classroom_token = str(config.get("classroom_token", "")).strip()
    classroom_require_window = bool(config.get("classroom_require_window", False))
    classroom_window_hours = float(config.get("classroom_window_hours", 4.0))
    cls_admin_emails: List[str] = []
    raw_admin_emails = config.get("classroom_admin_emails")
    if isinstance(raw_admin_emails, list):
        for item in raw_admin_emails:
            em = _normalize_email_addr(str(item))
            if em and em not in cls_admin_emails:
                cls_admin_emails.append(em)
    elif isinstance(raw_admin_emails, str):
        for item in re.split(r"[,;\s]+", raw_admin_emails):
            em = _normalize_email_addr(item)
            if em and em not in cls_admin_emails:
                cls_admin_emails.append(em)

    cls_admin_tokens: List[str] = []
    single_cls_admin = str(config.get("classroom_admin_token", "")).strip()
    if single_cls_admin:
        cls_admin_tokens.append(single_cls_admin)
    extra_cls_admins = config.get("classroom_admin_tokens")
    if isinstance(extra_cls_admins, list):
        for item in extra_cls_admins:
            s = str(item).strip()
            if s and s not in cls_admin_tokens:
                cls_admin_tokens.append(s)

    smtp_host = str(config.get("smtp_host", "smtp.gmail.com")).strip() or "smtp.gmail.com"
    smtp_port = int(config.get("smtp_port", 465))
    gmail_user = str(config.get("gmail_user", "")).strip()
    gmail_app_password = str(config.get("gmail_app_password", ""))

    def _smtp_send_otp(to_addr: str, code: str, client_ip: str) -> None:
        send_classroom_admin_otp_email(
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            gmail_user=gmail_user,
            gmail_app_password=gmail_app_password,
            to_email=to_addr,
            code=code,
            client_ip=client_ip,
        )

    if classroom_require_window and not cls_admin_emails and not cls_admin_tokens:
        logger.warning(
            "classroom_require_window is enabled, but neither classroom_admin_emails nor classroom_admin_token is configured!"
        )

    classroom_window = ClassroomAccessWindow(
        require_window=classroom_require_window,
        default_hours=classroom_window_hours,
        admin_emails=cls_admin_emails,
        admin_tokens=cls_admin_tokens,
        email_sender=_smtp_send_otp if cls_admin_emails else None,
    )

    httpd = OtpHTTPServer(
        (listen_host, listen_port),
        store=store,
        accounts=config["accounts"],
        rate_limiter=rate_limiter,
        vps_master_token=master_token,
        enable_public_web=enable_public_web,
        require_aliyun_attestation=require_attestation,
        allowed_owner_account_ids=allowed_owners,
        allowed_image_ids=allowed_images,
        aliyun_cert_pem=cert_pem,
        session_store=SessionStore(ttl_seconds=session_ttl),
        classroom_login_password=classroom_pwd,
        classroom_token=classroom_token,
        classroom_window=classroom_window,
    )

    stop_once = threading.Event()

    def _handle_shutdown(signum: int, _frame: Any) -> None:
        if stop_once.is_set():
            return
        stop_once.set()
        logger.info("Received signal %s, shutting down gracefully...", signum)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_shutdown)
    signal.signal(signal.SIGTERM, _handle_shutdown)

    watcher.start()
    logger.info("HTTP server listening on http://%s:%d", listen_host, listen_port)
    logger.info(
        "Security mode: public_web=%s, aliyun_attestation=%s, master_token=%s, classroom_pwd=%s (timed_window=%s/%gh, admin_emails=%d, admin_tokens=%d), allowed_owners=%s",
        enable_public_web,
        require_attestation,
        "enabled" if master_token else "disabled",
        "enabled" if classroom_pwd else "disabled",
        "enabled" if classroom_require_window else "disabled",
        classroom_window_hours,
        len(cls_admin_emails),
        len(cls_admin_tokens),
        allowed_owners,
    )
    logger.info("Allowed accounts: %s", ", ".join(sorted(config["accounts"].keys())))

    try:
        httpd.serve_forever()
    finally:
        watcher.stop()
        httpd.server_close()
        logger.info("Server stopped.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
