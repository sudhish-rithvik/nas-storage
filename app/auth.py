"""Authentication, scrypt hashing, RFC 6238 TOTP, sessions, CSRF, and rate limiting."""

import base64
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import struct
import threading
import time
from urllib.parse import urlparse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

SESSION_COOKIE_NAME = "nas_session"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 12  # 12 hours


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash a password with scrypt and return 'scrypt$<salt_hex>$<digest_hex>'."""
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_bytes,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt${salt_bytes.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt_bytes = bytes.fromhex(parts[1])
        expected_digest = bytes.fromhex(parts[2])
    except ValueError:
        return False
    actual_digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_bytes,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def generate_totp_secret() -> str:
    """Generate a random 160-bit Base32 TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp(secret_b32: str, counter: int, digits: int = 6) -> str:
    """Compute RFC 6238 TOTP code for a given time-step counter."""
    normalized = secret_b32.strip().replace(" ", "").upper()
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


class TotpVerifier:
    """Validates 6-digit TOTP codes and prevents replay within the same step."""

    def __init__(self, secret_b32: str | None) -> None:
        self._secret = secret_b32
        self._last_used_step: int | None = None
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self._secret)

    def verify(self, code: str | None, window: int = 1) -> bool:
        if not self._secret:
            return True
        if not code:
            return False
        cleaned = code.strip().replace(" ", "")
        if len(cleaned) != 6 or not cleaned.isdigit():
            return False

        now_step = int(time.time() // 30)
        with self._lock:
            for offset in range(-window, window + 1):
                candidate_step = now_step + offset
                if self._last_used_step is not None and candidate_step <= self._last_used_step:
                    continue
                expected = compute_totp(self._secret, candidate_step)
                if hmac.compare_digest(cleaned, expected):
                    self._last_used_step = candidate_step
                    return True
        return False


@dataclass(frozen=True)
class SessionData:
    """Authenticated user session payload."""

    username: str
    auth_method: str
    csrf_token: str
    jti: str
    issued_at: int


class SessionRevocationStore:
    """Tracks logged-out session IDs (jti) until their natural expiry."""

    def __init__(self, ttl_seconds: int = SESSION_MAX_AGE_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._revoked: dict[str, float] = {}
        self._lock = threading.Lock()

    def revoke(self, jti: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            self._revoked[jti] = now + self._ttl

    def is_revoked(self, jti: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            return jti in self._revoked

    def _prune(self, now: float) -> None:
        expired = [key for key, exp in self._revoked.items() if exp <= now]
        for key in expired:
            del self._revoked[key]


class SessionManager:
    """Signs, verifies, and revokes browser session cookies."""

    def __init__(self, secret_key: str, max_age: int = SESSION_MAX_AGE_SECONDS) -> None:
        self._serializer = URLSafeTimedSerializer(secret_key, salt="nas-session-v2")
        self._max_age = max_age
        self._revocations = SessionRevocationStore(ttl_seconds=max_age)

    def create_token(self, username: str, auth_method: str = "password") -> tuple[str, SessionData]:
        """Create a signed session token and its accompanying SessionData."""
        session = SessionData(
            username=username,
            auth_method=auth_method,
            csrf_token=secrets.token_urlsafe(32),
            jti=secrets.token_urlsafe(16),
            issued_at=int(time.time()),
        )
        token = self._serializer.dumps(
            {
                "u": session.username,
                "m": session.auth_method,
                "c": session.csrf_token,
                "j": session.jti,
                "iat": session.issued_at,
            }
        )
        return token, session

    def verify_token(self, token: str | None) -> SessionData | None:
        """Return SessionData if token is valid, unexpired, and not revoked."""
        if not token:
            return None
        try:
            payload = self._serializer.loads(token, max_age=self._max_age)
        except (BadSignature, SignatureExpired):
            return None
        username = payload.get("u")
        auth_method = payload.get("m", "password")
        csrf_token = payload.get("c")
        jti = payload.get("j")
        issued_at = payload.get("iat", 0)
        if not all(isinstance(v, str) for v in (username, auth_method, csrf_token, jti)):
            return None
        if self._revocations.is_revoked(jti):
            return None
        return SessionData(
            username=username,
            auth_method=auth_method,
            csrf_token=csrf_token,
            jti=jti,
            issued_at=int(issued_at),
        )

    def revoke_session(self, session: SessionData) -> None:
        """Invalidate an active session immediately."""
        self._revocations.revoke(session.jti)


class LoginRateLimiter:
    """Sliding-window rate limiter for failed authentication attempts per IP."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def _prune(self, ip: str, now: float) -> None:
        cutoff = now - self.window_seconds
        self._failures[ip] = [ts for ts in self._failures[ip] if ts > cutoff]

    def is_blocked(self, ip: str) -> bool:
        """Return True if the IP has exceeded allowed failed attempts."""
        now = time.monotonic()
        with self._lock:
            self._prune(ip, now)
            return len(self._failures[ip]) >= self.max_attempts

    def record_failure(self, ip: str) -> None:
        """Record a failed login attempt for the IP."""
        now = time.monotonic()
        with self._lock:
            self._prune(ip, now)
            self._failures[ip].append(now)

    def clear(self, ip: str) -> None:
        """Clear recorded failures after a successful login."""
        with self._lock:
            self._failures.pop(ip, None)


def verify_csrf_token(expected: str, provided: str | None) -> bool:
    """Constant-time CSRF token comparison."""
    if not provided:
        return False
    return hmac.compare_digest(expected, provided)


def verify_same_origin(origin: str | None, referer: str | None, expected_host: str | None) -> bool:
    """Ensure Origin or Referer (when supplied by browser) matches the request host."""
    if not expected_host:
        return True
    candidate = origin or referer
    if not candidate:
        return True
    parsed = urlparse(candidate)
    if not parsed.netloc:
        return False
    return hmac.compare_digest(parsed.netloc.lower(), expected_host.lower())
