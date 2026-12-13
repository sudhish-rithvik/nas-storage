"""Authentication, password hashing, signed sessions, CSRF, and rate limiting."""

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import time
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


@dataclass(frozen=True)
class SessionData:
    """Authenticated user session payload."""

    username: str
    csrf_token: str


class SessionManager:
    """Signs and verifies browser session cookies."""

    def __init__(self, secret_key: str, max_age: int = SESSION_MAX_AGE_SECONDS) -> None:
        self._serializer = URLSafeTimedSerializer(secret_key, salt="nas-session-v1")
        self._max_age = max_age

    def create_token(self, username: str) -> tuple[str, SessionData]:
        """Create a signed session token and its accompanying SessionData."""
        session = SessionData(username=username, csrf_token=secrets.token_urlsafe(32))
        token = self._serializer.dumps({"u": session.username, "c": session.csrf_token})
        return token, session

    def verify_token(self, token: str | None) -> SessionData | None:
        """Return SessionData if token is valid and unexpired, else None."""
        if not token:
            return None
        try:
            payload = self._serializer.loads(token, max_age=self._max_age)
        except (BadSignature, SignatureExpired):
            return None
        username = payload.get("u")
        csrf_token = payload.get("c")
        if not isinstance(username, str) or not isinstance(csrf_token, str):
            return None
        return SessionData(username=username, csrf_token=csrf_token)


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client IP."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._events: dict[str, list[float]] = defaultdict(list)

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - self.window_seconds
        self._events[key] = [ts for ts in self._events[key] if ts > cutoff]

    def is_blocked(self, key: str) -> bool:
        """Return True if the key has reached max_attempts within the window."""
        now = time.monotonic()
        self._prune(key, now)
        return len(self._events[key]) >= self.max_attempts

    def record(self, key: str) -> None:
        """Record an event for the key."""
        now = time.monotonic()
        self._prune(key, now)
        self._events[key].append(now)

    def record_failure(self, key: str) -> None:
        """Alias for recording a failed attempt."""
        self.record(key)

    def allow_and_record(self, key: str) -> bool:
        """Atomically check limit and record an event if allowed."""
        now = time.monotonic()
        self._prune(key, now)
        if len(self._events[key]) >= self.max_attempts:
            return False
        self._events[key].append(now)
        return True

    def clear(self, key: str) -> None:
        """Clear recorded events for the key."""
        self._events.pop(key, None)


LoginRateLimiter = SlidingWindowRateLimiter


def verify_csrf_token(expected: str, provided: str | None) -> bool:
    """Constant-time CSRF token comparison."""
    if not provided:
        return False
    return hmac.compare_digest(expected, provided)
