"""Application configuration loaded strictly from environment variables."""

from dataclasses import dataclass
import os
from dotenv import load_dotenv


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _require_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(
            f"Missing required environment variable: {name}. "
            "Configure it in .env or your cloud environment."
        )
    return value


@dataclass(frozen=True)
class Settings:
    """Validated runtime settings."""

    app_username: str | None
    app_password_hash: str
    app_password_plain: str | None
    disable_password_login: bool
    app_totp_secret: str | None
    google_client_id: str | None
    google_client_secret: str | None
    allowed_emails: frozenset[str]
    session_secret: str
    cookie_secure: bool
    public_base_url: str | None
    ftp_host: str
    ftp_port: int
    ftp_username: str
    ftp_password: str
    ftp_passive: bool
    ftp_tls: bool
    ftp_tls_verify: bool
    ftp_base_path: str
    ftp_timeout: int

    @property
    def google_oauth_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def password_login_enabled(self) -> bool:
        return not self.disable_password_login and bool(
            self.app_username and (self.app_password_hash or self.app_password_plain)
        )


def load_settings() -> Settings:
    """Load and validate application settings from environment variables."""
    load_dotenv()

    google_client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip() or None
    google_client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip() or None
    if bool(google_client_id) != bool(google_client_secret):
        raise RuntimeError(
            "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must both be set to enable Google OAuth."
        )

    raw_emails = os.getenv("ALLOWED_EMAILS", "")
    allowed_emails = frozenset(
        email.strip().lower() for email in raw_emails.split(",") if email.strip()
    )
    if google_client_id and not allowed_emails:
        raise RuntimeError(
            "ALLOWED_EMAILS must specify at least one email address when Google OAuth is enabled."
        )

    disable_password_login = _parse_bool(os.getenv("DISABLE_PASSWORD_LOGIN"), default=False)
    app_username = os.getenv("APP_USERNAME", "").strip() or None
    app_password_hash = os.getenv("APP_PASSWORD_HASH", "").strip()
    app_password_plain = os.getenv("APP_PASSWORD", "").strip() or None

    if not disable_password_login:
        if not app_username:
            if not google_client_id:
                raise RuntimeError("Missing required environment variable: APP_USERNAME.")
        elif not app_password_hash and not app_password_plain:
            raise RuntimeError(
                "Missing required environment variable: APP_PASSWORD_HASH (or APP_PASSWORD)."
            )
    elif not google_client_id:
        raise RuntimeError(
            "DISABLE_PASSWORD_LOGIN=true requires Google OAuth (GOOGLE_CLIENT_ID/SECRET)."
        )

    totp_secret = os.getenv("APP_TOTP_SECRET", "").strip().replace(" ", "").upper() or None

    base_path = os.getenv("FTP_BASE_PATH", "/").strip() or "/"
    if not base_path.startswith("/"):
        base_path = f"/{base_path}"

    public_base_url = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/") or None

    return Settings(
        app_username=app_username,
        app_password_hash=app_password_hash,
        app_password_plain=app_password_plain,
        disable_password_login=disable_password_login,
        app_totp_secret=totp_secret,
        google_client_id=google_client_id,
        google_client_secret=google_client_secret,
        allowed_emails=allowed_emails,
        session_secret=_require_env("SESSION_SECRET"),
        cookie_secure=_parse_bool(os.getenv("COOKIE_SECURE"), default=True),
        public_base_url=public_base_url,
        ftp_host=_require_env("FTP_HOST"),
        ftp_port=int(os.getenv("FTP_PORT", "21")),
        ftp_username=_require_env("FTP_USERNAME"),
        ftp_password=_require_env("FTP_PASSWORD"),
        ftp_passive=_parse_bool(os.getenv("FTP_PASSIVE"), default=True),
        ftp_tls=_parse_bool(os.getenv("FTP_TLS"), default=False),
        ftp_tls_verify=_parse_bool(os.getenv("FTP_TLS_VERIFY"), default=True),
        ftp_base_path=base_path.rstrip("/") or "/",
        ftp_timeout=int(os.getenv("FTP_TIMEOUT", "25")),
    )
