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

    app_username: str
    app_password_hash: str
    app_password_plain: str | None
    session_secret: str
    cookie_secure: bool
    ftp_host: str
    ftp_port: int
    ftp_username: str
    ftp_password: str
    ftp_passive: bool
    ftp_tls: bool
    ftp_base_path: str
    ftp_timeout: int
    storage_total_gb: float


def load_settings() -> Settings:
    """Load and validate application settings from environment variables."""
    load_dotenv()

    app_username = _require_env("APP_USERNAME")
    app_password_hash = os.getenv("APP_PASSWORD_HASH", "").strip()
    app_password_plain = os.getenv("APP_PASSWORD", "").strip() or None
    if not app_password_hash and not app_password_plain:
        raise RuntimeError(
            "Missing required environment variable: APP_PASSWORD_HASH "
            "(or APP_PASSWORD). Generate a hash with: python -m app.hash_password"
        )

    base_path = os.getenv("FTP_BASE_PATH", "/").strip() or "/"
    if not base_path.startswith("/"):
        base_path = f"/{base_path}"

    return Settings(
        app_username=app_username,
        app_password_hash=app_password_hash,
        app_password_plain=app_password_plain,
        session_secret=_require_env("SESSION_SECRET"),
        cookie_secure=_parse_bool(os.getenv("COOKIE_SECURE"), default=True),
        ftp_host=_require_env("FTP_HOST"),
        ftp_port=int(os.getenv("FTP_PORT", "21")),
        ftp_username=_require_env("FTP_USERNAME"),
        ftp_password=_require_env("FTP_PASSWORD"),
        ftp_passive=_parse_bool(os.getenv("FTP_PASSIVE"), default=True),
        ftp_tls=_parse_bool(os.getenv("FTP_TLS"), default=False),
        ftp_base_path=base_path.rstrip("/") or "/",
        ftp_timeout=int(os.getenv("FTP_TIMEOUT", "20")),
        storage_total_gb=float(os.getenv("STORAGE_TOTAL_GB", "500")),
    )
