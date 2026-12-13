"""Comprehensive tests for auth, TOTP, OAuth, session revocation, security headers, and Drive APIs."""

import io
import re
import time
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient
import pytest

from app.auth import compute_totp, generate_totp_secret, hash_password, verify_password
from app.config import Settings
from app.ftp_client import (
    FtpEntry,
    InvalidPathError,
    normalize_remote_path,
    parse_list_line,
    sanitize_filename,
    sanitize_relative_subpath,
)
from app.main import create_app
from app.oauth import OAUTH_STATE_COOKIE, OAuthError


class FakeFtpClient:
    """In-memory fake FTP client for deterministic API and security testing."""

    def __init__(self) -> None:
        self.created_dirs: list[tuple[str | None, str]] = []
        self.uploaded: list[tuple[str | None, str, bytes, str | None]] = []
        self.renamed: list[tuple[str, str]] = []
        self.moved: list[tuple[str, str]] = []
        self.deleted: list[tuple[str, bool, bool]] = []
        self.files: dict[str, bytes] = {
            "/notes.txt": b"hello world!",
            "/photo.png": b"\x89PNG\r\n\x1a\n0123456789",
            "/evil.svg": b"<svg onload=alert(1)></svg>",
            "/binary.bin": b"\x00\x01\x02\x03",
        }

    def list_dir(self, raw_path: str | None) -> tuple[str, list[FtpEntry]]:
        path = normalize_remote_path(raw_path, "/")
        return path, [
            FtpEntry(name="Photos", path="/Photos", is_dir=True, size=0, modified="Dec 13 20:15"),
            FtpEntry(name="notes.txt", path="/notes.txt", is_dir=False, size=12, modified="Dec 13 20:20"),
            FtpEntry(name="photo.png", path="/photo.png", is_dir=False, size=18, modified="Dec 13 20:21"),
        ]

    def get_file_size(self, raw_path: str) -> int | None:
        path = normalize_remote_path(raw_path, "/")
        data = self.files.get(path)
        return len(data) if data is not None else None

    def read_preview_bytes(self, raw_path: str, max_bytes: int = 262_144) -> tuple[bytes, bool]:
        path = normalize_remote_path(raw_path, "/")
        data = self.files.get(path, b"")
        return data[:max_bytes], len(data) > max_bytes

    def stream_download(self, raw_path: str, start_offset: int = 0, end_offset: int | None = None):
        path = normalize_remote_path(raw_path, "/")
        filename = path.rsplit("/", 1)[-1]
        data = self.files.get(path, b"hello world!")
        sliced = data[start_offset : (end_offset + 1 if end_offset is not None else None)]
        return filename, iter([sliced])

    def stream_zip(self, raw_paths: list[str]):
        for p in raw_paths:
            normalize_remote_path(p, "/")
        return iter([b"PK\x05\x06" + b"\x00" * 18])

    def upload_file(self, raw_dir: str | None, filename: str, file_obj, relative_path: str | None = None) -> str:
        normalize_remote_path(raw_dir, "/")
        sanitize_filename(filename)
        if relative_path:
            sanitize_relative_subpath(relative_path)
        data = file_obj.read()
        self.uploaded.append((raw_dir, filename, data, relative_path))
        return f"/{relative_path or filename}"

    def create_dir(self, raw_dir: str | None, folder_name: str) -> str:
        normalize_remote_path(raw_dir, "/")
        sanitize_filename(folder_name)
        self.created_dirs.append((raw_dir, folder_name))
        return f"/{folder_name}"

    def rename_item(self, raw_path: str, new_name: str) -> str:
        normalize_remote_path(raw_path, "/")
        sanitize_filename(new_name)
        self.renamed.append((raw_path, new_name))
        return f"/{new_name}"

    def move_item(self, raw_path: str, raw_target_dir: str) -> str:
        normalize_remote_path(raw_path, "/")
        normalize_remote_path(raw_target_dir, "/")
        self.moved.append((raw_path, raw_target_dir))
        return f"{raw_target_dir}/{raw_path.rsplit('/', 1)[-1]}"

    def delete_item(self, raw_path: str, is_dir: bool, recursive: bool = False) -> None:
        normalize_remote_path(raw_path, "/")
        self.deleted.append((raw_path, is_dir, recursive))


class FakeGoogleOAuth:
    """Fake Google OAuth helper for testing PKCE state and allowlist flow."""

    def build_authorize_request(self, redirect_uri: str) -> tuple[str, str]:
        return f"https://accounts.google.com/o/oauth2/v2/auth?state=s123&redirect_uri={redirect_uri}", "signed-state"

    def exchange_and_verify(self, code: str, state: str, state_cookie: str | None) -> str:
        if state_cookie != "signed-state" or state != "s123":
            raise OAuthError("OAuth state mismatch (possible CSRF attempt).")
        if code == "bad-user":
            raise OAuthError("This Google account is not authorized to access this NAS.")
        return "owner@example.com"


def _make_settings(totp_secret: str | None = None, with_oauth: bool = False) -> Settings:
    return Settings(
        app_username="testuser",
        app_password_hash=hash_password("TestPass!123"),
        app_password_plain=None,
        disable_password_login=False,
        app_totp_secret=totp_secret,
        google_client_id="client-id" if with_oauth else None,
        google_client_secret="client-secret" if with_oauth else None,
        allowed_emails=frozenset({"owner@example.com"}) if with_oauth else frozenset(),
        session_secret="test-session-secret-not-for-prod",
        cookie_secure=False,
        public_base_url=None,
        ftp_host="127.0.0.1",
        ftp_port=21,
        ftp_username="ftpuser",
        ftp_password="ftppassword",
        ftp_passive=True,
        ftp_tls=False,
        ftp_tls_verify=True,
        ftp_base_path="/",
        ftp_timeout=10,
    )


def _login_and_get_csrf(client: TestClient, totp_code: str = "") -> str:
    resp = client.post(
        "/login",
        data={"username": "testuser", "password": "TestPass!123", "totp_code": totp_code},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    home = client.get("/")
    assert home.status_code == 200
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', home.text)
    assert match is not None
    return match.group(1)


def test_password_hashing_and_verification():
    hashed = hash_password("MyStrongPass#2026")
    assert hashed.startswith("scrypt$")
    assert verify_password("MyStrongPass#2026", hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_path_and_crlf_injection_blocked():
    assert normalize_remote_path("/Movies/2026") == "/Movies/2026"
    assert normalize_remote_path("") == "/"
    for bad in ("/../etc/passwd", "/foo\\bar", "/foo\x00bar", "/foo\r\nDELE bar", "/foo\nbar"):
        with pytest.raises(InvalidPathError):
            normalize_remote_path(bad)

    for bad_name in ("", ".", "..", "a/b", "file\r\nQUIT", "file\x00.txt"):
        with pytest.raises(InvalidPathError):
            sanitize_filename(bad_name)

    assert sanitize_relative_subpath("Photos/2026/pic.jpg") == ["Photos", "2026", "pic.jpg"]
    with pytest.raises(InvalidPathError):
        sanitize_relative_subpath("Photos/../secret.txt")


def test_parse_unix_and_dos_list_lines():
    dir_entry = parse_list_line("drwxr-xr-x 2 root root 4096 Dec 13 20:15 My Folder", "/")
    assert dir_entry is not None
    assert dir_entry.is_dir is True
    assert dir_entry.name == "My Folder"

    file_entry = parse_list_line("-rw-r--r-- 1 root root 2048 Dec 13 20:16 report.pdf", "/docs")
    assert file_entry is not None
    assert file_entry.is_dir is False
    assert file_entry.size == 2048
    assert file_entry.path == "/docs/report.pdf"

    dos_entry = parse_list_line("12-13-26 08:15PM <DIR> Backup", "/")
    assert dos_entry is not None
    assert dos_entry.is_dir is True
    assert dos_entry.name == "Backup"


def test_unauthenticated_redirects_headers_and_401():
    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)

    health = client.get("/health")
    assert health.json() == {"status": "ok"}
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"

    root_resp = client.get("/", follow_redirects=False)
    assert root_resp.status_code == 303
    assert root_resp.headers["location"] == "/login"
    assert client.get("/api/files").status_code == 401


def test_login_rate_limiting_and_same_origin_check():
    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)

    cross_origin = client.post(
        "/login",
        headers={"Origin": "https://attacker.example"},
        data={"username": "testuser", "password": "TestPass!123"},
    )
    assert cross_origin.status_code == 403

    for _ in range(5):
        resp = client.post("/login", data={"username": "testuser", "password": "bad"})
        assert resp.status_code == 401

    blocked = client.post("/login", data={"username": "testuser", "password": "TestPass!123"})
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"] == "300"


def test_totp_2fa_login_and_replay_protection():
    secret = generate_totp_secret()
    app = create_app(settings=_make_settings(totp_secret=secret), ftp_client=FakeFtpClient())
    client = TestClient(app)

    bad = client.post("/login", data={"username": "testuser", "password": "TestPass!123", "totp_code": "000000"})
    assert bad.status_code == 401

    code = compute_totp(secret, int(time.time() // 30))
    csrf = _login_and_get_csrf(client, totp_code=code)
    assert csrf

    # Reusing the exact same TOTP code in the same step must be rejected
    client2 = TestClient(app)
    replay = client2.post("/login", data={"username": "testuser", "password": "TestPass!123", "totp_code": code})
    assert replay.status_code == 401


def test_session_revocation_on_logout():
    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)
    csrf = _login_and_get_csrf(client)
    old_cookie = client.cookies.get("nas_session")
    assert old_cookie

    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert logout_resp.status_code == 303

    # Replay of the revoked session cookie must fail with 401
    replay_client = TestClient(app)
    replay_client.cookies.set("nas_session", old_cookie)
    assert replay_client.get("/api/files").status_code == 401


def test_google_oauth_flow_and_allowlist():
    app = create_app(
        settings=_make_settings(with_oauth=True),
        ftp_client=FakeFtpClient(),
        oauth_client=FakeGoogleOAuth(),
    )
    client = TestClient(app)

    start = client.get("/auth/google", follow_redirects=False)
    assert start.status_code == 302
    assert "accounts.google.com" in start.headers["location"]
    assert client.cookies.get(OAUTH_STATE_COOKIE) == "signed-state"

    # CSRF state mismatch rejected
    bad_state = client.get("/auth/google/callback?code=ok&state=wrong", follow_redirects=False)
    assert bad_state.status_code == 303
    assert "error=" in bad_state.headers["location"]

    # Unauthorized email rejected
    client.get("/auth/google", follow_redirects=False)
    bad_user = client.get("/auth/google/callback?code=bad-user&state=s123", follow_redirects=False)
    assert bad_user.status_code == 303
    assert "not+authorized" in bad_user.headers["location"] or "not%20authorized" in bad_user.headers["location"]

    # Authorized email succeeds and grants access
    client.get("/auth/google", follow_redirects=False)
    good = client.get("/auth/google/callback?code=ok&state=s123", follow_redirects=False)
    assert good.status_code == 303
    assert good.headers["location"] == "/"
    sec = client.get("/api/security-status").json()
    assert sec["auth_method"] == "google_oauth"


def test_drive_crud_preview_range_zip_and_xss_blocks():
    fake_ftp = FakeFtpClient()
    app = create_app(settings=_make_settings(), ftp_client=fake_ftp)
    client = TestClient(app)
    csrf = _login_and_get_csrf(client)

    # Preview image + range request
    img_prev = client.get("/api/preview?path=/photo.png")
    assert img_prev.status_code == 200
    assert img_prev.headers["content-type"] == "image/png"
    assert img_prev.headers["x-frame-options"] == "SAMEORIGIN"

    partial = client.get("/api/preview?path=/photo.png", headers={"Range": "bytes=0-3"})
    assert partial.status_code == 206
    assert partial.content == b"\x89PNG"
    assert partial.headers["content-range"] == "bytes 0-3/18"

    # SVG inline blocked to prevent XSS; text preview returns escaped JSON safely
    assert client.get("/api/preview?path=/evil.svg").status_code == 415
    svg_text = client.get("/api/preview-text?path=/evil.svg").json()
    assert svg_text["is_binary"] is False
    assert "<svg onload=alert(1)>" in svg_text["content"]

    bin_text = client.get("/api/preview-text?path=/binary.bin").json()
    assert bin_text["is_binary"] is True

    # Folder upload + move + recursive delete + zip download
    up = client.post(
        "/api/upload",
        headers={"X-CSRF-Token": csrf},
        data={"path": "/", "relative_path": "Trip/day1.txt"},
        files={"file": ("day1.txt", io.BytesIO(b"pic"), "text/plain")},
    )
    assert up.status_code == 200
    assert fake_ftp.uploaded[-1][3] == "Trip/day1.txt"

    mv = client.post(
        "/api/move",
        headers={"X-CSRF-Token": csrf},
        json={"path": "/notes.txt", "target_dir": "/Photos"},
    )
    assert mv.status_code == 200
    assert fake_ftp.moved == [("/notes.txt", "/Photos")]

    zip_resp = client.post(
        "/api/download-zip",
        data={"csrf_token": csrf, "paths_json": '["/notes.txt", "/Photos"]'},
    )
    assert zip_resp.status_code == 200
    assert zip_resp.headers["content-type"] == "application/zip"

    del_resp = client.post(
        "/api/delete",
        headers={"X-CSRF-Token": csrf},
        json={"path": "/Photos", "is_dir": True, "recursive": True},
    )
    assert del_resp.status_code == 200
    assert fake_ftp.deleted == [("/Photos", True, True)]


def test_ftp_and_os_errors_return_502_not_500():
    import ftplib

    class FailingFtpClient(FakeFtpClient):
        def list_dir(self, raw_path):
            raise TimeoutError("Connection timed out")

        def create_dir(self, raw_dir, folder_name):
            raise ftplib.error_perm("550 Permission denied")

    app = create_app(settings=_make_settings(), ftp_client=FailingFtpClient())
    client = TestClient(app)
    csrf = _login_and_get_csrf(client)

    list_resp = client.get("/api/files?path=/")
    assert list_resp.status_code == 502
    assert "Connection timed out" in list_resp.json()["detail"]

    mkdir_resp = client.post(
        "/api/mkdir",
        headers={"X-CSRF-Token": csrf},
        json={"path": "/", "name": "Test"},
    )
    assert mkdir_resp.status_code == 502
    assert "550 Permission denied" in mkdir_resp.json()["detail"]
