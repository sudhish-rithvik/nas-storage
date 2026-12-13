"""Tests for auth, path sanitization, CSRF, rate limiting, and FTP endpoints."""

import ftplib
import io
import re
from fastapi.testclient import TestClient
import pytest

from app.auth import hash_password, verify_password
from app.config import Settings
from app.ftp_client import (
    FtpEntry,
    InvalidPathError,
    _DirectoryCache,
    normalize_remote_path,
    parse_list_line,
    to_client_path,
)
from app.main import create_app


class FakeFtpClient:
    """In-memory fake FTP client for testing web routes without network access."""

    def __init__(self) -> None:
        self.created_dirs: list[tuple[str | None, str]] = []
        self.uploaded: list[tuple[str | None, str, bytes]] = []
        self.renamed: list[tuple[str, str]] = []
        self.deleted: list[tuple[str, bool]] = []

    def list_dir(
        self,
        raw_path: str | None,
        force_refresh: bool = False,
    ) -> tuple[str, list[FtpEntry]]:
        self.list_calls = getattr(self, "list_calls", 0) + 1
        self.last_force_refresh = force_refresh
        path = normalize_remote_path(raw_path, "/")
        return path, [
            FtpEntry(name="Photos", path="/Photos", is_dir=True, size=0, modified="Dec 13 20:15"),
            FtpEntry(name="notes.txt", path="/notes.txt", is_dir=False, size=12, modified="Dec 13 20:20"),
        ]

    def stream_download(self, raw_path: str):
        path = normalize_remote_path(raw_path, "/")
        filename = path.rsplit("/", 1)[-1]
        return filename, iter([b"hello ", b"world!"])

    def upload_file(self, raw_dir: str | None, filename: str, file_obj) -> str:
        data = file_obj.read()
        self.uploaded.append((raw_dir, filename, data))
        return f"/{filename}"

    def create_dir(self, raw_dir: str | None, folder_name: str) -> str:
        self.created_dirs.append((raw_dir, folder_name))
        return f"/{folder_name}"

    def rename_item(self, raw_path: str, new_name: str) -> str:
        self.renamed.append((raw_path, new_name))
        return f"/{new_name}"

    def delete_item(self, raw_path: str, is_dir: bool) -> None:
        self.deleted.append((raw_path, is_dir))

    def get_storage_usage(self, force_refresh: bool = False) -> dict:
        return {
            "used_bytes": 125_000_000_000,
            "total_bytes": 500_000_000_000,
            "percent": 25.0,
            "partial": False,
        }


def _make_settings() -> Settings:
    return Settings(
        app_username="testuser",
        app_password_hash=hash_password("TestPass!123"),
        app_password_plain=None,
        session_secret="test-session-secret-not-for-prod",
        cookie_secure=False,
        ftp_host="127.0.0.1",
        ftp_port=21,
        ftp_username="ftpuser",
        ftp_password="ftppassword",
        ftp_passive=True,
        ftp_tls=False,
        ftp_base_path="/",
        ftp_timeout=10,
        storage_total_gb=500.0,
    )


def _login_and_get_csrf(client: TestClient) -> str:
    resp = client.post(
        "/login",
        data={"username": "testuser", "password": "TestPass!123"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert "Max-Age=86400" in resp.headers.get("set-cookie", "")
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


def test_path_normalization_blocks_traversal():
    assert normalize_remote_path("/Movies/2026") == "/Movies/2026"
    assert normalize_remote_path("") == "/"
    with pytest.raises(InvalidPathError):
        normalize_remote_path("/../etc/passwd")
    with pytest.raises(InvalidPathError):
        normalize_remote_path("/foo\\bar")
    with pytest.raises(InvalidPathError):
        normalize_remote_path("/foo\x00bar")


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


def test_unauthenticated_redirects_and_api_401():
    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)

    assert client.get("/health").json() == {"status": "ok"}
    root_resp = client.get("/", follow_redirects=False)
    assert root_resp.status_code == 303
    assert root_resp.headers["location"] == "/login"

    api_resp = client.get("/api/files")
    assert api_resp.status_code == 401


def test_login_rate_limiting():
    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)

    for _ in range(5):
        resp = client.post("/login", data={"username": "testuser", "password": "bad"})
        assert resp.status_code == 401

    blocked = client.post("/login", data={"username": "testuser", "password": "TestPass!123"})
    assert blocked.status_code == 429


def test_authenticated_crud_and_csrf_protection():
    fake_ftp = FakeFtpClient()
    app = create_app(settings=_make_settings(), ftp_client=fake_ftp)
    client = TestClient(app)
    csrf = _login_and_get_csrf(client)

    listing = client.get("/api/files?path=/")
    assert listing.status_code == 200
    assert len(listing.json()["entries"]) == 2

    download = client.get("/api/download?path=/notes.txt")
    assert download.status_code == 200
    assert download.content == b"hello world!"

    # Missing CSRF must fail with 403
    no_csrf = client.post("/api/mkdir", json={"path": "/", "name": "TestDir"})
    assert no_csrf.status_code == 403

    mkdir_resp = client.post(
        "/api/mkdir",
        headers={"X-CSRF-Token": csrf},
        json={"path": "/", "name": "TestDir"},
    )
    assert mkdir_resp.status_code == 200
    assert fake_ftp.created_dirs == [("/", "TestDir")]

    upload_resp = client.post(
        "/api/upload",
        headers={"X-CSRF-Token": csrf},
        data={"path": "/"},
        files={"file": ("hello.txt", io.BytesIO(b"abc"), "text/plain")},
    )
    assert upload_resp.status_code == 200
    assert fake_ftp.uploaded == [("/", "hello.txt", b"abc")]

    rename_resp = client.post(
        "/api/rename",
        headers={"X-CSRF-Token": csrf},
        json={"path": "/notes.txt", "new_name": "renamed.txt"},
    )
    assert rename_resp.status_code == 200
    assert fake_ftp.renamed == [("/notes.txt", "renamed.txt")]

    delete_resp = client.post(
        "/api/delete",
        headers={"X-CSRF-Token": csrf},
        json={"path": "/renamed.txt", "is_dir": False},
    )
    assert delete_resp.status_code == 200
    assert fake_ftp.deleted == [("/renamed.txt", False)]


def test_ftp_error_returns_502_not_500():
    class FailingFtpClient(FakeFtpClient):
        def list_dir(self, raw_path: str | None, force_refresh: bool = False):
            raise ftplib.error_temp("425 Can't open data connection.")

    app = create_app(settings=_make_settings(), ftp_client=FailingFtpClient())
    client = TestClient(app)
    _login_and_get_csrf(client)

    resp = client.get("/api/files?path=/")
    assert resp.status_code == 502
    assert "425 Can't open data connection" in resp.json()["detail"]


def test_preview_endpoint_uses_safe_inline_mime_types():
    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)
    _login_and_get_csrf(client)

    txt_preview = client.get("/api/preview?path=/notes.txt")
    assert txt_preview.status_code == 200
    assert txt_preview.headers["content-disposition"].startswith("inline;")
    assert txt_preview.headers["content-type"].startswith("text/plain")
    assert txt_preview.headers["x-content-type-options"] == "nosniff"

    # HTML/SVG must be served as text/plain inline to prevent stored XSS
    html_preview = client.get("/api/preview?path=/page.html")
    assert html_preview.status_code == 200
    assert html_preview.headers["content-type"].startswith("text/plain")

    # Unknown binary extensions must fall back to attachment
    bin_preview = client.get("/api/preview?path=/archive.exe")
    assert bin_preview.status_code == 200
    assert bin_preview.headers["content-disposition"].startswith("attachment;")


def test_api_etag_304_and_static_cache_headers():
    fake_ftp = FakeFtpClient()
    app = create_app(settings=_make_settings(), ftp_client=fake_ftp)
    client = TestClient(app)
    _login_and_get_csrf(client)

    first = client.get("/api/files?path=/")
    assert first.status_code == 200
    etag = first.headers.get("etag")
    assert etag is not None
    assert "private" in first.headers["cache-control"]
    assert "stale-while-revalidate" in first.headers["cache-control"]

    not_modified = client.get("/api/files?path=/", headers={"If-None-Match": etag})
    assert not_modified.status_code == 304

    forced = client.get("/api/files?path=/&refresh=true", headers={"If-None-Match": etag})
    assert forced.status_code == 200
    assert fake_ftp.last_force_refresh is True

    static_resp = client.get("/static/styles.css?v=4")
    assert static_resp.status_code == 200
    assert "immutable" in static_resp.headers["cache-control"]


def test_directory_cache_hit_and_invalidation():
    cache = _DirectoryCache(ttl_seconds=30, max_entries=10)
    entries = [FtpEntry(name="a.txt", path="/usb1_1/a.txt", is_dir=False, size=5, modified="")]
    cache.set("/usb1_1", entries)
    cache.set("/usb1_1/sub", entries)

    assert cache.get("/usb1_1") == entries
    cache.invalidate("/usb1_1")
    assert cache.get("/usb1_1") is None
    assert cache.get("/usb1_1/sub") is None


def test_base_path_mapping_and_storage_endpoint():
    assert normalize_remote_path("/", "/usb1_1") == "/usb1_1"
    assert normalize_remote_path("/pictures", "/usb1_1") == "/usb1_1/pictures"
    assert to_client_path("/usb1_1", "/usb1_1") == "/"
    assert to_client_path("/usb1_1/pictures", "/usb1_1") == "/pictures"

    app = create_app(settings=_make_settings(), ftp_client=FakeFtpClient())
    client = TestClient(app)
    _login_and_get_csrf(client)

    storage_resp = client.get("/api/storage")
    assert storage_resp.status_code == 200
    data = storage_resp.json()
    assert data["percent"] == 25.0
    assert data["used_bytes"] == 125_000_000_000
    assert data["total_bytes"] == 500_000_000_000
