"""FTP client wrapper with connection pooling, directory caching, and streaming."""

from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import ftplib
import posixpath
import queue
import re
import threading
import time
from typing import BinaryIO, Iterator

from app.config import Settings

_UNIX_LIST_RE = re.compile(
    r"^(?P<type>[dl\-])[rwxstST\-]{9}\s+\d+\s+\S+\s+\S+\s+"
    r"(?P<size>\d+)\s+(?P<date>\S+\s+\S+\s+\S+)\s+(?P<name>.+)$"
)
_DOS_LIST_RE = re.compile(
    r"^(?P<date>\d{2}-\d{2}-\d{2,4}\s+\d{2}:\d{2}[AP]M)\s+"
    r"(?P<size_or_dir><DIR>|\d+)\s+(?P<name>.+)$",
    re.IGNORECASE,
)


class InvalidPathError(ValueError):
    """Raised when a client supplies an unsafe or malformed remote path."""


@dataclass(frozen=True)
class FtpEntry:
    """Normalized directory entry returned by the FTP server."""

    name: str
    path: str
    is_dir: bool
    size: int
    modified: str

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_remote_path(raw_path: str | None, base_path: str = "/") -> str:
    """Normalize a client-supplied relative path into an absolute FTP path under base_path."""
    candidate = (raw_path or "/").strip()
    if "\x00" in candidate or "\\" in candidate:
        raise InvalidPathError("Invalid characters in path.")

    parts = [p for p in candidate.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise InvalidPathError("Parent directory traversal ('..') is not allowed.")

    rel_path = "/".join(parts)
    base = base_path.rstrip("/") or "/"
    if base == "/":
        return f"/{rel_path}" if rel_path else "/"
    joined = posixpath.normpath(f"{base}/{rel_path}" if rel_path else base)
    if joined != base and not joined.startswith(f"{base}/"):
        raise InvalidPathError("Path escapes configured base directory.")
    return joined


def to_client_path(ftp_path: str, base_path: str = "/") -> str:
    """Strip base_path prefix so the frontend always sees paths relative to My Drive ('/')."""
    base = base_path.rstrip("/") or "/"
    if base == "/":
        return ftp_path or "/"
    if ftp_path == base:
        return "/"
    prefix = f"{base}/"
    if ftp_path.startswith(prefix):
        return f"/{ftp_path[len(prefix):]}"
    return ftp_path


def sanitize_filename(name: str) -> str:
    """Validate a single file or folder name (no slashes or traversal)."""
    cleaned = name.strip()
    if not cleaned or cleaned in {".", ".."}:
        raise InvalidPathError("Name cannot be empty, '.', or '..'.")
    if any(ch in cleaned for ch in ("/", "\\", "\x00")):
        raise InvalidPathError("Name cannot contain slashes or null bytes.")
    return cleaned


def parse_list_line(line: str, parent_path: str) -> FtpEntry | None:
    """Parse a Unix or DOS FTP LIST line into an FtpEntry."""
    stripped = line.strip()
    if not stripped or stripped.startswith("total "):
        return None

    unix_match = _UNIX_LIST_RE.match(stripped)
    if unix_match:
        name = unix_match.group("name").strip()
        if name in {".", ".."}:
            return None
        entry_type = unix_match.group("type")
        if entry_type == "l" and " -> " in name:
            name = name.split(" -> ", 1)[0].strip()
        is_dir = entry_type == "d"
        size = 0 if is_dir else int(unix_match.group("size"))
        modified = " ".join(unix_match.group("date").split())
        full_path = posixpath.join(parent_path, name)
        return FtpEntry(
            name=name,
            path=full_path,
            is_dir=is_dir,
            size=size,
            modified=modified,
        )

    dos_match = _DOS_LIST_RE.match(stripped)
    if dos_match:
        name = dos_match.group("name").strip()
        if name in {".", ".."}:
            return None
        size_or_dir = dos_match.group("size_or_dir").upper()
        is_dir = size_or_dir == "<DIR>"
        size = 0 if is_dir else int(size_or_dir)
        modified = " ".join(dos_match.group("date").split())
        full_path = posixpath.join(parent_path, name)
        return FtpEntry(
            name=name,
            path=full_path,
            is_dir=is_dir,
            size=size,
            modified=modified,
        )

    return None


def _format_mlsd_time(raw_modify: str | None) -> str:
    if not raw_modify or len(raw_modify) < 12:
        return ""
    return (
        f"{raw_modify[0:4]}-{raw_modify[4:6]}-{raw_modify[6:8]} "
        f"{raw_modify[8:10]}:{raw_modify[10:12]}"
    )


class _DirectoryCache:
    """Thread-safe bounded TTL cache for FTP directory listings."""

    def __init__(self, ttl_seconds: int = 45, max_entries: int = 128) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, list[FtpEntry]]] = OrderedDict()

    def get(self, path: str) -> list[FtpEntry] | None:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(path)
            if item is None:
                return None
            expires_at, entries = item
            if now >= expires_at:
                self._store.pop(path, None)
                return None
            self._store.move_to_end(path)
            return list(entries)

    def set(self, path: str, entries: list[FtpEntry]) -> None:
        expires_at = time.monotonic() + self._ttl
        with self._lock:
            self._store[path] = (expires_at, list(entries))
            self._store.move_to_end(path)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def invalidate(self, path: str | None = None) -> None:
        with self._lock:
            if path is None:
                self._store.clear()
                return
            self._store.pop(path, None)
            prefix = "/" if path == "/" else f"{path}/"
            stale = [k for k in self._store if k.startswith(prefix)]
            for key in stale:
                self._store.pop(key, None)


class FtpNasClient:
    """Thread-safe FTP client with connection pooling and directory listing cache."""

    def __init__(
        self,
        settings: Settings,
        cache_ttl: int = 45,
        pool_size: int = 3,
        pool_idle_seconds: int = 45,
    ) -> None:
        self._settings = settings
        self._cache = _DirectoryCache(ttl_seconds=cache_ttl)
        self._pool_size = pool_size
        self._pool_idle_seconds = pool_idle_seconds
        self._pool_lock = threading.Lock()
        self._pool: list[tuple[float, ftplib.FTP]] = []
        self._mlsd_supported: bool | None = None
        self._storage_lock = threading.Lock()
        self._storage_cache: tuple[float, dict] | None = None

    def _open_new_connection(self) -> ftplib.FTP:
        ftp: ftplib.FTP = (
            ftplib.FTP_TLS(timeout=self._settings.ftp_timeout)
            if self._settings.ftp_tls
            else ftplib.FTP(timeout=self._settings.ftp_timeout)
        )
        ftp.connect(self._settings.ftp_host, self._settings.ftp_port)
        ftp.login(self._settings.ftp_username, self._settings.ftp_password)
        if isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.set_pasv(self._settings.ftp_passive)
        ftp.encoding = "utf-8"
        return ftp

    def _borrow_connection(self) -> ftplib.FTP:
        now = time.monotonic()
        while True:
            candidate: ftplib.FTP | None = None
            with self._pool_lock:
                while self._pool:
                    last_used, ftp = self._pool.pop()
                    if now - last_used <= self._pool_idle_seconds:
                        candidate = ftp
                        break
                    self._safe_close(ftp)
            if candidate is None:
                return self._open_new_connection()
            try:
                candidate.voidcmd("NOOP")
                return candidate
            except Exception:
                self._safe_close(candidate)

    def _release_connection(self, ftp: ftplib.FTP, healthy: bool) -> None:
        if not healthy:
            self._safe_close(ftp)
            return
        now = time.monotonic()
        with self._pool_lock:
            if len(self._pool) < self._pool_size:
                self._pool.append((now, ftp))
                return
        self._safe_close(ftp)

    @staticmethod
    def _safe_close(ftp: ftplib.FTP) -> None:
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass

    @contextmanager
    def _connect(self) -> Iterator[ftplib.FTP]:
        ftp = self._borrow_connection()
        healthy = False
        try:
            yield ftp
            healthy = True
        finally:
            self._release_connection(ftp, healthy=healthy)

    def _fetch_mlsd(self, ftp: ftplib.FTP, path: str) -> list[FtpEntry]:
        entries: list[FtpEntry] = []
        for name, facts in ftp.mlsd(path):
            if name in {".", ".."}:
                continue
            entry_type = facts.get("type", "").lower()
            if entry_type in {"cdir", "pdir"}:
                continue
            is_dir = entry_type == "dir"
            size = 0 if is_dir else int(facts.get("size", 0) or 0)
            entries.append(
                FtpEntry(
                    name=name,
                    path=posixpath.join(path, name),
                    is_dir=is_dir,
                    size=size,
                    modified=_format_mlsd_time(facts.get("modify")),
                )
            )
        return entries

    def _fetch_list(self, ftp: ftplib.FTP, path: str) -> list[FtpEntry]:
        lines: list[str] = []
        ftp.cwd(path)
        ftp.retrlines("LIST", lines.append)
        entries: list[FtpEntry] = []
        for line in lines:
            parsed = parse_list_line(line, path)
            if parsed is not None:
                entries.append(parsed)
        return entries

    def _list_raw(self, ftp: ftplib.FTP, ftp_path: str) -> list[FtpEntry]:
        if self._mlsd_supported is False:
            raw_entries = self._fetch_list(ftp, ftp_path)
        else:
            try:
                raw_entries = self._fetch_mlsd(ftp, ftp_path)
                self._mlsd_supported = True
            except ftplib.error_perm:
                self._mlsd_supported = False
                raw_entries = self._fetch_list(ftp, ftp_path)
        return [
            FtpEntry(
                name=e.name,
                path=to_client_path(e.path, self._settings.ftp_base_path),
                is_dir=e.is_dir,
                size=e.size,
                modified=e.modified,
            )
            for e in raw_entries
        ]

    def list_dir(
        self,
        raw_path: str | None,
        force_refresh: bool = False,
    ) -> tuple[str, list[FtpEntry]]:
        """List directory contents sorted with folders first (cached by TTL)."""
        ftp_path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        client_path = to_client_path(ftp_path, self._settings.ftp_base_path)
        if not force_refresh:
            cached = self._cache.get(ftp_path)
            if cached is not None:
                return client_path, cached

        with self._connect() as ftp:
            entries = self._list_raw(ftp, ftp_path)

        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        self._cache.set(ftp_path, entries)
        return client_path, entries

    def get_storage_usage(
        self,
        force_refresh: bool = False,
        max_seconds: float = 8.0,
        max_dirs: int = 300,
    ) -> dict:
        """Compute occupied storage bytes and percentage under ftp_base_path."""
        now = time.monotonic()
        with self._storage_lock:
            if not force_refresh and self._storage_cache is not None:
                expires_at, cached_usage = self._storage_cache
                if now < expires_at:
                    return dict(cached_usage)

        root_ftp = normalize_remote_path("/", self._settings.ftp_base_path)
        used_bytes = 0
        scanned_dirs = 0
        partial = False
        deadline = time.monotonic() + max_seconds
        pending = [root_ftp]

        with self._connect() as ftp:
            while pending:
                if scanned_dirs >= max_dirs or time.monotonic() >= deadline:
                    partial = True
                    break
                current_ftp = pending.pop(0)
                scanned_dirs += 1
                try:
                    raw_entries = (
                        self._fetch_list(ftp, current_ftp)
                        if self._mlsd_supported is False
                        else self._fetch_mlsd(ftp, current_ftp)
                    )
                except ftplib.error_perm:
                    self._mlsd_supported = False
                    raw_entries = self._fetch_list(ftp, current_ftp)

                for item in raw_entries:
                    if item.is_dir:
                        if item.name not in {"$RECYCLE.BIN", "System Volume Information"}:
                            pending.append(item.path)
                    else:
                        used_bytes += item.size

        total_bytes = max(int(self._settings.storage_total_gb * 1_000_000_000), 1)
        percent = min(round((used_bytes / total_bytes) * 100, 1), 100.0)
        usage = {
            "used_bytes": used_bytes,
            "total_bytes": total_bytes,
            "percent": percent,
            "partial": partial,
        }
        with self._storage_lock:
            self._storage_cache = (time.monotonic() + 300, dict(usage))
        return usage

    def stream_download(self, raw_path: str) -> tuple[str, Iterator[bytes]]:
        """Stream a remote file in chunks without buffering the whole file in RAM."""
        path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        filename = posixpath.basename(path)
        if not filename:
            raise InvalidPathError("Cannot download root directory.")

        chunk_queue: queue.Queue[bytes | Exception | None] = queue.Queue(maxsize=32)
        cancel_event = threading.Event()

        def _worker() -> None:
            try:
                with self._connect() as ftp:
                    def _on_chunk(data: bytes) -> None:
                        if cancel_event.is_set():
                            raise RuntimeError("Download cancelled by client.")
                        chunk_queue.put(data)

                    ftp.retrbinary(f"RETR {path}", _on_chunk, blocksize=65536)
                chunk_queue.put(None)
            except Exception as exc:
                chunk_queue.put(exc)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()

        def _iterator() -> Iterator[bytes]:
            try:
                while True:
                    item = chunk_queue.get()
                    if item is None:
                        break
                    if isinstance(item, Exception):
                        raise item
                    yield item
            finally:
                cancel_event.set()

        return filename, _iterator()

    def upload_file(self, raw_dir: str | None, filename: str, file_obj: BinaryIO) -> str:
        """Upload a file stream to the given remote directory."""
        directory = normalize_remote_path(raw_dir, self._settings.ftp_base_path)
        safe_name = sanitize_filename(filename)
        remote_path = posixpath.join(directory, safe_name)
        with self._connect() as ftp:
            ftp.storbinary(f"STOR {remote_path}", file_obj, blocksize=65536)
        self._cache.invalidate(directory)
        with self._storage_lock:
            self._storage_cache = None
        return to_client_path(remote_path, self._settings.ftp_base_path)

    def create_dir(self, raw_dir: str | None, folder_name: str) -> str:
        """Create a new directory inside raw_dir."""
        parent = normalize_remote_path(raw_dir, self._settings.ftp_base_path)
        safe_name = sanitize_filename(folder_name)
        target = posixpath.join(parent, safe_name)
        with self._connect() as ftp:
            ftp.mkd(target)
        self._cache.invalidate(parent)
        return target

    def rename_item(self, raw_path: str, new_name: str) -> str:
        """Rename a file or directory within its parent folder."""
        source = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        if source == "/" or source == self._settings.ftp_base_path:
            raise InvalidPathError("Cannot rename root directory.")
        safe_name = sanitize_filename(new_name)
        parent = posixpath.dirname(source) or "/"
        destination = posixpath.join(parent, safe_name)
        with self._connect() as ftp:
            ftp.rename(source, destination)
        self._cache.invalidate(parent)
        return destination

    def delete_item(self, raw_path: str, is_dir: bool) -> None:
        """Delete a file or an empty directory."""
        target = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        if target == "/" or target == self._settings.ftp_base_path:
            raise InvalidPathError("Cannot delete root directory.")
        parent = posixpath.dirname(target) or "/"
        with self._connect() as ftp:
            if is_dir:
                ftp.rmd(target)
            else:
                ftp.delete(target)
        self._cache.invalidate(parent)
        with self._storage_lock:
            self._storage_cache = None
