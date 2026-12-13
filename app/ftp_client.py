"""FTP client wrapper with path sanitization, directory parsing, and streaming."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import ftplib
import posixpath
import queue
import re
import threading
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
    """Normalize a user-supplied path and ensure it stays within base_path."""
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


class FtpNasClient:
    """Thread-safe, per-request FTP client for the router NAS."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    @contextmanager
    def _connect(self) -> Iterator[ftplib.FTP]:
        ftp: ftplib.FTP = (
            ftplib.FTP_TLS(timeout=self._settings.ftp_timeout)
            if self._settings.ftp_tls
            else ftplib.FTP(timeout=self._settings.ftp_timeout)
        )
        try:
            ftp.connect(self._settings.ftp_host, self._settings.ftp_port)
            ftp.login(self._settings.ftp_username, self._settings.ftp_password)
            if isinstance(ftp, ftplib.FTP_TLS):
                ftp.prot_p()
            ftp.set_pasv(self._settings.ftp_passive)
            ftp.encoding = "utf-8"
            yield ftp
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()

    def list_dir(self, raw_path: str | None) -> tuple[str, list[FtpEntry]]:
        """List directory contents sorted with folders first."""
        path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        entries: list[FtpEntry] = []

        with self._connect() as ftp:
            try:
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
            except ftplib.error_perm:
                lines: list[str] = []
                ftp.cwd(path)
                ftp.retrlines("LIST", lines.append)
                for line in lines:
                    parsed = parse_list_line(line, path)
                    if parsed is not None:
                        entries.append(parsed)

        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        return path, entries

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
        return remote_path

    def create_dir(self, raw_dir: str | None, folder_name: str) -> str:
        """Create a new directory inside raw_dir."""
        parent = normalize_remote_path(raw_dir, self._settings.ftp_base_path)
        safe_name = sanitize_filename(folder_name)
        target = posixpath.join(parent, safe_name)
        with self._connect() as ftp:
            ftp.mkd(target)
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
        return destination

    def delete_item(self, raw_path: str, is_dir: bool) -> None:
        """Delete a file or an empty directory."""
        target = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        if target == "/" or target == self._settings.ftp_base_path:
            raise InvalidPathError("Cannot delete root directory.")
        with self._connect() as ftp:
            if is_dir:
                ftp.rmd(target)
            else:
                ftp.delete(target)
