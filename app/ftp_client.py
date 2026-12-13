"""Hardened FTP/FTPS client with path/CRLF sanitization, range streaming, preview, and zip."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import ftplib
import io
import posixpath
import queue
import re
import ssl
import threading
from typing import BinaryIO, Iterator
import zipfile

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
    """Raised when a client supplies an unsafe, control-char, or malformed path."""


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


def _reject_control_chars(value: str) -> None:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise InvalidPathError("Control characters and CR/LF are not permitted in paths.")


def normalize_remote_path(raw_path: str | None, base_path: str = "/") -> str:
    """Normalize a user-supplied path and ensure it stays within base_path."""
    candidate = (raw_path or "/").strip()
    _reject_control_chars(candidate)
    if "\\" in candidate:
        raise InvalidPathError("Backslashes are not allowed in paths.")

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
    """Validate a single file or folder name (no slashes, traversal, or control chars)."""
    cleaned = name.strip()
    _reject_control_chars(cleaned)
    if not cleaned or cleaned in {".", ".."}:
        raise InvalidPathError("Name cannot be empty, '.', or '..'.")
    if "/" in cleaned or "\\" in cleaned:
        raise InvalidPathError("Name cannot contain slashes.")
    return cleaned


def sanitize_relative_subpath(raw_subpath: str | None) -> list[str]:
    """Validate a relative upload subpath (for folder uploads) into safe segments."""
    if not raw_subpath:
        return []
    cleaned = raw_subpath.strip().replace("\\", "/")
    _reject_control_chars(cleaned)
    segments = [seg for seg in cleaned.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in segments):
        raise InvalidPathError("Parent traversal ('..') is not allowed in upload paths.")
    return [sanitize_filename(seg) for seg in segments]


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
        return FtpEntry(
            name=name,
            path=posixpath.join(parent_path, name),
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
        return FtpEntry(
            name=name,
            path=posixpath.join(parent_path, name),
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


class _QueueBinaryWriter(io.RawIOBase):
    """Writable file-like sink that pushes chunks to a bounded queue for Zip streaming."""

    def __init__(self, target_queue: queue.Queue[bytes | Exception | None]) -> None:
        self._queue = target_queue

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        data = bytes(b)
        if data:
            self._queue.put(data)
        return len(data)


class FtpNasClient:
    """Thread-safe, per-request FTP/FTPS client for the router NAS."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._supports_mlsd: bool | None = None
        self._mlsd_lock = threading.Lock()

    @contextmanager
    def _connect(self) -> Iterator[ftplib.FTP]:
        if self._settings.ftp_tls:
            ssl_ctx = ssl.create_default_context()
            if not self._settings.ftp_tls_verify:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
            ftp: ftplib.FTP = ftplib.FTP_TLS(
                timeout=self._settings.ftp_timeout,
                context=ssl_ctx,
            )
        else:
            ftp = ftplib.FTP(timeout=self._settings.ftp_timeout)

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

    def _check_mlsd_support(self, ftp: ftplib.FTP) -> bool:
        with self._mlsd_lock:
            if self._supports_mlsd is not None:
                return self._supports_mlsd
        supported = False
        try:
            feat_resp = ftp.sendcmd("FEAT")
            supported = "MLSD" in feat_resp.upper()
        except ftplib.all_errors:
            supported = False
        with self._mlsd_lock:
            self._supports_mlsd = supported
        return supported

    def _retr_list_lines(self, ftp: ftplib.FTP) -> list[str]:
        ftp.voidcmd("TYPE A")
        chunks: list[bytes] = []
        with ftp.transfercmd("LIST") as conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                chunks.append(data)
            if isinstance(conn, ssl.SSLSocket):
                conn.unwrap()
        ftp.voidresp()
        raw = b"".join(chunks)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", errors="replace")
        return text.splitlines()

    def _list_dir_with_conn(self, ftp: ftplib.FTP, path: str) -> list[FtpEntry]:
        entries: list[FtpEntry] = []
        use_mlsd = self._check_mlsd_support(ftp)

        if use_mlsd:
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
                entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
                return entries
            except ftplib.error_perm:
                with self._mlsd_lock:
                    self._supports_mlsd = False

        ftp.cwd(path)
        for line in self._retr_list_lines(ftp):
            parsed = parse_list_line(line, path)
            if parsed is not None:
                entries.append(parsed)

        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        return entries

    def list_dir(self, raw_path: str | None) -> tuple[str, list[FtpEntry]]:
        """List directory contents sorted with folders first."""
        path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        with self._connect() as ftp:
            entries = self._list_dir_with_conn(ftp, path)
        return path, entries

    def get_file_size(self, raw_path: str) -> int | None:
        """Return file size in bytes using FTP SIZE, or None if unsupported."""
        path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        with self._connect() as ftp:
            try:
                ftp.voidcmd("TYPE I")
                return ftp.size(path)
            except ftplib.all_errors:
                return None

    def read_preview_bytes(self, raw_path: str, max_bytes: int = 262_144) -> tuple[bytes, bool]:
        """Read up to max_bytes from a remote file for text/code preview."""
        path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        filename = posixpath.basename(path)
        if not filename:
            raise InvalidPathError("Cannot preview root directory.")

        buf = bytearray()
        truncated = False

        class _StopPreview(Exception):
            pass

        with self._connect() as ftp:
            def _collect(chunk: bytes) -> None:
                nonlocal truncated
                remaining = max_bytes - len(buf)
                if remaining <= 0:
                    truncated = True
                    raise _StopPreview()
                if len(chunk) > remaining:
                    buf.extend(chunk[:remaining])
                    truncated = True
                    raise _StopPreview()
                buf.extend(chunk)

            try:
                ftp.retrbinary(f"RETR {path}", _collect, blocksize=32768)
            except _StopPreview:
                pass

        return bytes(buf), truncated

    def stream_download(
        self,
        raw_path: str,
        start_offset: int = 0,
        end_offset: int | None = None,
    ) -> tuple[str, Iterator[bytes]]:
        """Stream a remote file (optionally from a byte range) with bounded memory."""
        path = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        filename = posixpath.basename(path)
        if not filename:
            raise InvalidPathError("Cannot download root directory.")

        chunk_queue: queue.Queue[bytes | Exception | None] = queue.Queue(maxsize=32)
        cancel_event = threading.Event()
        expected_bytes = (
            (end_offset - start_offset + 1) if end_offset is not None else None
        )

        class _StopTransfer(Exception):
            pass

        def _worker() -> None:
            sent = 0
            try:
                with self._connect() as ftp:
                    def _on_chunk(data: bytes) -> None:
                        nonlocal sent
                        if cancel_event.is_set():
                            raise _StopTransfer()
                        if expected_bytes is not None:
                            remaining = expected_bytes - sent
                            if remaining <= 0:
                                raise _StopTransfer()
                            if len(data) > remaining:
                                data = data[:remaining]
                        sent += len(data)
                        chunk_queue.put(data)
                        if expected_bytes is not None and sent >= expected_bytes:
                            raise _StopTransfer()

                    rest = start_offset if start_offset > 0 else None
                    try:
                        ftp.retrbinary(f"RETR {path}", _on_chunk, blocksize=65536, rest=rest)
                    except _StopTransfer:
                        pass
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

    def stream_zip(self, raw_paths: list[str]) -> Iterator[bytes]:
        """Stream a ZIP archive containing the requested files/folders."""
        normalized_paths = [
            normalize_remote_path(p, self._settings.ftp_base_path) for p in raw_paths
        ]
        chunk_queue: queue.Queue[bytes | Exception | None] = queue.Queue(maxsize=32)

        def _add_entry(
            ftp: ftplib.FTP,
            zf: zipfile.ZipFile,
            remote_path: str,
            arc_name: str,
            is_dir_hint: bool | None = None,
        ) -> None:
            is_dir = is_dir_hint
            if is_dir is None:
                try:
                    current = ftp.pwd()
                    ftp.cwd(remote_path)
                    ftp.cwd(current)
                    is_dir = True
                except ftplib.error_perm:
                    is_dir = False

            if is_dir:
                children = self._list_dir_with_conn(ftp, remote_path)
                if not children:
                    zf.writestr(f"{arc_name}/", b"")
                    return
                for child in children:
                    _add_entry(
                        ftp,
                        zf,
                        child.path,
                        f"{arc_name}/{child.name}",
                        is_dir_hint=child.is_dir,
                    )
                return

            with zf.open(arc_name, mode="w") as entry_stream:
                ftp.retrbinary(f"RETR {remote_path}", entry_stream.write, blocksize=65536)

        def _worker() -> None:
            try:
                sink = _QueueBinaryWriter(chunk_queue)
                with self._connect() as ftp:
                    with zipfile.ZipFile(sink, mode="w", compression=zipfile.ZIP_STORED) as zf:
                        for remote_path in normalized_paths:
                            name = posixpath.basename(remote_path)
                            if not name:
                                continue
                            _add_entry(ftp, zf, remote_path, name)
                chunk_queue.put(None)
            except Exception as exc:
                chunk_queue.put(exc)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()

        while True:
            item = chunk_queue.get()
            if item is None:
                break
            if isinstance(item, Exception):
                raise item
            yield item

    def _ensure_dir(self, ftp: ftplib.FTP, target_dir: str) -> None:
        parts = [p for p in target_dir.split("/") if p]
        accum = ""
        for part in parts:
            accum += f"/{part}"
            try:
                ftp.mkd(accum)
            except ftplib.error_perm:
                pass

    def upload_file(
        self,
        raw_dir: str | None,
        filename: str,
        file_obj: BinaryIO,
        relative_path: str | None = None,
    ) -> str:
        """Upload a file stream to raw_dir, optionally preserving nested folder segments."""
        base_dir = normalize_remote_path(raw_dir, self._settings.ftp_base_path)
        segments = sanitize_relative_subpath(relative_path)
        if segments:
            folder_segments, leaf_name = segments[:-1], segments[-1]
        else:
            folder_segments, leaf_name = [], sanitize_filename(filename)

        target_dir = base_dir
        if folder_segments:
            target_dir = posixpath.join(base_dir, *folder_segments)

        remote_path = posixpath.join(target_dir, leaf_name)
        with self._connect() as ftp:
            if folder_segments:
                self._ensure_dir(ftp, target_dir)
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

    def move_item(self, raw_path: str, raw_target_dir: str) -> str:
        """Move a file or directory into raw_target_dir."""
        source = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        target_dir = normalize_remote_path(raw_target_dir, self._settings.ftp_base_path)
        if source == "/" or source == self._settings.ftp_base_path:
            raise InvalidPathError("Cannot move root directory.")
        if target_dir == source or target_dir.startswith(f"{source}/"):
            raise InvalidPathError("Cannot move a folder into itself.")
        destination = posixpath.join(target_dir, posixpath.basename(source))
        if destination == source:
            return destination
        with self._connect() as ftp:
            ftp.rename(source, destination)
        return destination

    def delete_item(self, raw_path: str, is_dir: bool, recursive: bool = False) -> None:
        """Delete a file or directory (optionally recursive for non-empty directories)."""
        target = normalize_remote_path(raw_path, self._settings.ftp_base_path)
        if target == "/" or target == self._settings.ftp_base_path:
            raise InvalidPathError("Cannot delete root directory.")

        def _delete_recursive(ftp: ftplib.FTP, dir_path: str) -> None:
            for child in self._list_dir_with_conn(ftp, dir_path):
                if child.is_dir:
                    _delete_recursive(ftp, child.path)
                else:
                    ftp.delete(child.path)
            ftp.rmd(dir_path)

        with self._connect() as ftp:
            if not is_dir:
                ftp.delete(target)
            elif recursive:
                _delete_recursive(ftp, target)
            else:
                ftp.rmd(target)
