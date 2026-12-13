"""FastAPI application for the Google Drive-style, hardened NAS web interface."""

import ftplib
import hmac
import json
import logging
from pathlib import Path
import posixpath
import re
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

logger = logging.getLogger("nas_drive")

from app.auth import (
    LoginRateLimiter,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE_SECONDS,
    SessionData,
    SessionManager,
    TotpVerifier,
    verify_csrf_token,
    verify_password,
    verify_same_origin,
)
from app.config import Settings, load_settings
from app.ftp_client import FtpNasClient, InvalidPathError
from app.oauth import GoogleOAuthClient, OAUTH_STATE_COOKIE, OAUTH_STATE_MAX_AGE, OAuthError

APP_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))

# Only safe non-executable media and PDF MIME types are ever served inline.
# Active formats like .svg, .html, and .xml are intentionally excluded to prevent XSS.
SAFE_INLINE_MIME_TYPES: dict[str, str] = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
    ".pdf": "application/pdf",
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".m4a": "audio/mp4",
    ".flac": "audio/flac",
    ".aac": "audio/aac",
}

_RANGE_HEADER_RE = re.compile(r"^bytes=(\d+)-(\d*)$")


class MkdirRequest(BaseModel):
    path: str = "/"
    name: str


class RenameRequest(BaseModel):
    path: str
    new_name: str


class MoveRequest(BaseModel):
    path: str
    target_dir: str


class DeleteRequest(BaseModel):
    path: str
    is_dir: bool = False
    recursive: bool = False


def _client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if forwarded_for:
        return forwarded_for
    return request.client.host if request.client else "unknown"


def _parse_range_header(range_header: str | None, total_size: int | None) -> tuple[int, int] | None:
    if not range_header or total_size is None or total_size <= 0:
        return None
    match = _RANGE_HEADER_RE.match(range_header.strip())
    if not match:
        return None
    start = int(match.group(1))
    end_str = match.group(2)
    end = int(end_str) if end_str else total_size - 1
    if start >= total_size or end < start:
        raise HTTPException(
            status_code=status.HTTP_416_RANGE_NOT_SATISFIABLE,
            headers={"Content-Range": f"bytes */{total_size}"},
        )
    return start, min(end, total_size - 1)


def _verify_login_credentials(settings: Settings, username: str, password: str) -> bool:
    if not settings.password_login_enabled or not settings.app_username:
        return False
    user_ok = hmac.compare_digest(username.strip(), settings.app_username)
    if settings.app_password_hash:
        pass_ok = verify_password(password, settings.app_password_hash)
    elif settings.app_password_plain:
        pass_ok = hmac.compare_digest(password, settings.app_password_plain)
    else:
        pass_ok = False
    return user_ok and pass_ok


def _build_callback_url(request: Request, settings: Settings) -> str:
    if settings.public_base_url:
        return f"{settings.public_base_url}/auth/google/callback"
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    forwarded_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    scheme = forwarded_proto or request.url.scheme
    host = forwarded_host or request.headers.get("host") or request.url.netloc
    return f"{scheme}://{host}/auth/google/callback"


def create_app(
    settings: Settings | None = None,
    ftp_client: FtpNasClient | None = None,
    oauth_client: GoogleOAuthClient | None = None,
) -> FastAPI:
    """Create and configure the hardened FastAPI application."""
    cfg = settings or load_settings()
    nas_client = ftp_client or FtpNasClient(cfg)
    google_oauth = oauth_client or GoogleOAuthClient(cfg)
    sessions = SessionManager(cfg.session_secret)
    totp = TotpVerifier(cfg.app_totp_secret)
    rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)

    app = FastAPI(title="NAS Drive", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        session = sessions.verify_token(request.cookies.get(SESSION_COOKIE_NAME))
        detail = (
            f"Server error ({type(exc).__name__}): {str(exc)[:200]}"
            if session is not None and request.url.path.startswith("/api/")
            else "Internal server error."
        )
        return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content={"detail": detail})

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        is_preview = request.url.path == "/api/preview"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN" if is_preview else "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if cfg.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        frame_ancestors = "'self'" if is_preview else "'none'"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self' data: blob:; "
            "media-src 'self' blob:; "
            "frame-src 'self'; "
            "object-src 'self'; "
            f"frame-ancestors {frame_ancestors}; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        return response

    def get_current_session(request: Request) -> SessionData | None:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        return sessions.verify_token(token)

    def require_api_session(request: Request) -> SessionData:
        session = get_current_session(request)
        if session is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        return session

    def require_csrf_and_origin(request: Request, session: SessionData, form_token: str | None = None) -> None:
        expected_host = request.headers.get("x-forwarded-host") or request.headers.get("host")
        if not verify_same_origin(
            request.headers.get("origin"),
            request.headers.get("referer"),
            expected_host,
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-origin request blocked.")
        provided_token = form_token or request.headers.get("x-csrf-token")
        if not verify_csrf_token(session.csrf_token, provided_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token.")

    def _set_session_cookie(response: Response, username: str, auth_method: str) -> None:
        token, _ = sessions.create_token(username, auth_method=auth_method)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_MAX_AGE_SECONDS,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            path="/",
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, error: str | None = None) -> Response:
        if get_current_session(request) is not None:
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": error,
                "username": "",
                "password_login_enabled": cfg.password_login_enabled,
                "google_oauth_enabled": cfg.google_oauth_enabled,
                "totp_enabled": totp.enabled,
            },
        )

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(
        request: Request,
        username: str = Form(""),
        password: str = Form(""),
        totp_code: str = Form(""),
    ) -> Response:
        if not cfg.password_login_enabled:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Password login is disabled.")

        expected_host = request.headers.get("x-forwarded-host") or request.headers.get("host")
        if not verify_same_origin(
            request.headers.get("origin"),
            request.headers.get("referer"),
            expected_host,
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-origin request blocked.")

        ip = _client_ip(request)
        if rate_limiter.is_blocked(ip):
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "error": "Too many failed login attempts. Please wait 5 minutes and try again.",
                    "username": username,
                    "password_login_enabled": cfg.password_login_enabled,
                    "google_oauth_enabled": cfg.google_oauth_enabled,
                    "totp_enabled": totp.enabled,
                },
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": "300"},
            )

        creds_ok = _verify_login_credentials(cfg, username, password)
        totp_ok = totp.verify(totp_code) if creds_ok else False
        if not (creds_ok and totp_ok):
            rate_limiter.record_failure(ip)
            err_msg = (
                "Invalid username, password, or authenticator code."
                if totp.enabled
                else "Invalid username or password."
            )
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "error": err_msg,
                    "username": username,
                    "password_login_enabled": cfg.password_login_enabled,
                    "google_oauth_enabled": cfg.google_oauth_enabled,
                    "totp_enabled": totp.enabled,
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        rate_limiter.clear(ip)
        response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        _set_session_cookie(response, cfg.app_username or username, auth_method="password+totp" if totp.enabled else "password")
        return response

    @app.get("/auth/google")
    def google_login_start(request: Request) -> Response:
        if not cfg.google_oauth_enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Google OAuth is not enabled.")
        redirect_uri = _build_callback_url(request, cfg)
        auth_url, state_cookie = google_oauth.build_authorize_request(redirect_uri)
        response = RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)
        response.set_cookie(
            key=OAUTH_STATE_COOKIE,
            value=state_cookie,
            max_age=OAUTH_STATE_MAX_AGE,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            path="/auth/google",
        )
        return response

    @app.get("/auth/google/callback")
    def google_login_callback(
        request: Request,
        code: str = "",
        state: str = "",
        error: str = "",
    ) -> Response:
        if not cfg.google_oauth_enabled:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Google OAuth is not enabled.")

        ip = _client_ip(request)
        if rate_limiter.is_blocked(ip):
            return RedirectResponse(
                url="/login?error=" + quote("Too many failed attempts. Please wait 5 minutes."),
                status_code=status.HTTP_303_SEE_OTHER,
            )

        if error or not code or not state:
            rate_limiter.record_failure(ip)
            return RedirectResponse(
                url="/login?error=" + quote("Google sign-in was cancelled or failed."),
                status_code=status.HTTP_303_SEE_OTHER,
            )

        try:
            email = google_oauth.exchange_and_verify(
                code=code,
                state=state,
                state_cookie=request.cookies.get(OAUTH_STATE_COOKIE),
            )
        except OAuthError as exc:
            rate_limiter.record_failure(ip)
            resp = RedirectResponse(
                url="/login?error=" + quote(str(exc)),
                status_code=status.HTTP_303_SEE_OTHER,
            )
            resp.delete_cookie(key=OAUTH_STATE_COOKIE, path="/auth/google")
            return resp

        rate_limiter.clear(ip)
        response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        response.delete_cookie(key=OAUTH_STATE_COOKIE, path="/auth/google")
        _set_session_cookie(response, email, auth_method="google_oauth")
        return response

    @app.post("/logout")
    def logout(request: Request, csrf_token: str = Form(...)) -> Response:
        session = get_current_session(request)
        if session is not None:
            require_csrf_and_origin(request, session, form_token=csrf_token)
            sessions.revoke_session(session)
        response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return response

    @app.get("/", response_class=HTMLResponse)
    def index_page(request: Request) -> Response:
        session = get_current_session(request)
        if session is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "username": session.username,
                "auth_method": session.auth_method,
                "csrf_token": session.csrf_token,
            },
        )

    @app.get("/api/security-status")
    def security_status(
        request: Request,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        https_active = forwarded_proto == "https" or request.url.scheme == "https"
        return JSONResponse(
            {
                "https_active": https_active,
                "cookie_secure": cfg.cookie_secure,
                "auth_method": session.auth_method,
                "password_hashing": "scrypt (N=16384, r=8, p=1)",
                "totp_2fa_enabled": totp.enabled,
                "google_oauth_enabled": cfg.google_oauth_enabled,
                "ftp_tls_enabled": cfg.ftp_tls,
                "csrf_and_origin_protection": True,
                "rate_limiting": "5 attempts / 5 min per IP",
            }
        )

    @app.get("/api/files")
    def list_files(
        path: str = "/",
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        try:
            normalized_path, entries = nas_client.list_dir(path)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to connect to NAS FTP server: {exc}",
            ) from exc

        return JSONResponse(
            {
                "path": normalized_path,
                "entries": [entry.to_dict() for entry in entries],
            }
        )

    @app.get("/api/preview")
    def preview_file(
        request: Request,
        path: str,
        session: SessionData = Depends(require_api_session),
    ) -> StreamingResponse:
        ext = posixpath.splitext(path)[1].lower()
        media_type = SAFE_INLINE_MIME_TYPES.get(ext)
        if media_type is None:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Inline preview is not enabled for this file type.",
            )

        try:
            total_size = nas_client.get_file_size(path)
            byte_range = _parse_range_header(request.headers.get("range"), total_size)
            if byte_range is not None:
                start, end = byte_range
                filename, stream = nas_client.stream_download(path, start_offset=start, end_offset=end)
                encoded_name = quote(filename)
                headers = {
                    "Content-Disposition": f"inline; filename*=UTF-8''{encoded_name}",
                    "Accept-Ranges": "bytes",
                    "Content-Range": f"bytes {start}-{end}/{total_size}",
                    "Content-Length": str(end - start + 1),
                    "Cache-Control": "private, no-store",
                }
                return StreamingResponse(
                    stream,
                    status_code=status.HTTP_206_PARTIAL_CONTENT,
                    media_type=media_type,
                    headers=headers,
                )

            filename, stream = nas_client.stream_download(path)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to preview file from NAS: {exc}",
            ) from exc

        encoded_name = quote(filename)
        headers = {
            "Content-Disposition": f"inline; filename*=UTF-8''{encoded_name}",
            "Accept-Ranges": "bytes",
            "Cache-Control": "private, no-store",
        }
        if total_size is not None:
            headers["Content-Length"] = str(total_size)
        return StreamingResponse(stream, media_type=media_type, headers=headers)

    @app.get("/api/preview-text")
    def preview_text_file(
        path: str,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        try:
            raw_bytes, truncated = nas_client.read_preview_bytes(path, max_bytes=262_144)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to read file preview from NAS: {exc}",
            ) from exc

        is_binary = b"\x00" in raw_bytes
        text_content = "" if is_binary else raw_bytes.decode("utf-8", errors="replace")
        return JSONResponse(
            {
                "filename": posixpath.basename(path),
                "is_binary": is_binary,
                "truncated": truncated,
                "content": text_content,
            }
        )

    @app.get("/api/download")
    def download_file(
        path: str,
        session: SessionData = Depends(require_api_session),
    ) -> StreamingResponse:
        try:
            filename, stream = nas_client.stream_download(path)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to download file from NAS: {exc}",
            ) from exc

        encoded_name = quote(filename)
        headers = {
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
            "Cache-Control": "private, no-store",
        }
        return StreamingResponse(stream, media_type="application/octet-stream", headers=headers)

    @app.post("/api/download-zip")
    def download_zip(
        request: Request,
        paths_json: str = Form(...),
        csrf_token: str = Form(...),
        session: SessionData = Depends(require_api_session),
    ) -> StreamingResponse:
        require_csrf_and_origin(request, session, form_token=csrf_token)
        try:
            paths = json.loads(paths_json)
            if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
                raise InvalidPathError("Select at least one valid path.")
            stream = nas_client.stream_zip(paths)
        except (json.JSONDecodeError, InvalidPathError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to build ZIP archive from NAS: {exc}",
            ) from exc

        headers = {
            "Content-Disposition": 'attachment; filename="nas-selection.zip"',
            "Cache-Control": "private, no-store",
        }
        return StreamingResponse(stream, media_type="application/zip", headers=headers)

    @app.post("/api/upload")
    def upload_file(
        request: Request,
        path: str = Form("/"),
        relative_path: str = Form(""),
        file: UploadFile = File(...),
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf_and_origin(request, session)
        if not file.filename:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing filename.")
        try:
            remote_path = nas_client.upload_file(
                path,
                file.filename,
                file.file,
                relative_path=relative_path or None,
            )
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to upload file to NAS: {exc}",
            ) from exc
        finally:
            file.file.close()

        return JSONResponse({"status": "uploaded", "path": remote_path})

    @app.post("/api/mkdir")
    def make_directory(
        request: Request,
        body: MkdirRequest,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf_and_origin(request, session)
        try:
            created_path = nas_client.create_dir(body.path, body.name)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to create folder on NAS: {exc}",
            ) from exc
        return JSONResponse({"status": "created", "path": created_path})

    @app.post("/api/rename")
    def rename_item(
        request: Request,
        body: RenameRequest,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf_and_origin(request, session)
        try:
            renamed_path = nas_client.rename_item(body.path, body.new_name)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to rename item on NAS: {exc}",
            ) from exc
        return JSONResponse({"status": "renamed", "path": renamed_path})

    @app.post("/api/move")
    def move_item(
        request: Request,
        body: MoveRequest,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf_and_origin(request, session)
        try:
            moved_path = nas_client.move_item(body.path, body.target_dir)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to move item on NAS: {exc}",
            ) from exc
        return JSONResponse({"status": "moved", "path": moved_path})

    @app.post("/api/delete")
    def delete_item(
        request: Request,
        body: DeleteRequest,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf_and_origin(request, session)
        try:
            nas_client.delete_item(body.path, body.is_dir, recursive=body.recursive)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (ftplib.all_errors, OSError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to delete item on NAS: {exc}",
            ) from exc
        return JSONResponse({"status": "deleted"})

    return app


def get_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn."""
    return create_app()
