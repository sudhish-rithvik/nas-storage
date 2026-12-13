"""FastAPI application for the password-protected NAS web interface."""

import ftplib
import hashlib
import hmac
import json
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from app.auth import (
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE_SECONDS,
    SessionData,
    SessionManager,
    SlidingWindowRateLimiter,
    verify_csrf_token,
    verify_password,
)
from app.config import Settings, load_settings
from app.ftp_client import FtpNasClient, InvalidPathError

APP_DIR = Path(__file__).resolve().parent
FTP_ERRORS = (*ftplib.all_errors, OSError)
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))

_SAFE_PREVIEW_MIME_TYPES: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".m4a": "audio/mp4",
    ".pdf": "application/pdf",
}

_TEXT_PREVIEW_EXTENSIONS: set[str] = {
    ".txt", ".md", ".json", ".csv", ".log", ".py", ".js", ".ts",
    ".css", ".html", ".htm", ".xml", ".yaml", ".yml", ".ini", ".conf",
    ".sh", ".bat", ".ps1", ".sql", ".svg", ".env",
}


def _safe_preview_media_type(filename: str) -> tuple[str, bool]:
    """Return (media_type, is_inline_safe) for a filename, preventing XSS."""
    ext = Path(filename).suffix.lower()
    if ext in _SAFE_PREVIEW_MIME_TYPES:
        return _SAFE_PREVIEW_MIME_TYPES[ext], True
    if ext in _TEXT_PREVIEW_EXTENSIONS:
        return "text/plain; charset=utf-8", True
    return "application/octet-stream", False


class MkdirRequest(BaseModel):
    path: str = "/"
    name: str


class RenameRequest(BaseModel):
    path: str
    new_name: str


class DeleteRequest(BaseModel):
    path: str
    is_dir: bool = False


def _client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if forwarded_for:
        return forwarded_for
    return request.client.host if request.client else "unknown"


def _verify_login_credentials(settings: Settings, username: str, password: str) -> bool:
    user_ok = hmac.compare_digest(username.strip(), settings.app_username)
    if settings.app_password_hash:
        pass_ok = verify_password(password, settings.app_password_hash)
    elif settings.app_password_plain:
        pass_ok = hmac.compare_digest(password, settings.app_password_plain)
    else:
        pass_ok = False
    return user_ok and pass_ok


def create_app(
    settings: Settings | None = None,
    ftp_client: FtpNasClient | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or load_settings()
    nas_client = ftp_client or FtpNasClient(cfg)
    sessions = SessionManager(cfg.session_secret)
    login_limiter = SlidingWindowRateLimiter(max_attempts=5, window_seconds=300)
    api_limiter = SlidingWindowRateLimiter(max_attempts=180, window_seconds=60)

    app = FastAPI(title="Bala's Home", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(GZipMiddleware, minimum_size=500)
    app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if cfg.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/static/"):
            if "v=" in request.url.query:
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
            else:
                response.headers["Cache-Control"] = "public, max-age=3600"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self' data: blob:; "
            "media-src 'self' blob:; "
            "frame-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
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
        if not api_limiter.allow_and_record(_client_ip(request)):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please slow down.",
            )
        return session

    def require_csrf(request: Request, session: SessionData) -> None:
        header_token = request.headers.get("x-csrf-token")
        if not verify_csrf_token(session.csrf_token, header_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token.")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        if get_current_session(request) is not None:
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": None, "username": ""},
        )

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ) -> Response:
        ip = _client_ip(request)
        if login_limiter.is_blocked(ip):
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "error": "Too many failed login attempts. Please wait 5 minutes and try again.",
                    "username": username,
                },
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        if not _verify_login_credentials(cfg, username, password):
            login_limiter.record_failure(ip)
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": "Invalid username or password.", "username": username},
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        login_limiter.clear(ip)
        token, _ = sessions.create_token(cfg.app_username)
        response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_MAX_AGE_SECONDS,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            path="/",
        )
        return response

    @app.post("/logout")
    def logout(request: Request, csrf_token: str = Form(...)) -> Response:
        session = get_current_session(request)
        if session is not None and not verify_csrf_token(session.csrf_token, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token.")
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
                "csrf_token": session.csrf_token,
            },
        )

    @app.get("/api/files")
    def list_files(
        request: Request,
        path: str = "/",
        refresh: bool = False,
        session: SessionData = Depends(require_api_session),
    ) -> Response:
        try:
            normalized_path, entries = nas_client.list_dir(path, force_refresh=refresh)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FTP_ERRORS as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to connect to NAS FTP server: {exc}",
            ) from exc

        payload = {
            "path": normalized_path,
            "entries": [entry.to_dict() for entry in entries],
        }
        digest = hashlib.sha256(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        etag = f'W/"{digest}"'
        cache_control = (
            "no-cache"
            if refresh
            else "private, max-age=15, stale-while-revalidate=30"
        )
        headers = {"ETag": etag, "Cache-Control": cache_control}

        if not refresh and request.headers.get("if-none-match") == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)

        return JSONResponse(payload, headers=headers)

    @app.get("/api/storage")
    def storage_usage(
        refresh: bool = False,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        try:
            usage = nas_client.get_storage_usage(force_refresh=refresh)
        except FTP_ERRORS as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to calculate HDD storage: {exc}",
            ) from exc
        return JSONResponse(
            usage,
            headers={"Cache-Control": "no-cache" if refresh else "private, max-age=120"},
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
        except FTP_ERRORS as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to download file from NAS: {exc}",
            ) from exc

        encoded_name = quote(filename)
        headers = {
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
            "Cache-Control": "no-store",
        }
        return StreamingResponse(stream, media_type="application/octet-stream", headers=headers)

    @app.get("/api/preview")
    def preview_file(
        path: str,
        session: SessionData = Depends(require_api_session),
    ) -> StreamingResponse:
        try:
            filename, stream = nas_client.stream_download(path)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FTP_ERRORS as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to preview file from NAS: {exc}",
            ) from exc

        media_type, is_inline_safe = _safe_preview_media_type(filename)
        disposition = "inline" if is_inline_safe else "attachment"
        encoded_name = quote(filename)
        headers = {
            "Content-Disposition": f"{disposition}; filename*=UTF-8''{encoded_name}",
            "Cache-Control": "private, max-age=600" if is_inline_safe else "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        return StreamingResponse(stream, media_type=media_type, headers=headers)

    @app.post("/api/upload")
    def upload_file(
        request: Request,
        path: str = Form("/"),
        file: UploadFile = File(...),
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf(request, session)
        if not file.filename:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing filename.")
        try:
            remote_path = nas_client.upload_file(path, file.filename, file.file)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FTP_ERRORS as exc:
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
        require_csrf(request, session)
        try:
            created_path = nas_client.create_dir(body.path, body.name)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FTP_ERRORS as exc:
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
        require_csrf(request, session)
        try:
            renamed_path = nas_client.rename_item(body.path, body.new_name)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FTP_ERRORS as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to rename item on NAS: {exc}",
            ) from exc
        return JSONResponse({"status": "renamed", "path": renamed_path})

    @app.post("/api/delete")
    def delete_item(
        request: Request,
        body: DeleteRequest,
        session: SessionData = Depends(require_api_session),
    ) -> JSONResponse:
        require_csrf(request, session)
        try:
            nas_client.delete_item(body.path, body.is_dir)
        except InvalidPathError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FTP_ERRORS as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to delete item on NAS: {exc}",
            ) from exc
        return JSONResponse({"status": "deleted"})

    return app


def get_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn (uvicorn app.main:get_app --factory)."""
    return create_app()
