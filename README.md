# NAS Drive — Google Drive-Style Web Interface

A responsive, hardened, Google Drive-style web file manager built with **FastAPI** that connects to your router's FTP/FTPS storage (`balahome.ddns.net:21`).

## Features
- **Google Drive-Style Responsive UI:** Works smoothly across desktop, tablet, and phone (grid & list views, light/dark themes, collapsible mobile drawer, floating `+` button, multi-select toolbar, and drag-and-drop uploads with live progress bars).
- **Direct In-Browser File Viewer:** View images (with click-to-zoom), PDFs, HTML5 videos and audio (with HTTP `206` byte-range seeking), and text/code/JSON/Markdown/log files directly in the website, plus prev/next file stepping.
- **File Operations:** Browse folders, search & category-filter, sort, upload files or entire folders, download single files or multi-selection ZIP archives, create folders, rename, move to folder, and delete (with optional recursive folder delete).
- **Zero Hardcoded Credentials:** All usernames, hashes, OAuth client secrets, TOTP secrets, and FTP credentials live strictly in environment variables.

## Security & Protocols
- **Authentication:**
  - Local login with **`scrypt`** password hashing (`N=16384, r=8, p=1`) and constant-time checks.
  - Optional **2FA Authenticator (RFC 6238 TOTP)** via `APP_TOTP_SECRET` with step-replay prevention.
  - Optional **Google OAuth 2.0 / OIDC** with **PKCE (`S256`)**, signed `state` + `nonce` cookies, `email_verified` checks, and mandatory `ALLOWED_EMAILS` allowlist.
- **Session & Request Hardening:**
  - Signed `HttpOnly`, `SameSite=Lax`, `Secure` cookies (`itsdangerous`) with `jti` revocation on sign-out.
  - CSRF tokens + `Origin`/`Referer` Same-Origin checks on all state-changing routes.
  - Sliding-window IP rate limiting (5 failed attempts per 5 minutes).
  - Security headers: `Content-Security-Policy`, `Strict-Transport-Security` (when `COOKIE_SECURE=true`), `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Cross-Origin-Opener-Policy`, `Permissions-Policy`.
- **Safe Previews & FTP Hardening:**
  - Active/executable formats (`.svg`, `.html`, `.xml`) are never served with executable inline MIME types—they render safely as escaped text.
  - Strict path-traversal and CR/LF control-character blocking prevents FTP command injection.
  - Supports **FTPS (`FTP_TLS=true`)** with certificate verification (`FTP_TLS_VERIFY=true`).

## Local Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -m app.setup_security
```

Fill in `.env` (`COOKIE_SECURE=false` for local HTTP), then run:

```powershell
uvicorn app.main:get_app --factory --reload --port 8000
```

## Google OAuth 2.0 Setup (Optional)

1. In Google Cloud Console, create an **OAuth 2.0 Client ID** (Web application).
2. Add Authorized redirect URI:
   - Production: `https://www.nas.sudhishrithvik.dev/auth/google/callback` *(and `https://nas.sudhishrithvik.dev/auth/google/callback` if not redirecting)*
   - Local test: `http://127.0.0.1:8000/auth/google/callback`
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `ALLOWED_EMAILS=your-email@gmail.com` in Render / `.env`.
   *(Set `PUBLIC_BASE_URL=https://www.nas.sudhishrithvik.dev` in Render if Render forwards `nas.sudhishrithvik.dev` → `www.nas.sudhishrithvik.dev`.)*

## Run Tests

```powershell
pytest -v
```
