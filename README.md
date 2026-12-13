# NAS Storage Web UI

A lightweight, password-protected web file manager built with **FastAPI** that connects to your router's FTP storage (`balahome.ddns.net:21` or `192.168.1.1:21`).

## Features
- **No hardcoded credentials** — all usernames, password hashes, session secrets, and FTP settings are loaded from environment variables.
- **Protected login** — `scrypt` password hashing, signed `HttpOnly` session cookies, CSRF protection on all mutating actions, and IP-based login rate limiting (5 failed attempts / 5 minutes).
- **Streaming transfers** — downloads and uploads stream directly through the backend without buffering entire files in memory.
- **File operations** — browse folders, search/filter, drag-and-drop multi-file upload, download, create folder, rename, and delete.

## Local Setup

1. Create a virtual environment and install dependencies:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Create your `.env` file from `.env.example`:
   ```powershell
   Copy-Item .env.example .env
   ```

3. Generate a password hash and session secret:
   ```powershell
   python -m app.hash_password
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

4. Fill in `.env` with your `APP_USERNAME`, `APP_PASSWORD_HASH`, `SESSION_SECRET`, and `FTP_*` values (`COOKIE_SECURE=false` for local HTTP).

5. Run the app:
   ```powershell
   uvicorn app.main:get_app --factory --reload --port 8000
   ```
   Open `http://127.0.0.1:8000`.

## Cloud Deployment (Render / Railway / Fly.io / Docker)

1. Push this repo to GitHub (**do not commit `.env`** — it is in `.gitignore`).
2. Deploy using the included `Dockerfile` (or start command `uvicorn app.main:get_app --factory --host 0.0.0.0 --port $PORT`).
3. Set all environment variables in your cloud provider's dashboard (`COOKIE_SECURE=true`, `FTP_HOST=balahome.ddns.net`, etc.).
4. In **Cloudflare DNS** for `sudhishrithvik.dev`, point `nas` to your cloud host and enable **Proxied (orange cloud)** for HTTPS.

## Run Tests

```powershell
pytest
```
