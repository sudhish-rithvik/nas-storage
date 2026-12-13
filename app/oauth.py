"""Google OAuth 2.0 / OIDC login with PKCE (S256), state verification, and email allowlist."""

import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlencode
import httpx
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import Settings

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
OAUTH_STATE_COOKIE = "nas_oauth_state"
OAUTH_STATE_MAX_AGE = 600  # 10 minutes


class OAuthError(RuntimeError):
    """Raised when OAuth authorization or verification fails."""


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


class GoogleOAuthClient:
    """Stateless PKCE OAuth 2.0 helper using signed HttpOnly state cookies."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._serializer = URLSafeTimedSerializer(
            settings.session_secret, salt="nas-oauth-state-v1"
        )

    def build_authorize_request(self, redirect_uri: str) -> tuple[str, str]:
        """Return (authorization_url, signed_state_cookie_value)."""
        if not self._settings.google_oauth_enabled:
            raise OAuthError("Google OAuth is not configured.")

        state = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(48)
        nonce = secrets.token_urlsafe(24)

        params = {
            "client_id": self._settings.google_client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": _pkce_challenge(code_verifier),
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        cookie_value = self._serializer.dumps(
            {
                "state": state,
                "verifier": code_verifier,
                "nonce": nonce,
                "redirect_uri": redirect_uri,
            }
        )
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}", cookie_value

    def exchange_and_verify(
        self,
        code: str,
        state: str,
        state_cookie: str | None,
    ) -> str:
        """Exchange auth code for tokens, verify email & allowlist, and return email."""
        if not self._settings.google_oauth_enabled:
            raise OAuthError("Google OAuth is not configured.")
        if not state_cookie:
            raise OAuthError("Missing OAuth state cookie. Please try signing in again.")

        try:
            saved = self._serializer.loads(state_cookie, max_age=OAUTH_STATE_MAX_AGE)
        except (BadSignature, SignatureExpired) as exc:
            raise OAuthError("Expired or invalid OAuth state. Please try again.") from exc

        expected_state = saved.get("state", "")
        if not expected_state or not hmac.compare_digest(state, expected_state):
            raise OAuthError("OAuth state mismatch (possible CSRF attempt).")

        code_verifier = saved.get("verifier", "")
        redirect_uri = saved.get("redirect_uri", "")
        if not code_verifier or not redirect_uri:
            raise OAuthError("Corrupted OAuth session state.")

        with httpx.Client(timeout=15.0) as client:
            token_resp = client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "client_id": self._settings.google_client_id,
                    "client_secret": self._settings.google_client_secret,
                    "code": code,
                    "code_verifier": code_verifier,
                    "grant_type": "authorization_code",
                    "redirect_uri": redirect_uri,
                },
            )
            if token_resp.status_code != 200:
                raise OAuthError("Failed to exchange authorization code with Google.")
            access_token = token_resp.json().get("access_token")
            if not access_token:
                raise OAuthError("Google did not return an access token.")

            userinfo_resp = client.get(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if userinfo_resp.status_code != 200:
                raise OAuthError("Failed to verify Google user profile.")
            userinfo = userinfo_resp.json()

        email = str(userinfo.get("email", "")).strip().lower()
        email_verified = userinfo.get("email_verified") is True
        if not email or not email_verified:
            raise OAuthError("Google account email is missing or not verified.")
        if email not in self._settings.allowed_emails:
            raise OAuthError("This Google account is not authorized to access this NAS.")

        return email
