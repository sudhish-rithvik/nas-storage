"""CLI helper to generate password hash, session secret, and optional TOTP 2FA secret."""

from getpass import getpass
import secrets
from urllib.parse import quote

from app.auth import generate_totp_secret, hash_password


def main() -> None:
    print("=== NAS Storage Security Setup ===\n")
    password = getpass("Enter web login password (leave empty to skip): ")
    if password:
        confirm = getpass("Confirm password: ")
        if password != confirm:
            raise SystemExit("Passwords do not match.")
        print(f"\nAPP_PASSWORD_HASH={hash_password(password)}")

    print(f"SESSION_SECRET={secrets.token_hex(32)}")

    enable_totp = input("\nGenerate a 2FA TOTP secret for Google Authenticator? [y/N]: ").strip().lower()
    if enable_totp in {"y", "yes"}:
        account = input("Account label (e.g. nas.sudhishrithvik.dev): ").strip() or "NAS-Storage"
        totp_secret = generate_totp_secret()
        otpauth_uri = (
            f"otpauth://totp/{quote('NAS Storage:' + account)}"
            f"?secret={totp_secret}&issuer={quote('NAS Storage')}&digits=6&period=30"
        )
        print(f"\nAPP_TOTP_SECRET={totp_secret}")
        print(f"Authenticator URI (import into 1Password/Bitwarden/QR generator):\n{otpauth_uri}")


if __name__ == "__main__":
    main()
