"""CLI helper to generate an APP_PASSWORD_HASH value for .env."""

from getpass import getpass
from app.auth import hash_password


def main() -> None:
    password = getpass("Enter web login password: ")
    confirm = getpass("Confirm password: ")
    if not password:
        raise SystemExit("Password cannot be empty.")
    if password != confirm:
        raise SystemExit("Passwords do not match.")
    print("\nAdd this to your .env or cloud environment variables:")
    print(f"APP_PASSWORD_HASH={hash_password(password)}")


if __name__ == "__main__":
    main()
