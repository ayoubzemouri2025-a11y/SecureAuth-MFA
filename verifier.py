"""Terminal sign-in using the same verifier as the GUI."""
import getpass
import sqlite3
import security


def main():
    security.configure_logging()
    try:
        if security.state()[1]:
            return security.authenticate("", "")
        password = getpass.getpass("Enter password: ")
        code = getpass.getpass("Authentication code: ") if security.check_password(password) else ""
        return security.authenticate(password, code)
    except (OSError, sqlite3.Error, ValueError, KeyError):
        return False, "Authentication unavailable. Check registration and local state."


if __name__ == "__main__":
    ok, message = main()
    print(message)
    raise SystemExit(0 if ok else 1)
