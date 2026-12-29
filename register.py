"""Register one disposable lab password."""
import getpass
import bcrypt
import security


def register(password, confirmation):
    if password != confirmation:
        raise ValueError("Passwords do not match.")
    raw = password.encode("utf-8")
    if len(password) < 12 or len(raw) > 72:
        raise ValueError("Use at least 12 characters and at most 72 UTF-8 bytes.")
    hashed = bcrypt.hashpw(raw, bcrypt.gensalt())
    with (security.BASE / "password.hash").open("xb") as output:
        output.write(hashed)


if __name__ == "__main__":
    try:
        register(getpass.getpass("Create a test password: "),
                 getpass.getpass("Confirm password: "))
    except FileExistsError:
        raise SystemExit("A password is already registered.")
    except ValueError as error:
        raise SystemExit(str(error))
    print("Password registered successfully.")
