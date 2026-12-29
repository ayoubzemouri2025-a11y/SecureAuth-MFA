# SecureAuth

A Windows desktop lab by Ayoub Zemouri exploring how password verification, mobile authentication and event monitoring work together. The sign-in screen protects the local dashboard only.

![SecureAuth dashboard showing authentication outcomes and recent events](docs/screenshots/dashboard.webp)

## How a login works

```mermaid
flowchart TD
    A[Check lockout] -->|Unlocked| B[Check bcrypt password]
    B -->|Accepted| C[Verify mobile TOTP]
    C -->|Valid| D[Record interval in SQLite]
    D -->|Fresh| E[Open dashboard]
    B -->|Rejected| F[Count failure]
    C -->|Invalid| F
    D -->|Reused| F
    F -->|Third failure| G[Lock for 60 seconds]
    E --> H[Logout or inactivity timeout]
```

<details>
<summary>View the login screen</summary>

![Desktop login form](docs/screenshots/login.webp)
</details>

The dashboard reads the local event log every five seconds. The success rate divides successful logins by all successful and failed attempts. Lockouts are counted separately.

## Local validation

The original desktop build was tested on Windows with Python 3.14.4. All 10 tests in `test_security.py` passed in 3.90 seconds. They cover password checks and salting, valid, incorrect and expired codes, replay rejection, malformed input, lockout and recovery. The 30-second inactivity timeout was also observed in the desktop log.

The published edition reconstructs the original lab and shares authentication logic in `security.py` between both interfaces. The screenshots show the original Windows build. The current inactivity timeout is five minutes. The ten tests plus a standalone replay check passed locally on Python 3.12. Run `python -m pytest -q` for all 11 checks.

## Windows setup

Run these commands from the repository root in CMD with Python 3.14.

```cmd
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pytest -v
python register.py
python main.py
```

Use a dedicated lab password. Stop the generator with Ctrl+C after it creates the secret. Run `python generate_qr.py`, scan the QR code privately with a compatible authenticator, then start `python app.py`. The console alternative is `python verifier.py`.

## Limitations

This single-user demo stores the shared TOTP secret in plaintext. Local users with file access can alter logs and lockout state. Run one verifier at a time because the JSON counter does not coordinate concurrent writes. Keep the enrollment QR, keys, password hashes, databases and local logs private.
