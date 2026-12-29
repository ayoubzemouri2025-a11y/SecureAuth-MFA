"""Shared authentication controls for the single-account desktop lab."""
import json
import logging
import math
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import bcrypt
import pyotp

BASE = Path(__file__).resolve().parent
MAX_ATTEMPTS = 3
LOCKOUT_TIME = 60


def configure_logging():
    logging.basicConfig(filename=BASE / "security.log", level=logging.INFO,
                        format="%(asctime)s | %(levelname)s | %(message)s")


def verify_totp_once(totp, code):
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return False
    now = int(time.time())
    interval = now // totp.interval
    if not totp.verify(code, for_time=now):
        return False

    # A conditional update consumes the interval in one transaction.
    with closing(sqlite3.connect(BASE / "auth_state.db")) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS totp_state (
            id INTEGER PRIMARY KEY, last_interval INTEGER NOT NULL)""")
        db.execute("INSERT OR IGNORE INTO totp_state VALUES (1, -1)")
        changed = db.execute("""UPDATE totp_state SET last_interval = ?
            WHERE id = 1 AND last_interval < ?""", (interval, interval))
        if changed.rowcount != 1:
            logging.warning("Previously accepted TOTP rejected")
            return False
    return True


def save_state(attempts=0, locked_until=0):
    path = BASE / "login_attempts.json"
    temp = path.with_suffix(".tmp.json")
    temp.write_text(json.dumps(dict(attempts=attempts, locked_until=locked_until)))
    temp.replace(path)


def state():
    path = BASE / "login_attempts.json"
    if not path.exists():
        return 0, 0
    data = json.loads(path.read_text())
    if data["locked_until"]:
        seconds = math.ceil(data["locked_until"] - time.time())
        if seconds > 0:
            return data["attempts"], seconds
        save_state()
        logging.info("Account lockout expired")
        return 0, 0
    return data["attempts"], 0


def check_password(password):
    raw = password.encode("utf-8")
    return len(raw) <= 72 and bcrypt.checkpw(raw, (BASE / "password.hash").read_bytes())


def authenticate(password, code):
    attempts, seconds = state()
    if seconds:
        logging.warning("Login attempted during lockout")
        return False, f"Account temporarily locked. Try again in {seconds}s."
    if not check_password(password):
        reason = "Incorrect password"
    else:
        totp = pyotp.TOTP((BASE / "secret.key").read_text().strip())
        if verify_totp_once(totp, code):
            save_state()
            logging.info("Authentication successful")
            return True, "Access granted"
        reason = "Invalid or reused TOTP"

    attempts += 1
    logging.warning("%s | Failed attempt %d", reason, attempts)
    if attempts >= MAX_ATTEMPTS:
        save_state(attempts, time.time() + LOCKOUT_TIME)
        logging.warning("Account temporarily locked")
        return False, f"Account locked for {LOCKOUT_TIME} seconds."
    save_state(attempts)
    return False, f"Access denied | {MAX_ATTEMPTS - attempts} attempts remaining"
