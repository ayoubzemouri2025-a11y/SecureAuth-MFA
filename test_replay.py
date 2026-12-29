"""Standalone test in a disposable database."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import pyotp
import security


def test_replay():
    totp = pyotp.TOTP(pyotp.random_base32())
    now = 1800000000
    with TemporaryDirectory() as folder, patch.object(security, "BASE", Path(folder)), \
            patch.object(security, "time", SimpleNamespace(time=lambda: now)):
        code = totp.at(now)
        assert security.verify_totp_once(totp, code)
        assert not security.verify_totp_once(totp, code)
        now += 30
        assert security.verify_totp_once(totp, totp.at(now))


if __name__ == "__main__":
    test_replay()
    print("Replay test passed.")
