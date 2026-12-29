"""Run with python -m pytest test_security.py -v."""
from types import SimpleNamespace
import secrets

import bcrypt
import pyotp
import pytest

import register
import security

NOW = 1800000000


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "BASE", tmp_path)
    clock = SimpleNamespace(now=NOW)
    monkeypatch.setattr(security, "time", SimpleNamespace(time=lambda: clock.now))
    password = secrets.token_hex(16)
    secret = pyotp.random_base32()
    (tmp_path / "secret.key").write_text(secret)
    (tmp_path / "password.hash").write_bytes(
        bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)))
    totp = pyotp.TOTP(secret)
    return SimpleNamespace(password=password, totp=totp, code=totp.at(NOW), clock=clock)


def test_correct_password(lab):
    assert security.check_password(lab.password)


def test_incorrect_password(lab):
    assert not security.authenticate("incorrect", lab.code)[0]
    assert security.state() == (1, 0)


def test_password_salting(lab):
    path = security.BASE / "password.hash"
    hashes = []
    for _ in range(2):
        path.unlink()
        register.register(lab.password, lab.password)
        hashes.append(path.read_bytes())
        assert security.check_password(lab.password)
    assert hashes[0] != hashes[1]


def test_valid_totp(lab):
    assert security.authenticate(lab.password, lab.code)[0]


def test_incorrect_totp(lab):
    wrong = f"{(int(lab.code) + 1) % 1000000:06d}"
    assert not security.authenticate(lab.password, wrong)[0]


def test_expired_totp(lab):
    while lab.totp.at(lab.clock.now) == lab.code:
        lab.clock.now += 30
    assert not security.authenticate(lab.password, lab.code)[0]


def test_replay_prevention(lab, caplog):
    assert security.authenticate(lab.password, lab.code)[0]
    assert not security.authenticate(lab.password, lab.code)[0]
    assert "Previously accepted TOTP rejected" in caplog.text
    lab.clock.now += 30
    assert security.authenticate(lab.password, lab.totp.at(lab.clock.now))[0]


def test_invalid_input(lab):
    for value in ["", "123", "1234567", "ABCDEF", "12AB56", "      ", "１２３４５６"]:
        assert not security.verify_totp_once(lab.totp, value)


def lock(lab):
    for _ in range(3):
        assert not security.authenticate("incorrect", lab.code)[0]


def test_account_lockout(lab):
    lock(lab)
    assert security.state() == (3, 60)
    assert not security.authenticate(lab.password, lab.code)[0]


def test_lockout_expiration(lab):
    lock(lab)
    lab.clock.now += 60
    assert security.authenticate(lab.password, lab.totp.at(lab.clock.now))[0]
    assert security.state() == (0, 0)
