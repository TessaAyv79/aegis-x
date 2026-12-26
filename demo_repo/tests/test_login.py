"""Functional tests: normal login behaviour must keep working after any fix."""

from app.login import authenticate, create_database


def test_valid_login():
    assert authenticate(create_database(), "admin", "Admin#Demo2026") == ("admin", "Admin")


def test_wrong_password():
    assert authenticate(create_database(), "admin", "wrong-password") is None


def test_unknown_user():
    assert authenticate(create_database(), "nobody", "Admin#Demo2026") is None


def test_username_with_apostrophe_does_not_crash():
    # A real name such as O'Brien must not raise an SQL error.
    assert authenticate(create_database(), "o'brien", "x") is None
