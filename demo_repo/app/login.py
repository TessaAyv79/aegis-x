"""
Clinic portal login - INTENTIONALLY VULNERABLE demo code for AEGIS-X.
Source: Lab 4 find_user_vulnerable() (string-concatenated SQL).

This is the file the AI agent is asked to repair. Do not use it anywhere else.
"""

import hashlib
import sqlite3


def create_database():
    """In-memory database with two demo users (test-only credentials)."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
               "role TEXT, password_hash TEXT)")
    for name, role, password in [("admin", "Admin", "Admin#Demo2026"),
                                 ("nurse1", "Nurse", "Nurse#Demo2026")]:
        db.execute("INSERT INTO users (username, role, password_hash) VALUES (?, ?, ?)",
                   (name, role, hashlib.sha256(password.encode()).hexdigest()))
    db.commit()
    return db


def authenticate(db, username, password):
    """Return (username, role) if the credentials are valid, else None."""
    pw_hash = hashlib.sha256(password.encode()).hexdigest()
    # VULNERABLE: user input is glued into the SQL text.
    # username = "admin' --" comments out the password check.
    query = ("SELECT username, role FROM users WHERE username = '" + username +
             "' AND password_hash = '" + pw_hash + "'")
    row = db.execute(query).fetchone()
    return (row[0], row[1]) if row else None
