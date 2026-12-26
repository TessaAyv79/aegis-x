"""
=====================================================================
AEGIS-X | security/auth.py - login, one-time code (OTP) and tokens
Source : Lab 2 (lab2.py), adapted for AEGIS-X
---------------------------------------------------------------------
What this file does (plain words)
  1. Stores users with a HASHED password (never the password itself).
  2. Checks the password and locks the account after 5 wrong tries.
  3. Creates and checks a 6-digit one-time code (second factor).
  4. Gives a signed "ticket" (JWT token) to a signed-in person, and a
     separate, shorter ticket to the AI agent that lists which tools the
     agent may use.
  5. Cancels tickets (revocation) and runs the agent kill switch.

Reused from Lab 2
  - lockout after 5 wrong passwords for 2 minutes        (Task 1d/1e)
  - 6-digit OTP from `secrets`, 60 s, 3 tries, single use (Task 2)
  - signed JWT with expiry and revocation               (Task 3)
  - every attempt is logged, the password never is       (Task 1f)

Changed for AEGIS-X
  - Argon2id instead of bcrypt (the proposal names Argon2id)
  - the token carries the user's ROLE (used by rbac.py)
  - the agent gets its OWN token type with a "scope" = list of tools
  - the JWT signing key is random and stored in data/keys/, not in code
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version, ported from Lab 2.
  v1.1  2026-12-08  Agent token gets "issued_by" (needed for the
                    separation-of-duties check in review/service.py).
  v1.2  2026-12-08  Comments rewritten for readability; small loops
                    written out step by step. No logic change.
=====================================================================
"""

import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt                                    # PyJWT library: create and check JWT tokens
from argon2 import PasswordHasher             # argon2-cffi library: password hashing
from argon2.exceptions import InvalidHashError, VerificationError

from aegis import config
from aegis.security.audit import AuditLogger
from aegis.security.rbac import ROLE_HIERARCHY

# One Argon2id hasher with the library's recommended settings (memory-hard,
# so brute-forcing stolen hashes is slow and expensive).
_HASHER = PasswordHasher()

# HS256 = the token is signed with HMAC-SHA256 using our secret key.
ALGORITHM = "HS256"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _now():
    """Current time in UTC (always UTC, so time zones never confuse expiry checks)."""
    return datetime.now(timezone.utc)


def _read_json(path, default):
    """Read a JSON file; return `default` if the file does not exist yet."""
    if not path.exists():
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _write_json(path, data):
    """Write a dictionary to a JSON file (indent=2 keeps it readable)."""
    config.ensure_dirs()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _load_jwt_key():
    """Return the secret key that signs all tokens (create it on first use).

    Why this step matters:
      In Lab 2 the JWT secret was a demo value written in the code. Here the
      key is 256 random bits stored in data/keys/, so it is never committed
      to Git and Bandit does not report a hard-coded secret. Anyone with
      this key could forge tokens, so it must stay outside the source code.
    """
    config.ensure_dirs()
    key_file = config.KEYS_DIR / "jwt_signing.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32))   # 32 random bytes as 64 hex characters
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
    return key_file.read_text().strip()


class AuthService:
    """Everything about identity: users, passwords, OTP, tokens, kill switch."""

    def __init__(self, audit=None):
        # Every security event is written to the audit log (Lab 3).
        if audit is None:
            audit = AuditLogger()
        self.audit = audit
        self.key = _load_jwt_key()

    # ======================================================================
    # 1. Users  (Lab 2 Task 1a/1b)
    # ======================================================================
    def _users(self):
        """All users as a dictionary: {username: {role, password_hash, ...}}."""
        return _read_json(config.USERS_FILE, {})

    def register(self, username, password, role):
        """Create a user. Returns (True, "registered") or (False, reason).

        Why this step matters:
          Only the Argon2id HASH is stored. The hash string already contains
          its own random salt, so two users with the same password still get
          completely different hashes (same idea as Lab 2, Figure 1).
        """
        username = (username or "").strip().lower()    # "Dev1 " -> "dev1"

        # --- input validation (Lab 4 thinking: never trust input) ---
        if role not in ROLE_HIERARCHY:
            return False, "unknown role"
        if not username.isalnum():
            return False, "username must be 3-30 letters or digits"
        if len(username) < 3 or len(username) > 30:
            return False, "username must be 3-30 letters or digits"
        if password is None or len(password) < 10:
            return False, "password must be at least 10 characters"

        users = self._users()
        if username in users:
            return False, "user already exists"

        users[username] = {
            "role": role,
            "password_hash": _HASHER.hash(password),   # Argon2id hash incl. salt
            "failed_attempts": 0,
            "locked_until": "",                        # empty = not locked
        }
        _write_json(config.USERS_FILE, users)
        self.audit.log("SYSTEM", "REGISTER", username, "SUCCESS", f"role={role}")
        return True, "registered"

    # ======================================================================
    # 2. Password check with lockout  (Lab 2 Task 1c-1f)
    # ======================================================================
    def _is_locked(self, user):
        """True if the account is currently locked."""
        if user["locked_until"] == "":
            return False
        locked_until = datetime.fromisoformat(user["locked_until"])
        return _now() < locked_until

    def check_password(self, username, password):
        """Step 1 of login. Returns (True, "password ok") or (False, message).

        Why this step matters:
          - Unknown user and wrong password give the SAME message, so an
            attacker cannot find out which usernames exist.
          - Every wrong password increases a counter; at 5 the account is
            locked for 2 minutes. This stops brute-force guessing.
          - A locked account is refused even with the correct password.
        """
        username = (username or "").strip().lower()
        users = self._users()
        user = users.get(username)          # .get returns None if the user does not exist

        if user is None:
            self.audit.log(username, "LOGIN", "-", "FAILURE", "unknown user")
            return False, "invalid username or password"

        if self._is_locked(user):
            self.audit.log(username, "LOGIN", "-", "DENIED", "account locked")
            return False, "account is locked, try again later"

        try:
            # verify() raises an exception if the password does not match the hash.
            _HASHER.verify(user["password_hash"], password or "")
        except (VerificationError, InvalidHashError):
            user["failed_attempts"] = int(user["failed_attempts"]) + 1
            detail = f"wrong password ({user['failed_attempts']}/{config.MAX_LOGIN_ATTEMPTS})"

            if user["failed_attempts"] >= config.MAX_LOGIN_ATTEMPTS:
                lock_end = _now() + timedelta(minutes=config.LOCK_MINUTES)
                user["locked_until"] = lock_end.isoformat(timespec="seconds")
                user["failed_attempts"] = 0          # start counting again after the lock
                detail = f"LOCKOUT until {user['locked_until']}"

            _write_json(config.USERS_FILE, users)
            self.audit.log(username, "LOGIN", "-", "FAILURE", detail)
            return False, "invalid username or password"

        # Correct password: reset the counter and the lock.
        user["failed_attempts"] = 0
        user["locked_until"] = ""
        _write_json(config.USERS_FILE, users)
        self.audit.log(username, "LOGIN_PASSWORD", "-", "SUCCESS")
        return True, "password ok"

    # ======================================================================
    # 3. One-time code (OTP) as second factor  (Lab 2 Task 2)
    # ======================================================================
    def generate_otp(self, username):
        """Create a 6-digit code, valid 60 seconds, and save it.

        Why this step matters:
          `secrets` is a cryptographically secure random generator (the
          normal `random` module is predictable). As in Lab 2, the code is
          "delivered" through a local file (data/otp_store.json) instead of
          SMS or e-mail; the GUI tells the user where to read it.
        """
        number = secrets.randbelow(1_000_000)          # 0 ... 999999
        otp = f"{number:06d}"                          # always 6 digits, e.g. 7 -> "000007"

        otps = _read_json(config.OTP_FILE, {})
        expires_at = _now() + timedelta(seconds=config.OTP_SECONDS)
        otps[username] = {"otp": otp, "attempts": 0, "expires_at": expires_at.isoformat()}
        _write_json(config.OTP_FILE, otps)
        self.audit.log(username, "OTP_ISSUED", "-", "SUCCESS")   # the code itself is NOT logged
        return otp

    def verify_otp(self, username, entered):
        """Check the code. Returns (True, "OTP verified") or (False, message).

        Why this step matters:
          The code is deleted (a) after it is used once, (b) when it expires,
          and (c) after 3 wrong tries. So an old or stolen code can never be
          reused (replay protection), and guessing is limited to 3 tries.
        """
        otps = _read_json(config.OTP_FILE, {})
        record = otps.get(username)
        if record is None:
            return False, "no valid OTP (already used or deleted)"

        # (b) expired?
        if _now() > datetime.fromisoformat(record["expires_at"]):
            del otps[username]
            _write_json(config.OTP_FILE, otps)
            self.audit.log(username, "OTP", "-", "FAILURE", "expired")
            return False, "OTP expired, log in again"

        entered = (entered or "").strip()
        is_digits = entered.isascii() and entered.isdigit()
        # compare_digest: constant-time comparison (no timing leak, Lab 5)
        if is_digits and hmac.compare_digest(entered, record["otp"]):
            del otps[username]                         # (a) single use
            _write_json(config.OTP_FILE, otps)
            self.audit.log(username, "OTP", "-", "SUCCESS")
            return True, "OTP verified"

        # Wrong code: count it.
        record["attempts"] = record["attempts"] + 1
        if record["attempts"] >= config.MAX_OTP_ATTEMPTS:
            del otps[username]                         # (c) too many tries
            message = "too many wrong OTPs, log in again"
        else:
            message = f"wrong OTP ({record['attempts']}/{config.MAX_OTP_ATTEMPTS})"
        _write_json(config.OTP_FILE, otps)
        self.audit.log(username, "OTP", "-", "FAILURE", message)
        return False, message

    # ======================================================================
    # 4. Tokens (JWT)  (Lab 2 Task 3)
    # ======================================================================
    # A JWT is a small signed text. Inside ("claims") we store:
    #   sub   = who it belongs to (a username or the agent id)
    #   typ   = "user" or "agent" (so one type cannot be used as the other)
    #   role  = the person's role (user tokens only)
    #   scope = the list of tools the agent may call (agent tokens only)
    #   jti   = a unique id, so this ONE token can be revoked
    #   iat   = issued at,  exp = expires at
    def _encode(self, claims, minutes):
        """Add id + times to the claims and sign them with our secret key."""
        claims = dict(claims)                          # copy, so we do not change the caller's dict
        claims["jti"] = str(uuid.uuid4())              # random unique id
        claims["iat"] = _now()
        claims["exp"] = _now() + timedelta(minutes=minutes)
        return jwt.encode(claims, self.key, algorithm=ALGORITHM)

    def issue_user_token(self, username):
        """Session token for a person (15 minutes), after password + OTP."""
        role = self._users()[username]["role"]
        token = self._encode({"sub": username, "role": role, "typ": "user"},
                             config.USER_TOKEN_MINUTES)
        self.audit.log(username, "TOKEN_ISSUED", "-", "SUCCESS", f"role={role}")
        return token

    def issue_agent_token(self, agent_id, tools, issued_by):
        """Token for the AI agent (10 minutes) that lists its allowed tools.

        Why this step matters:
          Least privilege (proposal objective 1): the agent can only use the
          tools written in its token. The gateway checks this scope on EVERY
          call. "issued_by" records which person started the run, so that
          person cannot approve the result later (separation of duties).
        """
        tool_list = sorted(tools)
        token = self._encode({"sub": agent_id, "typ": "agent", "scope": tool_list,
                              "issued_by": issued_by},
                             config.AGENT_TOKEN_MINUTES)
        self.audit.log(issued_by, "AGENT_TOKEN_ISSUED", agent_id, "SUCCESS", f"scope={tool_list}")
        return token

    def decode(self, token, expected_type):
        """Check a token. Returns (claims, None) if valid, or (None, reason).

        Why this step matters:
          Four checks, in order: (1) the signature is ours and the token was
          not changed, (2) it has not expired, (3) it is the expected type
          ("user" or "agent"), (4) it was not revoked.
        """
        try:
            claims = jwt.decode(token or "", self.key, algorithms=[ALGORITHM])
        except jwt.ExpiredSignatureError:
            return None, "token expired"
        except jwt.InvalidTokenError:
            return None, "invalid token (bad signature or format)"

        if claims.get("typ") != expected_type:
            return None, "wrong token type"

        revoked = _read_json(config.REVOKED_FILE, {})
        if claims["jti"] in revoked:
            return None, "token revoked"
        return claims, None

    def revoke(self, token, by):
        """Cancel one token before it expires (used by Sign out and by tests)."""
        claims, _reason = self.decode(token, "agent")
        if claims is None:
            claims, _reason = self.decode(token, "user")
        if claims is None:
            return False                               # invalid or already revoked

        revoked = _read_json(config.REVOKED_FILE, {})
        revoked[claims["jti"]] = claims["exp"]         # remember the id until it would expire
        _write_json(config.REVOKED_FILE, revoked)
        self.audit.log(by, "TOKEN_REVOKED", claims["sub"], "SUCCESS")
        return True

    # ======================================================================
    # 5. Kill switch (proposal section 7) - Lab 2 "revoke all", for the agent
    # ======================================================================
    def set_kill_switch(self, active, by):
        """Turn the agent kill switch ON or OFF (Admin only, checked in the GUI).

        Why this step matters:
          One action stops ALL agent tool calls at once, e.g. when an agent
          behaves strangely. The gateway checks this flag before anything else.
        """
        state = {"active": bool(active), "by": by, "at": _now().isoformat(timespec="seconds")}
        _write_json(config.KILL_SWITCH_FILE, state)
        if active:
            self.audit.log(by, "KILL_SWITCH", "agent", "SUCCESS", "ON")
        else:
            self.audit.log(by, "KILL_SWITCH", "agent", "SUCCESS", "OFF")

    @staticmethod
    def kill_switch_active():
        """True if the kill switch is ON. (@staticmethod: needs no `self`.)"""
        state = _read_json(config.KILL_SWITCH_FILE, {"active": False})
        return state["active"]
