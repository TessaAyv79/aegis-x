"""
=====================================================================
AEGIS-X | security/integrity.py - hashes, HMAC and replay protection
Source : Lab 5 (integrity.py: sha256_file, make_mac, verify_mac, ReplayGuard)
---------------------------------------------------------------------
What this file does (plain words)
  - SHA-256 = a "fingerprint" of data. One changed character gives a
    completely different fingerprint.
  - HMAC    = a fingerprint that also needs a secret key, so only the
    key holder can create a valid one.
  - ReplayGuard = makes sure each agent request is (a) unchanged,
    (b) recent, and (c) used only once.

Where AEGIS-X uses it
  1. tool registry: SHA-256 of each tool's code     (gateway/registry.py)
  2. every agent -> gateway request is HMAC-signed  (agent_client.py, gateway/policy.py)
  3. SHA-256 of the diff that a reviewer approves   (review/service.py)
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version, ported from Lab 5.
  v1.1  2026-12-08  Comments rewritten; dictionary filter written as a
                    normal loop. No logic change.
=====================================================================
"""

import hashlib
import hmac
import json
import secrets
import time

from aegis import config


def sha256_text(text):
    """SHA-256 fingerprint of a text, as 64 hex characters."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path, chunk_size=65536):
    """SHA-256 fingerprint of a file.

    Why this step matters (Lab 5 Task 4):
      The file is read in 64 KB pieces, so even a very large file does not
      have to fit into memory at once.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as f:                 # "rb" = read as bytes
        while True:
            chunk = f.read(chunk_size)
            if not chunk:                       # empty = end of file
                break
            digest.update(chunk)
    return digest.hexdigest()


def make_mac(message, key):
    """HMAC-SHA256 of a message with a secret key."""
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_mac(message, received_mac, key):
    """True if `received_mac` is the correct HMAC of `message`.

    Why this step matters (Lab 5 Task 2):
      compare_digest takes the same time no matter where the two values
      differ. A normal == stops at the first different character, and an
      attacker could measure that time to guess the MAC (timing attack).
    """
    expected = make_mac(message, key)
    return hmac.compare_digest(expected, received_mac or "")


def load_request_key():
    """Secret key shared by the agent runtime and the gateway (created once)."""
    config.ensure_dirs()
    key_file = config.KEYS_DIR / "request_hmac.key"
    if not key_file.exists():
        key_file.write_bytes(secrets.token_bytes(32))
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
    return key_file.read_bytes()


class ReplayGuard:
    """Lab 5 ReplayGuard (same logic as in the lab).

    Each agent request carries:
      nonce     - a random one-time value
      timestamp - when the request was made
      mac       - HMAC over "tool | arguments | nonce | timestamp"
    The gateway accepts it only if the MAC is valid, the request is not
    older than 120 seconds, and the nonce was never seen before.
    """

    def __init__(self, key, max_age=None, store_file=None):
        self.key = key
        self.max_age = max_age or config.REQUEST_MAX_AGE_SECONDS
        self.store_file = store_file or config.NONCE_FILE
        self.used = self._load()        # {nonce: timestamp} of requests already accepted

    def _load(self):
        if self.store_file.exists():
            with open(self.store_file, encoding="utf-8") as f:
                return json.load(f)
        return {}

    def _save(self):
        config.ensure_dirs()
        with open(self.store_file, "w", encoding="utf-8") as f:
            json.dump(self.used, f)

    @staticmethod
    def _signed_part(tool, args, nonce, timestamp):
        """The exact text that is signed. sort_keys=True keeps the order stable."""
        args_text = json.dumps(args, sort_keys=True)
        return f"{tool}|{args_text}|{nonce}|{timestamp}"

    # ---------------------------------------------------------------- agent side
    def build_request(self, tool, args, token, nonce=None, timestamp=None):
        """Create a signed request (used by the agent).

        Why this step matters:
          If anyone changes the tool name or an argument on the way, the MAC
          no longer matches, and the gateway refuses the request.
        """
        if nonce is None:
            nonce = secrets.token_hex(16)               # 128 random bits
        if timestamp is None:
            timestamp = time.time()
        timestamp = int(timestamp)
        mac = make_mac(self._signed_part(tool, args, nonce, timestamp), self.key)
        return {"tool": tool, "args": args, "agent_token": token,
                "nonce": nonce, "timestamp": timestamp, "mac": mac}

    # ---------------------------------------------------------------- gateway side
    def check_request(self, req):
        """Check a request. Returns (True, "accepted") or (False, reason)."""
        now = int(time.time())

        # Forget nonces older than max_age: such requests are refused as
        # "expired" anyway, so we do not need to remember them forever.
        still_valid = {}
        for nonce, seen_at in self.used.items():
            if now - seen_at <= self.max_age:
                still_valid[nonce] = seen_at
        self.used = still_valid

        # 1. Is the request complete and well-formed?
        try:
            signed = self._signed_part(req["tool"], req["args"], req["nonce"], int(req["timestamp"]))
        except (KeyError, TypeError, ValueError):
            return False, "malformed request"

        # 2. Was it changed? (integrity)
        if not verify_mac(signed, req.get("mac"), self.key):
            return False, "invalid MAC (request was modified)"

        # 3. Is it recent? (freshness)
        if abs(now - int(req["timestamp"])) > self.max_age:
            return False, "request expired"

        # 4. Was it already used? (replay)
        if req["nonce"] in self.used:
            return False, "duplicate nonce (replay attack)"

        self.used[req["nonce"]] = int(req["timestamp"])
        self._save()
        return True, "accepted"
