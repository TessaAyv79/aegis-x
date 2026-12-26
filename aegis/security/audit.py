"""
=====================================================================
AEGIS-X | security/audit.py - tamper-evident audit log
Source : Lab 3 AuditLogger (secure_fs.py), adapted for AEGIS-X
---------------------------------------------------------------------
What this file does (plain words)
  Writes one line to data/audit_log.jsonl for every security event:
  logins, gateway decisions, approvals, merges. Each line contains the
  hash of the line before it, so the lines form a CHAIN. If someone edits
  or deletes a line in the middle, the chain no longer matches.

What changed compared with Lab 3
  Lab 3 used plain SHA-256 for the chain and encrypted the whole log.
  Here the chain uses HMAC-SHA256 with a secret key kept in data/keys/,
  OUTSIDE the log. Someone who edits the log cannot recompute valid
  hashes without that key. The lines stay readable so the GUI can show
  them; they never contain passwords, OTPs or tokens.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version (HMAC chain, verify_chain).
  v1.1  2026-12-08  Comments rewritten for readability. No logic change.
=====================================================================
"""

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone

from aegis import config


def _load_chain_key():
    """Return the secret key for the HMAC chain (create it on first use).

    Why this step matters:
      The same key must be used every time, otherwise old lines could not
      be checked after a restart. It is created once (32 random bytes) and
      kept in data/keys/, apart from the log file itself.
    """
    config.ensure_dirs()
    key_file = config.KEYS_DIR / "audit_chain.key"
    if not key_file.exists():
        key_file.write_bytes(secrets.token_bytes(32))   # 32 bytes = 256-bit key
        try:
            key_file.chmod(0o600)   # owner read/write only (works on Linux/macOS)
        except OSError:
            pass                    # Windows ignores this; the folder is still separate
    return key_file.read_bytes()


class AuditLogger:
    """Append-only, hash-chained audit log."""

    # The first line has no previous line, so it points to 64 zeros.
    GENESIS = "0" * 64

    def __init__(self, path=None):
        # path can be changed in tests; normally it is data/audit_log.jsonl
        self.path = path or config.AUDIT_FILE
        self.key = _load_chain_key()

    def _mac(self, body):
        """HMAC-SHA256 of one log entry.

        Why this step matters:
          json.dumps(..., sort_keys=True) always writes the keys in the same
          order, so the same entry always gives the same HMAC. Only someone
          with the key can produce a matching value.
        """
        payload = json.dumps(body, sort_keys=True).encode()
        return hmac.new(self.key, payload, hashlib.sha256).hexdigest()

    def entries(self):
        """Read all log entries, oldest first, as a list of dictionaries."""
        if not self.path.exists():
            return []
        result = []
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():                    # skip empty lines
                    result.append(json.loads(line))
        return result

    def _last_hash(self):
        """Hash of the newest entry, or GENESIS if the log is empty."""
        entries = self.entries()
        if entries:
            return entries[-1]["entry_hash"]       # [-1] = last item in the list
        return self.GENESIS

    def log(self, actor, action, target, result, detail=""):
        """Add one event to the log and return it.

        Why this step matters:
          Accountability: we can always answer WHO did WHAT, on WHICH target,
          with WHICH result and WHY. prev_hash links this line to the one
          before it, which is what makes tampering visible.

        Example:  log("agent", "TOOL_CALL", "write_file", "DENY", "protected file")
        """
        body = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "actor": actor or "-",
            "action": action,
            "target": target or "-",
            "result": result,
            "detail": detail,
            "prev_hash": self._last_hash(),
        }
        body["entry_hash"] = self._mac(body)        # computed over everything above
        config.ensure_dirs()
        with open(self.path, "a", encoding="utf-8") as f:   # "a" = append, never overwrite
            f.write(json.dumps(body) + "\n")
        return body

    def verify_chain(self):
        """Check every line. Returns (True, None) if intact,
        otherwise (False, index_of_the_first_bad_line).

        Why this step matters:
          For each line we (1) check that prev_hash equals the hash of the
          line before, and (2) recompute the HMAC and compare. An edited or
          removed middle line fails one of the two checks.
          Known limitation (stated in the report): removing the LAST lines
          cannot be detected without an outside copy or "anchor".
        """
        previous = self.GENESIS
        index = 0
        for entry in self.entries():
            # Rebuild the entry WITHOUT its own hash, exactly as it was when logged.
            body = {}
            for key, value in entry.items():
                if key != "entry_hash":
                    body[key] = value

            if entry.get("prev_hash") != previous:
                return False, index                 # the link to the previous line is broken
            # compare_digest compares in constant time (no timing leak, Lab 5)
            if not hmac.compare_digest(self._mac(body), entry.get("entry_hash", "")):
                return False, index                 # this line's content was changed
            previous = entry["entry_hash"]
            index = index + 1
        return True, None
