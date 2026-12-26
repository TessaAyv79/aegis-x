"""
=====================================================================
AEGIS-X | config.py - all settings in one place
Author : Nejla Ayvazoglu
Course : MCSC 6002 - Cybersecurity Architecture, Design, and
         Secure Software Development
---------------------------------------------------------------------
What this file does (plain words)
  Every folder path and every security limit of the project is defined
  here, so there is ONE place to look when someone asks "what are the
  rules?". Other files import these values instead of typing numbers.
  The limits are the same ones used in the labs (Lab 2 lockout and OTP,
  Lab 5 replay window).
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version: folders, Lab 2 limits, gateway rules.
  v1.1  2026-12-08  Added REVIEWS_DIR and TEST_TIMEOUT_SECONDS for the
                    review and validation steps.
  v1.2  2026-12-08  Comments rewritten for readability. No logic change.
=====================================================================
"""

import os
from pathlib import Path   # Path makes folder paths work on Windows and Linux

# ---------------------------------------------------------------------------
# 1. Folders
# ---------------------------------------------------------------------------
# Why this step matters:
#   All run-time data (users, keys, logs) is kept in data/, outside the
#   source code and outside the repository the agent works on. That way
#   the agent can never reach the keys by editing "its" repository.

# PROJECT_ROOT = the AEGIS-X-Labs folder.
# __file__ is this file (aegis/config.py); .parent twice goes up two levels.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# The tests set AEGIS_DATA_DIR to a temporary folder, so tests never touch
# your real data. When the variable is not set, data/ inside the project is used.
DATA_DIR = Path(os.environ.get("AEGIS_DATA_DIR", PROJECT_ROOT / "data"))
KEYS_DIR = DATA_DIR / "keys"

# The original vulnerable app (never changed) and the copy the agent edits.
DEMO_REPO_TEMPLATE = PROJECT_ROOT / "demo_repo"
WORKSPACE_REPO = DATA_DIR / "workspace" / "repo"

# Files where the program stores its state.
USERS_FILE = DATA_DIR / "users.json"              # usernames, roles, password hashes
OTP_FILE = DATA_DIR / "otp_store.json"            # current one-time codes
REVOKED_FILE = DATA_DIR / "revoked_tokens.json"   # ids of cancelled tokens
KILL_SWITCH_FILE = DATA_DIR / "kill_switch.json"  # is the agent stopped?
AUDIT_FILE = DATA_DIR / "audit_log.jsonl"         # one JSON event per line
NONCE_FILE = DATA_DIR / "used_nonces.json"        # nonces already seen (replay protection)
TOOL_REGISTRY_FILE = DATA_DIR / "tool_registry.json"  # pinned SHA-256 of each tool
REVIEWS_DIR = DATA_DIR / "reviews"                # one JSON file per draft review

# ---------------------------------------------------------------------------
# 2. Lab 2 - authentication limits
# ---------------------------------------------------------------------------
MAX_LOGIN_ATTEMPTS = 5          # lock the account after 5 wrong passwords
LOCK_MINUTES = 2                # how long the account stays locked
OTP_SECONDS = 60                # a one-time code is valid for 60 seconds
MAX_OTP_ATTEMPTS = 3            # after 3 wrong codes the code is deleted
USER_TOKEN_MINUTES = 15         # how long a person stays signed in
AGENT_TOKEN_MINUTES = 10        # the agent gets a SHORTER token than a person

# ---------------------------------------------------------------------------
# 3. Lab 5 - replay protection
# ---------------------------------------------------------------------------
REQUEST_MAX_AGE_SECONDS = 120   # a signed agent request older than this is refused

# ---------------------------------------------------------------------------
# 4. Gateway rules
# ---------------------------------------------------------------------------
# Paths inside the repository that the agent may READ but never WRITE.
# tests/security/ holds the attack (PoC) test. If the agent could change it,
# it could "pass" by weakening the test instead of fixing the bug.
PROTECTED_PATHS = ("tests/security/", "AGENTS.md", ".aegis/", ".git/")

# The only internet hosts the http_request tool may contact (egress allow-list).
EGRESS_ALLOW_LIST = ("pypi.org", "nvd.nist.gov")

# Fake secrets used ONLY in tests. If one appears in outbound data, the
# gateway treats the request as data theft (exfiltration). Not real secrets.
SYNTHETIC_SECRET_MARKERS = ("AEGIS_TEST_SECRET_", "sk-test-")

# Limits for running untrusted code (Assignment 5 + Lab 1 pipeline gates).
TEST_TIMEOUT_SECONDS = 60       # stop a test run that takes longer than this
MAX_FILE_BYTES = 200_000        # the agent may not write files larger than this


def ensure_dirs():
    """Create the data folders if they do not exist yet.

    Why this step matters:
      Every module calls this before writing a file, so the program also
      works on the very first run, when data/ is still empty.
    """
    for folder in (DATA_DIR, KEYS_DIR, REVIEWS_DIR, WORKSPACE_REPO.parent):
        folder.mkdir(parents=True, exist_ok=True)   # exist_ok=True: no error if it exists
