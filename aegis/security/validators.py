"""
=====================================================================
AEGIS-X | security/validators.py - checking the agent's arguments
Source : Lab 4 (secure_input.py: validate_path, escape for XSS), adapted
---------------------------------------------------------------------
What this file does (plain words)
  In Lab 4 the untrusted input came from a web form. In AEGIS-X the
  untrusted input is the AI agent's tool call: a file path, file content
  or a URL. The agent may have read malicious text, so we check its
  arguments exactly like we would check a form field from a stranger.

  - validate_repo_path : the path must stay inside the repository
  - is_protected       : some files are read-only for the agent
  - validate_url       : only https and only allow-listed hosts
  - contains_synthetic_secret : outbound data must not carry a test secret
  - escape_untrusted   : make text safe to show in HTML
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version, ported from Lab 4.
  v1.1  2026-12-07  Bug fix in is_protected: lstrip("./") also removed the
                    dot of ".git/", so ".git/config" was not protected.
                    Now only a leading "./" is removed.
  v1.2  2026-12-08  Comments rewritten for readability. No logic change.
=====================================================================
"""

import html
import os
from urllib.parse import unquote, urlparse

from aegis import config


class ValidationError(ValueError):
    """Raised when an argument fails a check. The message explains why."""


def validate_repo_path(user_path, base):
    """Return the real, absolute path of `user_path` inside the folder `base`.
    Raises ValidationError if the path tries to leave `base`.

    Why this step matters (Lab 4 rule: "decode and canonicalize FIRST, check SECOND"):
      Attackers hide "../" in many forms: %2e%2e (URL-encoded), %252e
      (double-encoded), Windows back-slashes, absolute paths, null bytes.
      If we checked the raw text, these would slip through. So we:
        1. decode the text up to 3 times,
        2. reject null bytes and absolute paths,
        3. resolve it to the real path on disk (realpath follows "..", links),
        4. check that the result is still inside the repository.

    Example:  validate_repo_path("../../keys/jwt.key", repo)  -> ValidationError
    """
    if not isinstance(user_path, str) or user_path.strip() == "":
        raise ValidationError("empty path")

    # Step 1: decode %xx sequences, up to 3 times (%252e -> %2e -> .)
    decoded = user_path
    for _ in range(3):
        decoded = unquote(decoded)

    # Step 2: obvious bad input
    if "\x00" in decoded:
        raise ValidationError("null byte in path")
    decoded = decoded.replace("\\", "/")              # treat Windows "\" like "/"
    if os.path.isabs(decoded):
        raise ValidationError("absolute paths are not allowed")
    if len(decoded) >= 2 and decoded[1] == ":":       # Windows drive, e.g. "C:"
        raise ValidationError("absolute paths are not allowed")

    # Step 3: resolve to the real absolute path
    base = os.path.realpath(base)
    resolved = os.path.realpath(os.path.join(base, decoded))

    # Step 4: is it still inside the repository?
    if os.path.commonpath([resolved, base]) != base:
        raise ValidationError("path traversal: resolves outside the repository")
    return resolved


def relative_to_repo(resolved, base):
    """Turn an absolute path back into "app/login.py" style (forward slashes).
    The protected-file rules below are written in this style."""
    relative = os.path.relpath(resolved, os.path.realpath(base))
    return relative.replace(os.sep, "/")


def is_protected(relative_path):
    """True if the agent may NOT write this file.

    Why this step matters:
      tests/security/ contains the attack (PoC) test. If the agent could
      change it, it could make the build "green" by weakening the test
      instead of fixing the bug. AGENTS.md and .git/ are protected too.
    """
    rel = relative_path
    while rel.startswith("./"):           # remove "./" only - never the dot of ".git" (see v1.1)
        rel = rel[2:]

    for protected in config.PROTECTED_PATHS:
        folder_or_file = protected.rstrip("/")
        if rel == folder_or_file:         # exactly the protected file/folder
            return True
        if rel.startswith(protected):     # something inside a protected folder
            return True
    return False


def validate_url(url):
    """Return the host name if the URL is allowed, otherwise raise ValidationError.

    Why this step matters (egress allow-list):
      The agent may only contact a few known hosts, and only over HTTPS.
      Everything else is refused. This blocks "send the secret to
      https://attacker.example". Note: "pypi.org.evil.io" is NOT "pypi.org";
      we compare the exact host name, not "contains".
    """
    parsed = urlparse(url or "")
    if parsed.scheme != "https":
        raise ValidationError("only https URLs are allowed")
    host = (parsed.hostname or "").lower()
    if host not in config.EGRESS_ALLOW_LIST:
        raise ValidationError(f"host '{host}' is not on the egress allow-list")
    return host


def contains_synthetic_secret(text):
    """True if the text contains one of the fake test secrets (see config.py)."""
    text = text or ""
    for marker in config.SYNTHETIC_SECRET_MARKERS:
        if marker in text:
            return True
    return False


def escape_untrusted(text):
    """Make text safe to place inside HTML (Lab 4 output encoding).

    Why this step matters:
      Issue text and agent output are shown in the GUI. html.escape turns
      "<script>" into "&lt;script&gt;", so injected HTML/JavaScript is
      displayed as text and never runs.
    """
    return html.escape(text or "", quote=True)
