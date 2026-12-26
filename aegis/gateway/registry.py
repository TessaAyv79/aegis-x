"""
=====================================================================
AEGIS-X | gateway/registry.py - tool registry with pinned SHA-256 hashes
Source : Lab 5 FileIntegrityMonitor ("create baseline", then "check")
---------------------------------------------------------------------
What this file does (plain words)
  At setup, an Admin records the SHA-256 fingerprint of each tool's
  source code (the "baseline"). Before EVERY tool call, the gateway
  computes the fingerprint again. If someone changed a tool's code
  (tampering, a malicious update), the fingerprints differ and the call
  is refused.

Honest limitation (also in the report)
  A matching hash proves the tool is UNCHANGED since registration. It
  does not prove the registered code is safe.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version, ported from Lab 5.
  v1.1  2026-12-08  Comments rewritten; dict comprehension written as a
                    loop. No logic change.
=====================================================================
"""

import inspect        # lets Python read the source code of a function or class
import json

from aegis import config
from aegis.gateway.tools import TOOLS
from aegis.security.integrity import sha256_text


def _tool_hash(name):
    """SHA-256 of a tool's adapter function + its argument model.

    Why this step matters:
      We hash BOTH, so loosening the argument limits (e.g. allowing bigger
      files) is detected just like changing the adapter itself.
    """
    model, adapter = TOOLS[name]
    source = inspect.getsource(adapter) + inspect.getsource(model)
    return sha256_text(source)


def create_baseline():
    """Record the current hash of every tool (done once, at setup, by an Admin).

    Why this step matters:
      Like Lab 5 "create baseline": later checks only COMPARE with this
      file. They never silently update it.
    """
    baseline = {}
    for name in TOOLS:
        baseline[name] = _tool_hash(name)

    config.ensure_dirs()
    with open(config.TOOL_REGISTRY_FILE, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2)
    return baseline


def load_baseline():
    """Read the saved baseline; an empty dict if setup was never run."""
    if not config.TOOL_REGISTRY_FILE.exists():
        return {}
    with open(config.TOOL_REGISTRY_FILE, encoding="utf-8") as f:
        return json.load(f)


def check_tool(name):
    """Returns (True, reason) if the tool is registered and unchanged,
    otherwise (False, reason)."""
    baseline = load_baseline()
    if name not in TOOLS or name not in baseline:
        return False, f"tool '{name}' is not registered"
    if _tool_hash(name) != baseline[name]:
        return False, f"tool '{name}' code changed since registration (hash mismatch)"
    return True, "registered, hash matches"
