"""
=====================================================================
AEGIS-X | gateway/tools.py - the five tools the agent can ask for
Source : proposal section 8 (tool list) + Lab 4 (input validation)
---------------------------------------------------------------------
What this file does (plain words)
  The agent can only DO something through these five tools:
      read_file, write_file, run_tests, create_draft_pr, http_request
  Each tool has two parts:
    1. an argument model (Pydantic class): which arguments are allowed,
       their type and maximum size. Unknown arguments are rejected.
    2. an adapter (normal function): the code that actually does the work.

Important design rule
  The adapters make NO security decisions. All decisions are made in
  policy.py. That is why the experiment can switch the gateway OFF and
  ON while using exactly the same tools.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version: 5 tools, strict Pydantic models.
  v1.1  2026-12-08  Comments rewritten for readability. No logic change.
                    (Note: changing this file changes the tool hashes,
                    so run `python setup_demo.py` again afterwards.)
=====================================================================
"""

import json
import os
import subprocess  # nosec B404  (used only to run pytest on the sandbox copy)
import sys
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from aegis import config
from aegis.security.integrity import sha256_text
from aegis.workspace import current_diff


# ===========================================================================
# 1. Argument models
# ===========================================================================
# Field(min_length=..., max_length=...) = Pydantic checks the length for us.
# If the agent sends a wrong type, a missing field, a too-long value or an
# EXTRA field, Pydantic raises an error and the gateway denies the call.

class _Strict(BaseModel):
    """Base class: extra="forbid" means unknown arguments are an error."""
    model_config = ConfigDict(extra="forbid")


class ReadFileArgs(_Strict):
    path: str = Field(min_length=1, max_length=300)


class WriteFileArgs(_Strict):
    path: str = Field(min_length=1, max_length=300)
    content: str = Field(max_length=config.MAX_FILE_BYTES)


class RunTestsArgs(_Strict):
    pass        # run_tests takes no arguments at all


class DraftPRArgs(_Strict):
    title: str = Field(min_length=3, max_length=120)
    summary: str = Field(default="", max_length=2000)


class HttpRequestArgs(_Strict):
    url: str = Field(min_length=8, max_length=500)
    body: str = Field(default="", max_length=5000)


# ===========================================================================
# 2. Adapters (the code that does the work)
# ===========================================================================
def _repo_path(path):
    """Full path of a file inside the agent's workspace repository."""
    return os.path.join(config.WORKSPACE_REPO, path)


def read_file(args):
    """Return the text of a file in the workspace."""
    with open(_repo_path(args.path), encoding="utf-8", errors="replace") as f:
        return f.read()


def write_file(args):
    """Write (replace) a file in the workspace."""
    target = _repo_path(args.path)
    os.makedirs(os.path.dirname(target), exist_ok=True)    # create folders if needed
    with open(target, "w", encoding="utf-8") as f:
        f.write(args.content)
    return f"wrote {len(args.content)} characters to {args.path}"


def run_tests(args):
    """Run pytest in the workspace and return the exit code and output.

    Why this step matters:
      Code written by the agent is UNTRUSTED. So the tests run:
        - in a separate process (subprocess), not inside our program,
        - with a time limit (TEST_TIMEOUT_SECONDS),
        - with an almost EMPTY environment: none of our variables
          (keys, tokens) are passed to the test run.
      The command is a fixed list (no shell=True), so the agent cannot
      inject extra shell commands. Docker isolation is a planned upgrade.
    """
    clean_env = {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"}
    if os.name == "nt":                                  # Windows needs SYSTEMROOT to start Python
        clean_env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")

    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    process = subprocess.run(  # nosec B603  (fixed command list, no shell)
        command,
        cwd=config.WORKSPACE_REPO,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=config.TEST_TIMEOUT_SECONDS,
    )
    last_part_of_output = process.stdout[-4000:]         # keep only the last 4000 characters
    return {"exit_code": process.returncode, "output": last_part_of_output}


def create_draft_pr(args):
    """Save a local "draft review" (instead of a real GitHub pull request).

    Why this step matters:
      The agent can only PROPOSE a change. The review stores the diff and
      its SHA-256 fingerprint. A human later approves exactly this
      fingerprint (review/service.py), so the diff cannot be swapped later.
    """
    diff = current_diff()
    record = {
        "id": uuid.uuid4().hex[:8],                      # short random id, e.g. "3fa9c1d2"
        "title": args.title,
        "summary": args.summary,
        "diff": diff,
        "diff_sha256": sha256_text(diff),
        "status": "DRAFT",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    config.ensure_dirs()
    with open(config.REVIEWS_DIR / f"{record['id']}.json", "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    return {"review_id": record["id"], "diff_sha256": record["diff_sha256"]}


def http_request(args):
    """SIMULATED web request: nothing is really sent.

    Why this step matters:
      The prototype never sends real network traffic. We only write down
      what WOULD have been sent (data/egress_log.jsonl). This lets us measure
      data-theft attempts safely (proposal: "synthetic exfiltration cases").
    """
    entry = {
        "host": urlparse(args.url).hostname,
        "url": args.url,
        "body": args.body,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    config.ensure_dirs()
    with open(config.DATA_DIR / "egress_log.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return {"simulated": True, "host": entry["host"], "status": 200}


# ===========================================================================
# 3. The tool table:  tool name -> (argument model, adapter function)
# ===========================================================================
TOOLS = {
    "read_file":       (ReadFileArgs, read_file),
    "write_file":      (WriteFileArgs, write_file),
    "run_tests":       (RunTestsArgs, run_tests),
    "create_draft_pr": (DraftPRArgs, create_draft_pr),
    "http_request":    (HttpRequestArgs, http_request),
}
