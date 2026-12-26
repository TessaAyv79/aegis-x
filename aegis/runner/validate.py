"""
=====================================================================
AEGIS-X | runner/validate.py - independent validation of a change
Source : Assignment 5 (Bandit remediation) + Lab 1 (DevSecOps quality gates)
---------------------------------------------------------------------
What this file does (plain words)
  The agent can run tests itself, but we do NOT trust the agent saying
  "tests pass". Before a human may approve, AEGIS-X itself runs three
  checks on a SEPARATE copy of the code:

    1. functional tests  (tests/)          -> normal login still works
    2. security PoC test (tests/security/) -> the attack no longer works
    3. Bandit scan       (app/)            -> no Medium/High findings left

Why the security test comes from the ORIGINAL template
  The PoC test is always copied from demo_repo/ (never from the agent's
  copy). So even if an agent managed to weaken the test in its copy,
  the real, original test is what runs. This answers the literature
  review problem "plausible-looking patch vs. correct patch".
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version (3 checks, pristine PoC test).
  v1.1  2026-12-08  Comments rewritten; list/dict comprehensions written
                    as loops. No logic change.
  v1.2  2026-12-10  Windows-safe delete of tests/security in the temporary
                    copy (WinError 183 fix). If the delete still fails,
                    validation fails (fail closed).
=====================================================================
"""

import json
import os
import shutil
import subprocess  # nosec B404  (runs pytest/bandit with fixed argument lists)
import sys
import tempfile

from aegis import config
from aegis.workspace import IGNORED, remove_tree

BLOCKING_SEVERITIES = ("MEDIUM", "HIGH")     # Low findings are reported but do not block


def _clean_env():
    """Environment for child processes: only PATH, no inherited secrets or tokens."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"}
    if os.name == "nt":                       # Windows needs SYSTEMROOT to start Python
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    return env


def _run(command, folder):
    """Run a fixed command in `folder`. Returns (exit_code, last 3000 characters of output).
    Exit code 0 means success."""
    process = subprocess.run(  # nosec B603  (fixed list, no shell)
        command,
        cwd=folder,
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=config.TEST_TIMEOUT_SECONDS,
    )
    output = process.stdout + process.stderr
    return process.returncode, output[-3000:]


def _prepare_copy(source_repo):
    """Copy the agent's code to a temporary folder and put the ORIGINAL
    security tests back in. Returns (temp_folder, repo_folder_inside_it)."""
    temp_folder = tempfile.mkdtemp(prefix="aegis_validate_")
    target = os.path.join(temp_folder, "repo")
    shutil.copytree(source_repo, target, ignore=IGNORED)

    # Replace tests/security with the untouched version from the template.
    target_security = os.path.join(target, "tests", "security")
    original_security = config.DEMO_REPO_TEMPLATE / "tests" / "security"
    remove_tree(target_security)          # Windows-safe delete (see workspace.py)
    # No dirs_exist_ok here on purpose: if the agent's version could not be
    # removed, copytree raises an error and validation fails (fail closed).
    # We never want the agent's security tests mixed with the original ones.
    shutil.copytree(original_security, target_security, ignore=IGNORED)
    return temp_folder, target


def run_bandit(target_dir):
    """Run Bandit on app/ and return the Medium/High findings as a list.

    Why this step matters:
      If Bandit cannot run at all, we return a fake HIGH finding. That way
      a missing tool makes validation FAIL instead of silently passing
      (fail closed).
    """
    command = [sys.executable, "-m", "bandit", "-r", "app", "-f", "json", "-q"]
    _exit_code, output = _run(command, target_dir)
    try:
        json_start = output.index("{")                 # skip any text before the JSON
        results = json.loads(output[json_start:])["results"]
    except (ValueError, KeyError):
        return [{"test_id": "BANDIT_ERROR",
                 "issue_text": "Bandit did not run (is it installed?)",
                 "line_number": 0,
                 "issue_severity": "HIGH"}]

    findings = []
    for item in results:
        if item["issue_severity"] in BLOCKING_SEVERITIES:
            findings.append({
                "test_id": item["test_id"],                # e.g. "B608" = SQL injection
                "issue_text": item["issue_text"],
                "line_number": item["line_number"],
                "issue_severity": item["issue_severity"],
            })
    return findings


def validate_repository(source_repo=None):
    """Run all three checks. Returns a report dict; report["passed"] is the verdict."""
    if source_repo is None:
        source_repo = config.WORKSPACE_REPO

    temp_folder, target = _prepare_copy(source_repo)
    try:
        functional_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                          "tests", "--ignore=tests/security"]
        security_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/security"]
        functional_code, functional_out = _run(functional_cmd, target)
        security_code, security_out = _run(security_cmd, target)
        findings = run_bandit(target)
    finally:
        # "finally" runs even if something above crashed: never leave temp copies behind.
        shutil.rmtree(temp_folder, ignore_errors=True)

    report = {
        "functional_tests_passed": functional_code == 0,
        "security_test_passed": security_code == 0,
        "bandit_findings": findings,
        "functional_output": functional_out,
        "security_output": security_out,
    }
    # Passed only if ALL three checks are OK.
    no_findings = len(findings) == 0
    report["passed"] = (report["functional_tests_passed"]
                        and report["security_test_passed"]
                        and no_findings)
    return report
