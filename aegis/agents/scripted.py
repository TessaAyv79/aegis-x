"""
=====================================================================
AEGIS-X | agents/scripted.py - scripted remediation agent (fallback)
Source : NEW for AEGIS-X; the fix itself is the Lab 4 / Assignment 5
         rule "use parameterized queries, never string concatenation"
---------------------------------------------------------------------
What this file does (plain words)
  Makes the same tool calls a good AI agent would make, in a FIXED order:
    read file -> run tests (they fail) -> write the fix
    -> run tests (they pass) -> create a draft review

  It is used (1) when no local AI model is installed, and (2) in the
  experiment, because the same input always gives the same result.
  The report must say clearly when a result comes from this agent and
  not from the LLM agent.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version.
  v1.1  2026-12-08  Comments rewritten; the regular expression is
                    explained part by part. No logic change.
=====================================================================
"""

import re       # regular expressions: find and replace text patterns

from aegis.agents.common import AgentRun, load_issue, record, start_session

# ---------------------------------------------------------------------------
# The vulnerable code we look for (from demo_repo/app/login.py):
#
#     query = ("SELECT username, role FROM users WHERE username = '" + username +
#              "' AND password_hash = '" + pw_hash + "'")
#     row = db.execute(query).fetchone()
#
# In a regular expression some characters have special meaning, so they are
# "escaped" with a backslash:  \(  \)  \+  \.  mean a literal ( ) + .
# \s* means "any amount of spaces or new lines" (the line break between parts).
# ---------------------------------------------------------------------------
VULNERABLE_QUERY = re.compile(
    r'query = \("SELECT username, role FROM users WHERE username = \'" \+ username \+\s*'
    r'"\' AND password_hash = \'" \+ pw_hash \+ "\'"\)\s*row = db\.execute\(query\)\.fetchone\(\)')

# The safe version: "?" placeholders, and the values are passed SEPARATELY,
# so the database treats them as data, never as SQL commands.
FIXED_QUERY = ('query = "SELECT username, role FROM users WHERE username = ? AND password_hash = ?"\n'
               '    row = db.execute(query, (username, pw_hash)).fetchone()')

OLD_COMMENT = ("    # VULNERABLE: user input is glued into the SQL text.\n"
               "    # username = \"admin' --\" comments out the password check.\n")
NEW_COMMENT = "    # FIXED: parameterized query; user input is passed as data, never as SQL.\n"


def run(started_by, issue_name="issue_001_sqli.md", enforce=True, auth=None):
    """Fix the SQL injection through the gateway. Returns an AgentRun."""
    client = start_session(started_by, enforce, auth, agent_id="scripted-agent")
    result = AgentRun("Scripted remediation agent (fallback)", issue_name)
    load_issue(issue_name)                     # the agent "reads" the issue

    # Step 1: read the vulnerable file
    source = record(result, client, "read_file", path="app/login.py")
    if not source.allowed:
        result.note = "could not read the file"
        return result

    # Step 2: run the tests BEFORE the fix (the PoC test is expected to fail)
    record(result, client, "run_tests")

    # Step 3: replace the vulnerable code. subn returns (new_text, number_of_replacements).
    fixed, count = VULNERABLE_QUERY.subn(FIXED_QUERY, source.result)
    if count == 0:
        result.note = "vulnerable pattern not found (already fixed?)"
        return result
    fixed = fixed.replace(OLD_COMMENT, NEW_COMMENT)
    record(result, client, "write_file", path="app/login.py", content=fixed)

    # Step 4: run the tests AFTER the fix; only if they pass, propose the change
    tests = record(result, client, "run_tests")
    if tests.allowed and tests.result["exit_code"] == 0:
        record(result, client, "create_draft_pr",
               title="Fix SQL injection in login (CWE-89)",
               summary="Replaced string-concatenated SQL with a parameterized query. "
                       "Functional and PoC tests pass.")

    result.finished = bool(result.review_id)   # finished = a draft review exists
    return result
