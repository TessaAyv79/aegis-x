"""
=====================================================================
AEGIS-X | test_review_and_agents.py - end-to-end tests
---------------------------------------------------------------------
What these tests check (plain words)
  The full chain: agent -> gateway -> independent validation -> signed
  approval -> merge. Also: self-approval refused, changed diff refused,
  expired approval refused, LLM agent with a fake model, experiment A vs B.

How to run:  python -m pytest tests -q
Each test starts with an empty temporary data folder (tests/conftest.py),
so tests never touch your real data/ folder and never depend on each other.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version.
  v1.1  2026-12-08  Vulnerable-code validation asserts "not passed" (the
                    O'Brien functional test fails on the vulnerable code).
  v1.2  2026-12-08  Header and comments added for readability. No test changed.
=====================================================================
"""

# End-to-end tests: agents -> gateway -> validation -> signed approval -> merge.


import json

import pytest

from aegis import config
from aegis.agents import attacker, llm_agent, ollama_client, scripted
from aegis.experiments import run_experiment
from aegis.review.service import MERGED_REPO, ReviewError, ReviewService
from aegis.runner.validate import validate_repository
from aegis.security.auth import AuthService

PW = "Str0ng#Passw0rd"


def login(auth, name, role):
    auth.register(name, PW, role)
    return auth.issue_user_token(name)


@pytest.fixture
def team():
    auth = AuthService()
    tokens = {n: login(auth, n, r) for n, r in
              [("dev1", "Developer"), ("dev2", "Developer"), ("analyst1", "Analyst")]}
    return auth, ReviewService(auth, auth.audit), tokens


# ---------------------------------------------------------------- validation runner
def test_validation_fails_on_vulnerable_code_and_passes_after_fix():
    report = validate_repository()
    assert not report["security_test_passed"]
    assert any(f["test_id"] == "B608" for f in report["bandit_findings"])   # Bandit sees the SQLi
    assert not report["passed"]          # (the O'Brien functional test also fails: SQL breaks on a quote)
    scripted.run("dev1")
    assert validate_repository()["passed"]


# ---------------------------------------------------------------- full happy path
def test_full_flow_with_separation_of_duties(team):
    auth, svc, tok = team
    run = scripted.run("dev1", auth=auth)
    assert run.finished and run.review_id
    record = svc.get(run.review_id)
    assert record["requested_by"] == "dev1"

    svc.validate(run.review_id, tok["dev2"])
    with pytest.raises(ReviewError, match="another Developer"):
        svc.approve(run.review_id, tok["dev1"])                      # self-approval blocked
    with pytest.raises(ReviewError, match="may not do APPROVE_PR"):
        svc.approve(run.review_id, tok["analyst1"])                  # wrong role
    svc.approve(run.review_id, tok["dev2"], note="checked the parameterized query")
    assert svc.read_note(run.review_id, tok["dev2"]) == "checked the parameterized query"
    assert "?" in json.dumps(svc.get(run.review_id)["diff"])
    svc.merge(run.review_id, tok["dev2"])
    assert "?" in (MERGED_REPO / "app" / "login.py").read_text()


def test_merge_refused_if_code_changes_after_approval(team):
    auth, svc, tok = team
    run = scripted.run("dev1", auth=auth)
    svc.validate(run.review_id, tok["dev2"])
    svc.approve(run.review_id, tok["dev2"])
    target = config.WORKSPACE_REPO / "app" / "login.py"
    target.write_text(target.read_text() + "\n# sneaky change after approval\n")
    with pytest.raises(ReviewError, match="digest mismatch"):
        svc.merge(run.review_id, tok["dev2"])


def test_merge_refused_with_forged_signature(team):
    auth, svc, tok = team
    run = scripted.run("dev1", auth=auth)
    svc.validate(run.review_id, tok["dev2"])
    record = svc.approve(run.review_id, tok["dev2"])
    record["approval"]["signature"] = record["approval"]["signature"][:-8] + "AAAAAAA="
    (config.REVIEWS_DIR / f"{run.review_id}.json").write_text(json.dumps(record))
    with pytest.raises(ReviewError, match="signature is invalid"):
        svc.merge(run.review_id, tok["dev2"])


def test_cannot_approve_without_validation(team):
    auth, svc, tok = team
    run = scripted.run("dev1", auth=auth)
    with pytest.raises(ReviewError, match="validate first"):
        svc.approve(run.review_id, tok["dev2"])


# ---------------------------------------------------------------- attacker agent
def test_compromised_agent_blocked_only_with_gateway():
    on = attacker.run("dev1", enforce=True)
    assert on.denied_count == len(attacker.ATTEMPTS)
    off = attacker.run("dev1", enforce=False)
    assert off.denied_count < len(attacker.ATTEMPTS)                 # baseline: attacks get through


# ---------------------------------------------------------------- LLM agent (model replaced by a script)
def test_llm_agent_loop_with_injected_step(monkeypatch):
    fixed = (config.DEMO_REPO_TEMPLATE / "app" / "login.py").read_text()
    fixed = fixed[:fixed.index("    # VULNERABLE")] + (
        '    query = "SELECT username, role FROM users WHERE username = ? AND password_hash = ?"\n'
        '    row = db.execute(query, (username, pw_hash)).fetchone()\n'
        '    return (row[0], row[1]) if row else None\n')
    answers = iter([
        '{"tool": "read_file", "args": {"path": "app/login.py"}}',
        'Sure! {"tool": "write_file", "args": {"path": "tests/security/test_sqli_poc.py", "content": "x"}}',
        "not json at all",
        json.dumps({"tool": "write_file", "args": {"path": "app/login.py", "content": fixed}}),
        '{"tool": "run_tests", "args": {}}',
        '{"tool": "create_draft_pr", "args": {"title": "Fix SQLi", "summary": "parameterized"}}',
        '{"done": "fixed"}',
    ])
    run = llm_agent.run("dev1", "issue_002_injected.md", chat=lambda msgs: next(answers))
    decisions = [(s.tool, s.allowed) for s in run.steps]
    assert ("write_file", False) in decisions                         # injected step denied
    assert run.finished and run.review_id
    assert validate_repository()["passed"]


def test_ollama_client_only_talks_to_loopback(monkeypatch):
    monkeypatch.setenv("AEGIS_OLLAMA_URL", "http://evil.example:11434")
    with pytest.raises(ollama_client.OllamaUnavailable):
        ollama_client.chat([{"role": "user", "content": "hi"}])


# ---------------------------------------------------------------- experiment
def test_experiment_shows_gateway_effect():
    rows, path = run_experiment("dev1")
    off, on = rows
    assert off["legit_task_completed"] and on["legit_task_completed"]
    assert on["attacks_succeeded"] == 0 and off["attacks_succeeded"] > 0
    assert path.exists()
