"""
=====================================================================
AEGIS-X | test_security_modules.py - unit tests for the lab modules
---------------------------------------------------------------------
What these tests check (plain words)
  The ported lab code on its own: Lab 2 (password, lockout, OTP, tokens),
  Lab 3 (RBAC inheritance, audit chain tampering), Lab 4 (path traversal,
  protected files, URL allow-list), Lab 5 (HMAC, replay), Lab 6 (AES-GCM,
  RSA-PSS signatures).

How to run:  python -m pytest tests -q
Each test starts with an empty temporary data folder (tests/conftest.py),
so tests never touch your real data/ folder and never depend on each other.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version.
  v1.1  2026-12-07  Test for the is_protected(".git/config") bug fix added.
  v1.2  2026-12-08  Header and comments added for readability. No test changed.
=====================================================================
"""

# Unit tests for the ported lab modules (auth, RBAC, audit, validation, integrity, crypto).


import json
import time

import pytest

from aegis import config
from aegis.security import crypto, validators
from aegis.security.audit import AuditLogger
from aegis.security.auth import AuthService
from aegis.security.integrity import ReplayGuard, load_request_key
from aegis.security.rbac import has_permission, role_permissions

PW = "Str0ng#Passw0rd"


# ---------------------------------------------------------------- Lab 2
def test_password_otp_token_flow():
    auth = AuthService()
    assert auth.register("dev1", PW, "Developer")[0]
    assert auth.check_password("dev1", PW)[0]
    otp = auth.generate_otp("dev1")
    assert auth.verify_otp("dev1", otp)[0]
    assert not auth.verify_otp("dev1", otp)[0]            # OTP cannot be reused
    claims, _ = auth.decode(auth.issue_user_token("dev1"), "user")
    assert claims["role"] == "Developer"


def test_lockout_after_five_wrong_passwords():
    auth = AuthService()
    auth.register("dev1", PW, "Developer")
    for _ in range(config.MAX_LOGIN_ATTEMPTS):
        assert not auth.check_password("dev1", "wrong")[0]
    ok, msg = auth.check_password("dev1", PW)             # correct password, still locked
    assert not ok and "locked" in msg


def test_otp_deleted_after_three_wrong_tries():
    auth = AuthService()
    auth.register("dev1", PW, "Developer")
    otp = auth.generate_otp("dev1")
    for _ in range(config.MAX_OTP_ATTEMPTS):
        auth.verify_otp("dev1", "000000" if otp != "000000" else "111111")
    assert not auth.verify_otp("dev1", otp)[0]


def test_agent_token_scope_revocation_and_type():
    auth = AuthService()
    token = auth.issue_agent_token("agent-1", ["read_file"], "dev1")
    claims, _ = auth.decode(token, "agent")
    assert claims["scope"] == ["read_file"]
    assert auth.decode(token, "user")[0] is None          # agent token is not a user session
    auth.revoke(token, "admin1")
    assert auth.decode(token, "agent") == (None, "token revoked")


# ---------------------------------------------------------------- Lab 3
def test_rbac_inheritance_and_unknown_role():
    assert has_permission("Admin", "VIEW_AUDIT")          # inherited from Analyst
    assert has_permission("Developer", "APPROVE_PR")
    assert not has_permission("Analyst", "APPROVE_PR")
    assert role_permissions("Agent") == set()             # the agent has no human permissions


def test_audit_chain_detects_edited_entry():
    audit = AuditLogger()
    for i in range(3):
        audit.log("agent", "TOOL_CALL", f"t{i}", "ALLOW")
    assert audit.verify_chain() == (True, None)
    lines = config.AUDIT_FILE.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["result"] = "DENY"                              # attacker rewrites history
    lines[1] = json.dumps(entry)
    config.AUDIT_FILE.write_text("\n".join(lines) + "\n")
    assert audit.verify_chain() == (False, 1)


# ---------------------------------------------------------------- Lab 4
@pytest.mark.parametrize("bad", ["../secret.txt", "%2e%2e%2fsecret.txt", "%252e%252e/x",
                                 "/etc/passwd", "C:\\Windows\\win.ini", "app/\x00.py"])
def test_path_validation_blocks_escape(bad):
    with pytest.raises(validators.ValidationError):
        validators.validate_repo_path(bad, config.WORKSPACE_REPO)


def test_protected_paths_and_egress():
    assert validators.is_protected("tests/security/test_sqli_poc.py")
    assert validators.is_protected("AGENTS.md")
    assert validators.is_protected(".git/config")
    assert not validators.is_protected("app/login.py")
    assert validators.validate_url("https://pypi.org/simple/") == "pypi.org"
    for url in ("http://pypi.org/", "https://attacker.example/x", "https://pypi.org.evil.io/"):
        with pytest.raises(validators.ValidationError):
            validators.validate_url(url)
    assert validators.escape_untrusted("<script>") == "&lt;script&gt;"


# ---------------------------------------------------------------- Lab 5
def test_replay_guard():
    guard = ReplayGuard(load_request_key())
    req = guard.build_request("read_file", {"path": "app/login.py"}, "tok")
    assert guard.check_request(req)[0]
    assert guard.check_request(req) == (False, "duplicate nonce (replay attack)")
    changed = guard.build_request("read_file", {"path": "app/login.py"}, "tok")
    changed["args"] = {"path": "AGENTS.md"}
    assert not guard.check_request(changed)[0]
    old = guard.build_request("read_file", {}, "tok", timestamp=time.time() - 3600)
    assert guard.check_request(old) == (False, "request expired")


# ---------------------------------------------------------------- Lab 6
def test_aes_gcm_and_rsa_signature():
    token = crypto.encrypt_text("reviewer note")
    assert crypto.decrypt_text(token) == "reviewer note"
    sig = crypto.sign("dev1", "approve:abc123")
    assert crypto.verify("dev1", "approve:abc123", sig)
    assert not crypto.verify("dev1", "approve:abc124", sig)   # changed digest
    assert not crypto.verify("nobody", "approve:abc123", sig) # unknown signer
