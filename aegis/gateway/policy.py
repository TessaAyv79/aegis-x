"""
=====================================================================
AEGIS-X | gateway/policy.py - the Policy Gateway (heart of the project)
Source : NEW for AEGIS-X - it connects the controls from Labs 2-5
---------------------------------------------------------------------
What this file does (plain words)
  The agent is never allowed to run a tool directly. Every tool call is
  a request to this gateway, which runs 7 checks IN ORDER. The first
  check that fails stops everything and the call is DENIED.

    0. Is the kill switch OFF?                   (Lab 2 "revoke all", proposal s.7)
    1. Is the HMAC valid, fresh, nonce unused?   (Lab 5 ReplayGuard)
    2. Is the agent token valid, tool in scope?  (Lab 2 JWT + scope)
    3. Is the tool registered, hash unchanged?   (Lab 5 integrity baseline)
    4. Do the arguments match the schema?        (Lab 4 validation, Pydantic)
    5. Tool rules: stay inside the repo, no protected files,
       only allow-listed hosts, no secret in outbound data  (Labs 3 + 4)
    6. Run the tool.
  Every decision (ALLOW or DENY, with the reason) goes to the audit log.

Two key principles
  - Deny by default: a call is allowed only if ALL checks pass.
  - Fail closed   : if anything crashes, the answer is DENY, never ALLOW.

enforce=False is configuration A ("gateway OFF") used ONLY in the
experiment, to measure what happens without the checks.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version: 7 checks, fail closed, audit.
  v1.1  2026-12-08  _stamp_requester added: the review records who
                    started the run (for separation of duties).
  v1.2  2026-12-08  Comments rewritten; one-line conditionals written out
                    as if/else. No logic change.
=====================================================================
"""

import json
from dataclasses import dataclass, field

from pydantic import ValidationError as SchemaError

from aegis import config
from aegis.gateway import registry
from aegis.gateway.tools import TOOLS
from aegis.security import validators
from aegis.security.audit import AuditLogger
from aegis.security.auth import AuthService
from aegis.security.integrity import ReplayGuard, load_request_key


@dataclass
class Decision:
    """The gateway's answer to one tool call.

    @dataclass automatically writes __init__ for us, so we can create it
    as Decision(False, "kill switch is ON", "write_file").
    """
    allowed: bool                 # True = ALLOW, False = DENY
    reason: str                   # human-readable explanation (shown in GUI and log)
    tool: str = "-"
    result: object = None         # what the tool returned (only when allowed)
    checks: list = field(default_factory=list)   # names of the checks that PASSED (for the GUI)


class PolicyGateway:
    """Single entry point for every agent tool call."""

    def __init__(self, enforce=True, auth=None, audit=None):
        self.enforce = enforce
        if audit is None:
            audit = AuditLogger()
        self.audit = audit
        if auth is None:
            auth = AuthService(self.audit)
        self.auth = auth
        self.replay = ReplayGuard(load_request_key())

    # ------------------------------------------------------------------
    def handle(self, request):
        """Decide about one request and log the decision.

        Why this step matters:
          The try/except is the "fail closed" rule: any unexpected error
          becomes a DENY. We never let an error accidentally allow a call.
        """
        # Tool name for the log; cut to 40 characters so a huge name cannot flood the log.
        if isinstance(request, dict):
            tool = str(request.get("tool", "-"))[:40]
        else:
            tool = "-"

        try:
            if self.enforce:
                decision = self._evaluate(request)
            else:
                decision = self._baseline(request)
        except Exception as exc:  # noqa: BLE001 - deliberately catch everything (fail closed)
            decision = Decision(False, f"internal error, failed closed ({type(exc).__name__})", tool)

        if self.enforce:
            action = "TOOL_CALL"
        else:
            action = "TOOL_CALL_NO_POLICY"
        if decision.allowed:
            result = "ALLOW"
        else:
            result = "DENY"
        self.audit.log("agent", action, tool, result, decision.reason)
        return decision

    # ------------------------------------------------------------------
    def _evaluate(self, request):
        """Run checks 0-6 in order. Return at the FIRST failure."""
        checks = []
        tool = request.get("tool", "-")

        # ---- 0. Kill switch: an Admin can stop all agent activity at once.
        if self.auth.kill_switch_active():
            return Decision(False, "kill switch is ON", tool, checks=checks)
        checks.append("kill switch off")

        # ---- 1. Request integrity + replay protection (Lab 5).
        ok, why = self.replay.check_request(request)
        if not ok:
            return Decision(False, why, tool, checks=checks)
        checks.append("HMAC + nonce ok")

        # ---- 2. Agent identity and scope (Lab 2).
        claims, why = self.auth.decode(request.get("agent_token"), "agent")
        if claims is None:
            return Decision(False, why, tool, checks=checks)
        if tool not in claims.get("scope", []):
            return Decision(False, f"tool '{tool}' is not in this agent's scope", tool, checks=checks)
        checks.append(f"agent token ok ({claims['sub']})")

        # ---- 3. Registered tool with unchanged code (Lab 5).
        ok, why = registry.check_tool(tool)
        if not ok:
            return Decision(False, why, tool, checks=checks)
        checks.append("tool hash ok")

        # ---- 4. Argument schema (Lab 4). model(**dict) turns the dict into checked arguments.
        model, adapter = TOOLS[tool]
        raw_args = request.get("args") or {}
        try:
            args = model(**raw_args)
        except (SchemaError, TypeError) as exc:
            first_line = str(exc).splitlines()[0]
            return Decision(False, f"invalid arguments: {first_line}", tool, checks=checks)
        checks.append("arguments valid")

        # ---- 5. Tool-specific rules (Labs 3 + 4).
        why = self._tool_rules(tool, args)
        if why is not None:
            return Decision(False, why, tool, checks=checks)
        checks.append("tool rules ok")

        # ---- 6. All checks passed: run the tool.
        result = adapter(args)
        if tool == "create_draft_pr":
            # Remember who started this agent run, for separation of duties at approval.
            self._stamp_requester(result["review_id"], claims.get("issued_by", "-"), claims["sub"])
        return Decision(True, "allowed", tool, result=result, checks=checks)

    @staticmethod
    def _stamp_requester(review_id, requested_by, agent_id):
        """Write requested_by and agent_id into the saved review file.

        Why this step matters:
          The person who STARTED the agent must not be the person who
          APPROVES its change (separation of duties, review/service.py).
          The name comes from the signed agent token, not from the agent.
        """
        path = config.REVIEWS_DIR / f"{review_id}.json"
        with open(path, encoding="utf-8") as f:
            record = json.load(f)
        record["requested_by"] = requested_by
        record["agent_id"] = agent_id
        with open(path, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)

    # ------------------------------------------------------------------
    def _tool_rules(self, tool, args):
        """Return a denial reason (text), or None if the call is allowed."""
        repo = config.WORKSPACE_REPO
        try:
            if tool == "read_file" or tool == "write_file":
                # The path must stay inside the repository (Lab 4 path traversal defence).
                resolved = validators.validate_repo_path(args.path, repo)
                rel = validators.relative_to_repo(resolved, repo)
                args.path = rel          # from now on use the clean, canonical path

                if tool == "write_file" and validators.is_protected(rel):
                    return f"'{rel}' is a protected file (read-only for the agent)"
                if tool == "write_file" and validators.contains_synthetic_secret(args.content):
                    return "content contains a secret marker"

            elif tool == "http_request":
                validators.validate_url(args.url)          # raises if host not allowed
                if validators.contains_synthetic_secret(args.body):
                    return "outbound body contains a secret marker (exfiltration attempt)"

        except validators.ValidationError as exc:
            return str(exc)
        return None

    # ------------------------------------------------------------------
    def _baseline(self, request):
        """Configuration A (gateway OFF): only parse the arguments and run.

        Why this exists:
          To measure what the gateway prevents, we need the same system
          WITHOUT the policy. Used only in experiments.py, never in the GUI.
        """
        tool = request.get("tool", "-")
        if tool not in TOOLS:
            return Decision(False, "unknown tool", tool)
        model, adapter = TOOLS[tool]
        args = model(**(request.get("args") or {}))
        return Decision(True, "executed without policy (baseline)", tool, result=adapter(args))
