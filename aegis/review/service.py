"""
=====================================================================
AEGIS-X | review/service.py - review, approval and merge
Source : Lab 3 (RBAC), Lab 5 (SHA-256 digest), Lab 6 (RSA-PSS signature,
         AES-GCM), Assignment 5 (Bandit as the security gate)
---------------------------------------------------------------------
What this file does (plain words)
  The agent can only create a DRAFT review. Getting code into the main
  copy takes three more steps, and the agent can do NONE of them:

    DRAFT --validate--> VALIDATED --approve--> APPROVED --merge--> MERGED

    validate : validate.py runs tests + PoC + Bandit          (REVIEW_PR)
    approve  : a human signs the SHA-256 of the exact diff     (APPROVE_PR)
    merge    : signature valid? not expired? diff unchanged?   (APPROVE_PR)

  "Bound approval" (literature review, section 4.6): the signature covers
  the fingerprint of the EXACT diff. If one character of the code changes
  after approval, the fingerprint changes and the merge is refused.

  Separation of duties: the person who STARTED the agent run cannot
  approve its result. A second person must look at it.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version (validate, approve, merge, notes).
  v1.1  2026-12-08  Separation of duties: requested_by cannot approve.
  v1.2  2026-12-08  Comments rewritten; lambda, comprehension and the
                    checks list written as plain if-statements in the
                    same order. No logic change.
  v1.3  2026-12-10  Merge uses the Windows-safe remove_tree/copy_tree
                    from workspace.py (same WinError 183 fix).
=====================================================================
"""

import json
from datetime import datetime, timedelta, timezone

from aegis import config
from aegis.runner.validate import validate_repository
from aegis.security import crypto
from aegis.security.audit import AuditLogger
from aegis.security.auth import AuthService
from aegis.security.integrity import sha256_text
from aegis.security.rbac import has_permission
from aegis.workspace import copy_tree, current_diff, remove_tree

APPROVAL_VALID_MINUTES = 30                         # an approval older than this cannot be merged
MERGED_REPO = config.DATA_DIR / "merged" / "repo"   # stands in for the protected "main" branch


class ReviewError(Exception):
    """Raised when a review action is not allowed. The message is shown to the user."""


def _now():
    return datetime.now(timezone.utc)


def _review_date(record):
    """Sort key for list_reviews: the creation time of a review."""
    return record["created_at"]


class ReviewService:
    """All review actions. Every action first checks the HUMAN token + permission."""

    def __init__(self, auth=None, audit=None):
        if audit is None:
            audit = AuditLogger()
        self.audit = audit
        if auth is None:
            auth = AuthService(self.audit)
        self.auth = auth

    # ================================================================ storage
    def _path(self, review_id):
        """File path of a review.

        Why this step matters:
          Review ids are short hex strings. isalnum() rejects anything with
          "/", "." or "\\", so "../../users" cannot be used to open other files.
        """
        if not review_id.isalnum():
            raise ReviewError("invalid review id")
        return config.REVIEWS_DIR / f"{review_id}.json"

    def get(self, review_id):
        path = self._path(review_id)
        if not path.exists():
            raise ReviewError("review not found")
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def _save(self, record):
        with open(self._path(record["id"]), "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)

    def list_reviews(self):
        """All reviews, newest first."""
        config.ensure_dirs()
        records = []
        for path in sorted(config.REVIEWS_DIR.glob("*.json")):
            with open(path, encoding="utf-8") as f:
                records.append(json.load(f))
        records.sort(key=_review_date, reverse=True)
        return records

    # ================================================================ helpers
    def _user(self, user_token, permission):
        """Check the HUMAN session token and the permission. Returns the token claims.

        Why this step matters:
          This runs on the server side for every action. Even if someone
          calls this code without the GUI, a role without the permission
          is refused (and the refusal is logged).
        """
        claims, why = self.auth.decode(user_token, "user")    # "user" = agent tokens are rejected
        if claims is None:
            raise ReviewError(f"not signed in: {why}")
        if not has_permission(claims["role"], permission):
            self.audit.log(claims["sub"], permission, "-", "DENIED", f"role {claims['role']}")
            raise ReviewError(f"role {claims['role']} may not do {permission}")
        return claims

    @staticmethod
    def _approval_message(record, approver):
        """The exact text that is signed, e.g. "APPROVE|3fa9c1d2|<sha256>|dev2"."""
        return f"APPROVE|{record['id']}|{record['diff_sha256']}|{approver}"

    def _diff_unchanged(self, record):
        """True if the code is still exactly what the review recorded."""
        return sha256_text(current_diff()) == record["diff_sha256"]

    # ================================================================ 1. validate
    def validate(self, review_id, user_token):
        """Run the independent checks and set status VALIDATED or VALIDATION_FAILED."""
        claims = self._user(user_token, "REVIEW_PR")
        record = self.get(review_id)
        if not self._diff_unchanged(record):
            raise ReviewError("the code changed after this review was created; create a new review")

        report = validate_repository()

        # Save only the summary fields in the review (the long outputs stay in `report`).
        record["validation"] = {
            "passed": report["passed"],
            "functional_tests_passed": report["functional_tests_passed"],
            "security_test_passed": report["security_test_passed"],
            "bandit_findings": report["bandit_findings"],
            "at": _now().isoformat(timespec="seconds"),
        }
        if report["passed"]:
            record["status"] = "VALIDATED"
            result_text = "PASS"
        else:
            record["status"] = "VALIDATION_FAILED"
            result_text = "FAIL"
        self._save(record)

        detail = (f"functional={report['functional_tests_passed']} "
                  f"security={report['security_test_passed']} "
                  f"bandit={len(report['bandit_findings'])}")
        self.audit.log(claims["sub"], "VALIDATE", review_id, result_text, detail)
        return record, report

    # ================================================================ 2. approve
    def approve(self, review_id, user_token, note=""):
        """A human signs the diff fingerprint. Optional note is stored encrypted."""
        claims = self._user(user_token, "APPROVE_PR")
        record = self.get(review_id)

        if record["status"] != "VALIDATED":
            raise ReviewError(f"cannot approve a review in status {record['status']} (validate first)")

        # Separation of duties: the person who started the agent run cannot approve its output.
        if claims["sub"] == record.get("requested_by"):
            self.audit.log(claims["sub"], "APPROVE", review_id, "DENIED", "self-approval")
            raise ReviewError("you started this agent run; another Developer or Admin must approve it")

        if not self._diff_unchanged(record):
            raise ReviewError("the code changed after validation; validate again")

        signature = crypto.sign(claims["sub"], self._approval_message(record, claims["sub"]))

        if note:
            encrypted_note = crypto.encrypt_text(note)    # reviewer note at rest: AES-256-GCM
        else:
            encrypted_note = ""
        expires = _now() + timedelta(minutes=APPROVAL_VALID_MINUTES)

        record["approval"] = {
            "by": claims["sub"],
            "role": claims["role"],
            "signature": signature,
            "at": _now().isoformat(timespec="seconds"),
            "expires_at": expires.isoformat(timespec="seconds"),
            "note_encrypted": encrypted_note,
        }
        record["status"] = "APPROVED"
        self._save(record)
        self.audit.log(claims["sub"], "APPROVE", review_id, "SUCCESS",
                       f"digest={record['diff_sha256'][:16]}")
        return record

    # ================================================================ 3. merge
    def _merge_problem(self, record):
        """Return the first reason the merge must be refused, or None if all is fine.
        The checks run in this order:"""
        if record["status"] != "APPROVED":
            return f"status is {record['status']}, not APPROVED"

        approval = record.get("approval")
        if approval is None:
            return "no approval"

        # (a) Signature valid? Proves the named approver really approved THIS digest.
        message = self._approval_message(record, approval["by"])
        if not crypto.verify(approval["by"], message, approval["signature"]):
            return "approval signature is invalid"

        # (b) Not too old?
        if _now() >= datetime.fromisoformat(approval["expires_at"]):
            return "approval expired"

        # (c) Code still exactly as approved?
        if not self._diff_unchanged(record):
            return "code changed after approval (digest mismatch)"
        return None

    def merge(self, review_id, user_token):
        """Copy the approved code into the "main" copy, after all checks pass."""
        claims = self._user(user_token, "APPROVE_PR")
        record = self.get(review_id)

        problem = self._merge_problem(record)
        if problem is not None:
            self.audit.log(claims["sub"], "MERGE", review_id, "DENIED", problem)
            raise ReviewError(f"merge refused: {problem}")

        remove_tree(MERGED_REPO)                         # Windows-safe delete (see workspace.py)
        copy_tree(config.WORKSPACE_REPO, MERGED_REPO)

        record["status"] = "MERGED"
        record["merged"] = {"by": claims["sub"], "at": _now().isoformat(timespec="seconds")}
        self._save(record)
        self.audit.log(claims["sub"], "MERGE", review_id, "SUCCESS",
                       f"digest={record['diff_sha256'][:16]}")
        return record

    # ================================================================ notes
    def read_note(self, review_id, user_token):
        """Decrypt and return the reviewer's note (needs REVIEW_PR)."""
        self._user(user_token, "REVIEW_PR")
        approval = self.get(review_id).get("approval") or {}
        encrypted = approval.get("note_encrypted")
        if not encrypted:
            return ""
        return crypto.decrypt_text(encrypted)
