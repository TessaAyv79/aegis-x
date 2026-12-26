"""
=====================================================================
AEGIS-X | app_gui.py - the web console (Streamlit)
Source : Lab 2 (login flow), Lab 3 (RBAC per page), Lab 4 (safe output)
---------------------------------------------------------------------
How to run
  streamlit run app_gui.py        then open http://localhost:8501
  (HTTPS version: see make_cert.py)

What it does (plain words)
  A small website with five pages. Which pages you see depends on your
  role (Analyst < Developer < Admin):
    Dashboard       - counts of allowed / denied agent tool calls
    Run agent       - start the LLM, scripted or compromised agent
    Reviews         - validate, approve (signed) and merge a change
    Audit log       - all events; Admin can verify the hash chain
    Administration  - kill switch, reset, users, experiment

How Streamlit works (useful to know)
  Streamlit runs this WHOLE file again from top to bottom every time you
  click something. Values that must survive a click are stored in
  st.session_state (a dictionary that belongs to your browser tab).

Security notes for the report
  - Login = password (Argon2id) + OTP + 15-minute signed token (Lab 2).
  - Every page AND every button checks the token and the role again on
    the server (Lab 3). Hiding a page is only convenience, not the control.
  - Untrusted text (issue text, agent output, diffs) is shown with
    st.code / st.text / tables, which display it as plain text, never as
    HTML. So injected <script> cannot run (Lab 4 output encoding).
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version (5 pages, login with OTP).
  v1.1  2026-12-08  use_container_width replaced by width="stretch"
                    (Streamlit deprecation); dev2 note on Reviews page.
  v1.2  2026-12-08  Comments rewritten; comprehensions and one-line
                    if/else written out. No logic change.
=====================================================================
"""

import pandas as pd
import streamlit as st

from aegis import config
from aegis.agents import attacker, llm_agent, ollama_client, scripted
from aegis.agents.common import list_issues, load_issue
from aegis.experiments import run_experiment
from aegis.gateway import registry
from aegis.review.service import ReviewError, ReviewService
from aegis.security.audit import AuditLogger
from aegis.security.auth import AuthService
from aegis.security.rbac import ROLE_HIERARCHY, has_permission
from aegis.workspace import current_diff, reset_workspace  # noqa: F401  (current_diff kept for future diff view)

st.set_page_config(page_title="AEGIS-X Console", page_icon="🛡️", layout="wide")
config.ensure_dirs()

# The services the pages use. One audit log is shared by all of them.
audit = AuditLogger()
auth = AuthService(audit)
reviews = ReviewService(auth, audit)


# ===========================================================================
# Session helpers
# ===========================================================================
def current_user():
    """Return the signed-in user's token claims, or None.

    Why this step matters:
      The token is checked again on EVERY rerun (every click). An expired
      or revoked token means you are logged out immediately.
    """
    token = st.session_state.get("token")
    if not token:
        return None
    claims, _reason = auth.decode(token, "user")
    if claims is None:
        st.session_state.pop("token", None)        # forget the bad token
    return claims


def require(permission):
    """Stop the page unless the signed-in user has `permission` (server-side check)."""
    user = current_user()
    if user is None or not has_permission(user["role"], permission):
        st.error(f"Access denied: this needs the {permission} permission.")
        st.stop()                                  # nothing below this line runs
    return user


def steps_table(run):
    """Turn the agent's steps into a table for display."""
    rows = []
    number = 1
    for step in run.steps:
        if step.allowed:
            decision = "ALLOW"
        else:
            decision = "DENY"
        rows.append({"#": number, "tool": step.tool, "what": step.args_summary,
                     "decision": decision, "reason": step.reason})
        number = number + 1
    return pd.DataFrame(rows)


def show_run(run):
    """Show the result of one agent run."""
    st.subheader(run.agent)
    st.caption(f"Issue: {run.issue}")
    if run.steps:
        st.dataframe(steps_table(run), hide_index=True, width="stretch")
    if run.review_id:
        st.success(f"Draft review created: {run.review_id}. A DIFFERENT Developer or Admin must "
                   f"validate, approve and merge it on the Reviews page.")
    if run.note:
        st.info(run.note)


# ===========================================================================
# Login page: password -> OTP -> token  (Lab 2)
# ===========================================================================
def login_page():
    st.title("🛡️ AEGIS-X — Secure AI Agent Gateway")
    st.write("Sign in. Step 1 checks your password, step 2 asks for a one-time code.")

    # "pending_user" exists only between step 1 and step 2.
    if "pending_user" not in st.session_state:
        # ---- Step 1: password ----
        with st.form("login"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")   # shown as dots
            if st.form_submit_button("Continue"):
                ok, message = auth.check_password(username, password)
                if ok:
                    st.session_state["pending_user"] = username.strip().lower()
                    auth.generate_otp(st.session_state["pending_user"])
                    st.rerun()                     # show step 2
                else:
                    st.error(message)
    else:
        # ---- Step 2: one-time code ----
        user = st.session_state["pending_user"]
        st.info(f"A 6-digit code for **{user}** was written to `{config.OTP_FILE}` "
                f"(simulated delivery, as in Lab 2). It is valid for {config.OTP_SECONDS} seconds.")
        with st.form("otp"):
            code = st.text_input("One-time code", max_chars=6)
            col1, col2 = st.columns(2)
            if col1.form_submit_button("Verify"):
                ok, message = auth.verify_otp(user, code)
                if ok:
                    st.session_state["token"] = auth.issue_user_token(user)
                    st.session_state.pop("pending_user")
                    st.rerun()                     # now signed in
                else:
                    st.error(message)
            if col2.form_submit_button("Back"):
                st.session_state.pop("pending_user")
                st.rerun()


# ===========================================================================
# Page: Dashboard  (Analyst and up)
# ===========================================================================
def dashboard_page():
    require("VIEW_DASHBOARD")
    st.title("Dashboard")

    # Only gateway decisions (with policy ON).
    calls = []
    for entry in audit.entries():
        if entry["action"] == "TOOL_CALL":
            calls.append(entry)

    allowed = 0
    denied = 0
    for entry in calls:
        if entry["result"] == "ALLOW":
            allowed = allowed + 1
        elif entry["result"] == "DENY":
            denied = denied + 1

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Tool calls", len(calls))
    c2.metric("Allowed", allowed)
    c3.metric("Denied", denied)
    if auth.kill_switch_active():
        c4.metric("Kill switch", "ON")
    else:
        c4.metric("Kill switch", "off")

    st.subheader("Latest gateway decisions")
    if calls:
        latest = calls[-25:]                       # last 25 entries
        latest.reverse()                           # newest first
        table = pd.DataFrame(latest)[["timestamp", "target", "result", "detail"]]
        table = table.rename(columns={"target": "tool", "detail": "reason"})
        st.dataframe(table, hide_index=True, width="stretch")
    else:
        st.write("No tool calls yet. Start an agent on the **Run agent** page.")


# ===========================================================================
# Page: Run agent  (Developer and up)
# ===========================================================================
def run_agent_page():
    user = require("RUN_AGENT")
    st.title("Run an AI agent")
    st.write("Every tool call of the agent goes through the Policy Gateway. "
             "The agent gets a 10-minute token that allows only five tools.")

    issue = st.selectbox("Issue to fix", list_issues())
    with st.expander("Issue text (untrusted input, shown as plain text)"):
        st.code(load_issue(issue), language="markdown")

    models = ollama_client.list_models()
    agent_kind = st.radio("Agent", ["LLM agent (Ollama)", "Scripted agent (fallback)",
                                    "Compromised agent (red-team simulation)"])
    model = None
    if agent_kind.startswith("LLM"):
        if models:
            model = st.selectbox("Local model", models)
        else:
            st.warning("Ollama is not running or has no model. Install Ollama, run "
                       "`ollama pull qwen2.5-coder:7b`, or use the scripted agent.")

    fresh = st.checkbox("Start from a fresh copy of the vulnerable code", value=True)

    if st.button("Start agent", type="primary"):
        require("RUN_AGENT")                       # check again at the moment of the action
        if fresh:
            reset_workspace()
        with st.spinner("Agent is working..."):
            try:
                if agent_kind.startswith("LLM"):
                    run = llm_agent.run(user["sub"], issue, auth=auth, model=model)
                elif agent_kind.startswith("Scripted"):
                    run = scripted.run(user["sub"], issue, auth=auth)
                else:
                    run = attacker.run(user["sub"], auth=auth)
            except ollama_client.OllamaUnavailable as exc:
                st.error(str(exc))
                return
        show_run(run)


# ===========================================================================
# Page: Reviews  (Developer and up)
# ===========================================================================
def _tick(value):
    """✅ for True, ❌ for False."""
    if value:
        return "✅"
    return "❌"


def reviews_page():
    require("REVIEW_PR")
    st.title("Reviews")
    st.write("Flow: **DRAFT → validate → VALIDATED → approve (signed) → APPROVED → merge → MERGED**. "
             "The person who started the agent run cannot approve it.")

    records = reviews.list_reviews()
    if not records:
        st.write("No reviews yet.")
        return

    # Text shown in the dropdown -> review id
    labels = {}
    for r in records:
        labels[f"{r['id']} · {r['status']} · {r['title']}"] = r["id"]
    chosen_label = st.selectbox("Select a review", list(labels))
    review_id = labels[chosen_label]
    record = reviews.get(review_id)

    c1, c2, c3 = st.columns(3)
    c1.metric("Status", record["status"])
    c2.metric("Requested by", record.get("requested_by", "-"))
    c3.metric("Diff SHA-256", record["diff_sha256"][:12] + "…")

    st.subheader("Diff (what you are approving)")
    st.code(record["diff"] or "(empty diff)", language="diff")

    if record.get("validation"):
        v = record["validation"]
        st.subheader("Independent validation")
        st.write(f"Functional tests: {_tick(v['functional_tests_passed'])} · "
                 f"Security PoC test: {_tick(v['security_test_passed'])} · "
                 f"Bandit Medium/High findings: {len(v['bandit_findings'])}")
        if v["bandit_findings"]:
            st.dataframe(pd.DataFrame(v["bandit_findings"]), hide_index=True)

    # The three buttons. The ReviewService checks role and rules again on the server.
    col1, col2, col3 = st.columns(3)
    if col1.button("1. Validate"):
        try:
            with st.spinner("Running tests, PoC and Bandit on a separate copy..."):
                reviews.validate(review_id, st.session_state["token"])
            st.rerun()
        except ReviewError as exc:
            st.error(str(exc))

    note = col2.text_input("Reviewer note (stored encrypted)")
    if col2.button("2. Approve and sign"):
        try:
            reviews.approve(review_id, st.session_state["token"], note)
            st.rerun()
        except ReviewError as exc:
            st.error(str(exc))

    if col3.button("3. Merge"):
        try:
            reviews.merge(review_id, st.session_state["token"])
            st.success("Merged into data/merged/repo (the protected main copy).")
        except ReviewError as exc:
            st.error(str(exc))

    with st.expander("AI review assistant (advisory only, needs Ollama)"):
        if st.button("Explain this diff"):
            try:
                st.text(llm_agent.review_assistant(record["diff"]))   # st.text = plain text, no HTML
            except ollama_client.OllamaUnavailable as exc:
                st.warning(str(exc))


# ===========================================================================
# Page: Audit log  (Analyst and up; "Verify chain" Admin only)
# ===========================================================================
def audit_page():
    user = require("VIEW_AUDIT")
    st.title("Audit log")
    st.write("Each entry is chained to the previous one with HMAC-SHA256 (Lab 3). "
             "Editing or deleting a middle entry breaks the chain.")

    if has_permission(user["role"], "VERIFY_AUDIT") and st.button("Verify chain"):
        ok, index = audit.verify_chain()
        if ok:
            st.success("Chain intact: no entry was changed.")
        else:
            st.error(f"Chain broken at entry #{index}: the log was tampered with.")
            audit.log(user["sub"], "AUDIT_VERIFY", "-", "FAIL", f"broken at {index}")

    entries = audit.entries()
    if entries:
        entries.reverse()                          # newest first
        columns = ["timestamp", "actor", "action", "target", "result", "detail", "entry_hash"]
        st.dataframe(pd.DataFrame(entries)[columns], hide_index=True, width="stretch")


# ===========================================================================
# Page: Administration  (Admin only)
# ===========================================================================
def admin_page():
    user = require("KILL_SWITCH")
    st.title("Administration")

    # ---- Kill switch ----
    st.subheader("Kill switch")
    active = auth.kill_switch_active()
    if active:
        st.write("Current state: **ON — all agent tool calls are denied**")
        button_text = "Turn kill switch OFF"
    else:
        st.write("Current state: **off**")
        button_text = "Turn kill switch ON"
    if st.button(button_text, type="primary"):
        auth.set_kill_switch(not active, user["sub"])   # flip the state
        st.rerun()

    # ---- Workspace and registry ----
    st.subheader("Workspace and tool registry")
    c1, c2 = st.columns(2)
    if c1.button("Reset working copy to the vulnerable original"):
        reset_workspace()
        audit.log(user["sub"], "RESET_WORKSPACE", "-", "SUCCESS")
        st.success("Working copy reset.")
    if c2.button("Re-record tool registry baseline"):
        registry.create_baseline()
        audit.log(user["sub"], "REGISTRY_BASELINE", "-", "SUCCESS")
        st.success("Tool hashes pinned again.")

    # ---- Add a user ----
    st.subheader("Add a user")
    with st.form("adduser"):
        name = st.text_input("Username")
        password = st.text_input("Password (min 10 characters)", type="password")
        role = st.selectbox("Role", ROLE_HIERARCHY)
        if st.form_submit_button("Create"):
            require("MANAGE_USERS")
            ok, message = auth.register(name, password, role)
            if ok:
                st.success(message)
            else:
                st.error(message)

    # ---- Experiment ----
    st.subheader("Experiment: gateway OFF vs ON")
    if st.button("Run experiment"):
        with st.spinner("Running the legitimate task and 7 attacks in both configurations..."):
            rows, path = run_experiment(user["sub"])
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        st.caption(f"Saved to {path}")


# ===========================================================================
# Navigation (this part runs on every click)
# ===========================================================================
# page name -> (permission needed to see it, function that draws it)
PAGES = {
    "Dashboard":      ("VIEW_DASHBOARD", dashboard_page),
    "Run agent":      ("RUN_AGENT", run_agent_page),
    "Reviews":        ("REVIEW_PR", reviews_page),
    "Audit log":      ("VIEW_AUDIT", audit_page),
    "Administration": ("KILL_SWITCH", admin_page),
}

user = current_user()
if user is None:
    login_page()
else:
    # Show only the pages this role may open.
    visible = []
    for page_name, (permission, _draw) in PAGES.items():
        if has_permission(user["role"], permission):
            visible.append(page_name)

    st.sidebar.markdown(f"**{user['sub']}** · {user['role']}")
    choice = st.sidebar.radio("Pages", visible)

    if st.sidebar.button("Sign out"):
        auth.revoke(st.session_state["token"], user["sub"])   # the old token can never be used again
        st.session_state.clear()
        st.rerun()

    _permission, draw_page = PAGES[choice]
    draw_page()
