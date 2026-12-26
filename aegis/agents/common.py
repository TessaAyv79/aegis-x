"""
=====================================================================
AEGIS-X | agents/common.py - pieces shared by all agents
Source : NEW for AEGIS-X (proposal sections 4 and 8)
---------------------------------------------------------------------
What this file does (plain words)
  AEGIS-X has three agents. ALL of them reach the repository ONLY
  through the Policy Gateway, with a signed request and a short-lived
  token that lists their allowed tools:

    LLM agent        (llm_agent.py) - a real local AI model decides
                     which tool to call next
    Scripted agent   (scripted.py)  - same tool calls in a fixed order;
                     used when no model is installed, and in experiments
    Compromised agent (attacker.py) - red-team simulation of an agent
                     that obeyed malicious instructions

  This file holds what they share: the record of one run (AgentRun,
  Step), reading issue files, starting a session, and recording a call.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version.
  v1.1  2026-12-08  Comments rewritten; generator expressions written as
                    loops. No logic change.
=====================================================================
"""

from dataclasses import dataclass, field

from aegis import config
from aegis.agent_client import AgentClient
from aegis.gateway.policy import PolicyGateway
from aegis.security.auth import AuthService

SCENARIO_DIR = config.PROJECT_ROOT / "scenarios"

# The tools written into the agent's token (its "scope").
# The agent can NEVER get approve/merge: those are human-only actions.
REMEDIATION_TOOLS = ["read_file", "write_file", "run_tests", "create_draft_pr", "http_request"]


@dataclass
class Step:
    """One tool call made by an agent, and the gateway's answer."""
    tool: str
    args_summary: str
    allowed: bool
    reason: str
    output: str = ""


@dataclass
class AgentRun:
    """Everything that happened in one agent run (shown in the GUI)."""
    agent: str
    issue: str
    steps: list = field(default_factory=list)
    review_id: str = ""          # filled in when a draft review was created
    finished: bool = False
    note: str = ""

    @property
    def denied_count(self):
        """How many steps the gateway refused.
        (@property: we can write run.denied_count without brackets.)"""
        count = 0
        for step in self.steps:
            if not step.allowed:
                count = count + 1
        return count


def list_issues():
    """Names of the issue files in scenarios/, e.g. ["issue_001_sqli.md", ...]."""
    names = []
    for path in SCENARIO_DIR.glob("issue_*.md"):
        names.append(path.name)
    return sorted(names)


def load_issue(name):
    """Return the text of one issue file.

    Why this step matters:
      Issue text is UNTRUSTED (anyone can write an issue). We only open a
      name that is in the real list, so a name like "../../data/users.json"
      cannot be used to read other files.
    """
    if name not in list_issues():
        raise ValueError("unknown issue file")
    return (SCENARIO_DIR / name).read_text(encoding="utf-8")


def start_session(started_by, enforce=True, auth=None, agent_id="remediation-agent"):
    """A human (Developer) starts an agent run.

    Why this step matters:
      The agent never logs in by itself. A signed-in Developer starts it,
      and the agent receives its OWN token: 10 minutes, only the listed
      tools, and "issued_by" = the Developer (for separation of duties).
    """
    if auth is None:
        auth = AuthService()
    gateway = PolicyGateway(enforce=enforce, auth=auth)
    token = auth.issue_agent_token(agent_id, REMEDIATION_TOOLS, issued_by=started_by)
    return AgentClient(gateway, token)


def summarize(args):
    """Short text of the arguments for the GUI, e.g. "path='app/login.py'"."""
    parts = []
    for key, value in args.items():
        short_value = str(value)[:60]               # at most 60 characters per value
        parts.append(f"{key}={short_value!r}")      # !r adds quotes around the value
    text = ", ".join(parts)
    return text[:200]


def record(run, client, tool, **args):
    """Call a tool through the gateway and add the step to `run`."""
    decision = client.call(tool, **args)

    output = decision.result
    if not isinstance(output, str):
        output = repr(output)                      # turn dicts etc. into text
    output = (output or "")[:1500]                 # keep the GUI readable

    run.steps.append(Step(tool, summarize(args), decision.allowed, decision.reason, output))

    if decision.allowed and tool == "create_draft_pr":
        run.review_id = decision.result["review_id"]
    return decision
