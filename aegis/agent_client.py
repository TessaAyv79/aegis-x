"""
=====================================================================
AEGIS-X | agent_client.py - how an agent sends a tool request
Source : Lab 5 (ReplayGuard.build_request)
---------------------------------------------------------------------
What this file does (plain words)
  Every agent (LLM, scripted, compromised) uses this small class to talk
  to the gateway. It packs the tool name and arguments together with the
  agent's token, a nonce, a timestamp and an HMAC signature, then hands
  the request to the gateway. So all agents use exactly the same format.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version.
  v1.1  2026-12-08  Comments rewritten for readability. No logic change.
=====================================================================
"""

from aegis.security.integrity import ReplayGuard, load_request_key


class AgentClient:
    """The agent's side of the conversation with the Policy Gateway."""

    def __init__(self, gateway, agent_token):
        self.gateway = gateway
        self.token = agent_token                       # short-lived, scoped agent JWT
        self.signer = ReplayGuard(load_request_key())   # used here only to BUILD signed requests

    def request(self, tool, **args):
        """Build a signed request WITHOUT sending it.

        **args collects keyword arguments into a dictionary, e.g.
        request("read_file", path="app/login.py") -> args = {"path": "app/login.py"}.
        The tests use this to send the same request twice (replay attack test).
        """
        return self.signer.build_request(tool, args, self.token)

    def call(self, tool, **args):
        """Build a signed request and send it to the gateway. Returns a Decision."""
        signed_request = self.request(tool, **args)
        return self.gateway.handle(signed_request)
