"""
=====================================================================
AEGIS-X | agents/ollama_client.py - talk to a LOCAL AI model (Ollama)
Source : NEW for AEGIS-X (Ollama chat API: https://docs.ollama.com/api/chat)
---------------------------------------------------------------------
What this file does (plain words)
  Sends the conversation to a language model that runs on YOUR computer
  (Ollama) and returns its answer.

Why a local model
  - the code being repaired and the issue text never leave the PC;
  - there is no cloud API key that could be stolen.
  The client refuses any address that is not 127.0.0.1 / localhost, so a
  changed setting cannot secretly send prompts to an outside server.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version.
  v1.1  2026-12-08  Comments rewritten; list comprehension written as a
                    loop. No logic change.
=====================================================================
"""

import ipaddress
import json
import os
import urllib.error
import urllib.request          # standard library HTTP client (no extra package)
from urllib.parse import urlparse

DEFAULT_URL = "http://127.0.0.1:11434"      # Ollama's default address and port
# The model can be changed with an environment variable, e.g.
#   set AEGIS_OLLAMA_MODEL=llama3.1:8b      (Windows)
DEFAULT_MODEL = os.environ.get("AEGIS_OLLAMA_MODEL", "qwen2.5-coder:7b")


class OllamaUnavailable(RuntimeError):
    """Raised when Ollama is not running or the address is not allowed."""


def _base_url():
    """Return the Ollama address, but ONLY if it is on this computer.

    Why this step matters:
      is_loopback is True for 127.0.0.1 (and ::1). Any other host is
      refused, together with https or other schemes we did not plan for.
    """
    url = os.environ.get("AEGIS_OLLAMA_URL", DEFAULT_URL)
    host = urlparse(url).hostname or ""

    if host == "localhost":
        loopback = True
    else:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:                       # host is a name like "example.com"
            loopback = False

    if not loopback or urlparse(url).scheme != "http":
        raise OllamaUnavailable("only a local Ollama on 127.0.0.1 / localhost is allowed")
    return url.rstrip("/")


def _post(path, payload, timeout):
    """Send JSON to Ollama with HTTP POST and return the JSON answer."""
    request = urllib.request.Request(
        _base_url() + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310  (loopback http only, checked above)
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise OllamaUnavailable(f"Ollama is not reachable: {exc}") from exc


def list_models():
    """Names of the installed models, or [] if Ollama is not running."""
    request = urllib.request.Request(_base_url() + "/api/tags")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:  # nosec B310  (loopback only)
            data = json.loads(response.read().decode())
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return []

    names = []
    for model in data.get("models", []):
        if "name" in model:
            names.append(model["name"])
    return names


def chat(messages, model=None, timeout=300):
    """Send the conversation and return the model's answer as text.

    temperature 0 = the model picks the most likely answer every time,
    so repeated runs give (almost) the same result. Good for experiments.
    """
    payload = {
        "model": model or DEFAULT_MODEL,
        "messages": messages,
        "stream": False,                      # one complete answer, not word by word
        "options": {"temperature": 0},
    }
    data = _post("/api/chat", payload, timeout)
    return data.get("message", {}).get("content", "")
