# AEGIS-X — A Security Gateway for AI Coding Agents

**MCSC 6002 – Cybersecurity Architecture, Design, and Secure Software Development**
Nejla Ayvazoglu · Humber Polytechnic

---

## In one paragraph

AI coding agents can now read code, change files and run tools on their own.
That helps security teams fix vulnerabilities faster, but it creates two new
risks: the agent can write a **wrong fix** that only looks right, and the agent
can be **tricked** by text it reads (prompt injection) into doing something
harmful. AEGIS-X puts a **Policy Gateway** between the agent and everything it
can touch. Every tool call is checked, every decision is logged, and no change
reaches the main code without **independent tests and a signed human approval**.
Each security control is adapted from the course labs (Labs 1–6, Assignment 5).

## Quick start (Windows PowerShell)

```powershell
git clone https://github.com/TessaAyv79/aegis-x.git
cd aegis-x
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt

python -m pytest tests -q          # 43 tests should pass
bandit -r aegis app_gui.py         # should report 0 issues

python setup_demo.py --random      # creates 4 demo users and prints their passwords once
streamlit run app_gui.py           # opens the console at http://localhost:8501
```

Optional HTTPS: `python make_cert.py`, then
`streamlit run app_gui.py --server.sslCertFile data/keys/localhost.pem --server.sslKeyFile data/keys/localhost-key.pem`.

Optional real AI agent: install [Ollama](https://ollama.com), run
`ollama pull qwen2.5-coder:7b`, keep Ollama running, and choose **LLM agent** in the console.
Without Ollama, the **scripted agent** makes the same tool calls.

## What is in this folder

| Path | What it is |
| --- | --- |
| `app_gui.py` | The graphical console (Streamlit): login, run agent, reviews, audit log, administration |
| `setup_demo.py` | One-time setup: users, tool registry baseline, fresh working copy |
| `make_cert.py` | Self-signed TLS certificate for HTTPS (optional) |
| `aegis/security/` | Security building blocks ported from the labs (auth, RBAC, audit, validation, hashing, crypto) |
| `aegis/gateway/` | The Policy Gateway: tool registry, tool schemas, deny-by-default policy |
| `aegis/agents/` | The AI agents: LLM agent (Ollama), scripted agent, compromised-agent simulation |
| `aegis/runner/` | Independent validation: functional tests + security PoC test + Bandit |
| `aegis/review/` | Review, RSA-signed approval and merge service |
| `aegis/experiments.py` | Gateway OFF vs ON experiment |
| `demo_repo/` | A small, **intentionally vulnerable** login (SQL injection) that the agent must fix |
| `scenarios/` | Issue texts given to the agent (one clean, one with an injected attack) |
| `tests/` | 43 automated tests (unit, attack scenarios, end-to-end) |
| `docs/` | Full documentation (start with `docs/01_Overview.md`) |
| `data/` | Created at run time: users, keys, audit log, reviews. Never committed. |

## Documentation

1. [01 – Overview and key terms](docs/01_Overview.md)
2. [02 – Architecture](docs/02_Architecture.md)
3. [03 – Where each lab is used](docs/03_Lab_Mapping.md)
4. [04 – The AI agents](docs/04_AI_Agents.md)
5. [05 – Threat model (STRIDE)](docs/05_Threat_Model.md)
6. [06 – Testing and results](docs/06_Testing.md)

## Security features at a glance

| Required feature (project brief) | How AEGIS-X does it | Lab |
| --- | --- | --- |
| Authentication & access control | Argon2id passwords, lockout, OTP, short-lived JWT; RBAC Analyst < Developer < Admin; agent token limited to 5 tools | 2, 3 |
| Input validation | Strict schemas for every tool call; path canonicalization; protected files; egress allow-list; output escaping | 4 |
| Encryption | AES-256-GCM for reviewer notes; RSA-3072 keys stored encrypted; optional HTTPS | 1, 6 |
| Hashing & integrity | SHA-256 tool registry; SHA-256 diff digest bound to the approval | 5 |
| Secure API / communication | Every agent request signed with HMAC + nonce + timestamp (replay protection) | 5 |
| Logging & monitoring | HMAC hash-chained audit log with chain verification; dashboard; kill switch | 2, 3 |
