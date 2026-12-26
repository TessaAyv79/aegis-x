# 02 – Architecture

## 1. Components

```mermaid
flowchart TD
    U["Users: Admin, Developer, Analyst<br/>(browser)"] -->|"TB1: login with password + OTP,<br/>15-min session token"| GUI["AEGIS-X console<br/>app_gui.py (Streamlit)"]
    GUI -->|"starts a run, issues a 10-min<br/>agent token with 5 tools"| AG["AI agent<br/>LLM (Ollama) / scripted / compromised"]
    AG <-->|"prompts stay on the PC"| OL["Local model<br/>Ollama 127.0.0.1:11434"]
    AG -->|"TB2: signed tool request<br/>(HMAC + nonce + timestamp)"| GW["Policy Gateway<br/>deny by default, fail closed"]
    GW -->|"TB3: allowed calls only"| WS["Working copy<br/>data/workspace/repo"]
    GW -->|"allow-listed hosts only<br/>(simulated)"| NET["Network"]
    GW -->|"draft review"| RV["Review service"]
    RV -->|"independent check"| VR["Validation runner<br/>tests + PoC + Bandit"]
    GUI -->|"validate / approve (RSA signature) / merge"| RV
    RV -->|"TB4: only after signed approval<br/>and unchanged digest"| MAIN["Protected main copy<br/>data/merged/repo"]
    GW --> AU["Audit log<br/>HMAC hash chain"]
    RV --> AU
    GUI --> AU
```

| Component | File | Responsibility |
| --- | --- | --- |
| Console (GUI) | `app_gui.py` | Login, role-based pages, run agents, review, audit, admin |
| Authentication | `aegis/security/auth.py` | Users, Argon2id, lockout, OTP, user and agent tokens, kill switch |
| RBAC | `aegis/security/rbac.py` | Role hierarchy and permissions |
| Policy Gateway | `aegis/gateway/policy.py` | The 7 checks for every agent call |
| Tool registry | `aegis/gateway/registry.py` | Pinned SHA-256 of each tool's code |
| Tools | `aegis/gateway/tools.py` | Argument schemas + adapters for the 5 tools |
| Agents | `aegis/agents/` | LLM agent, scripted agent, compromised agent, Ollama client |
| Validation runner | `aegis/runner/validate.py` | Functional tests, PoC test, Bandit, on a separate copy |
| Review service | `aegis/review/service.py` | Validate, approve (signed), merge |
| Audit log | `aegis/security/audit.py` | Append-only HMAC chain + verification |
| Crypto | `aegis/security/crypto.py` | AES-256-GCM, RSA-3072 PSS |

## 2. Trust boundaries

| ID | Boundary | What crosses it | Control |
| --- | --- | --- | --- |
| TB1 | User ↔ console | credentials, session | Argon2id, lockout, OTP, signed expiring token, RBAC on every action, optional HTTPS |
| TB2 | Agent ↔ gateway | tool requests (agent may be fooled) | HMAC + nonce + timestamp, scoped agent token, deny by default |
| TB3 | Gateway ↔ repository and tools | file and network actions | registered tools with pinned hashes, schemas, canonical paths, protected files, egress allow-list, time/size limits |
| TB4 | Approval ↔ merge | a change entering the main copy | independent validation, separation of duties, RSA-signed approval bound to the diff digest, re-checked at merge |

(Same numbering as the proposal. Stored data is protected separately: HMAC audit chain with its key kept apart, AES-GCM notes, encrypted private keys.)

## 3. One tool call, step by step

Example: the agent asks to write `tests/security/test_sqli_poc.py`.

1. The agent builds a request `{tool, args, agent_token, nonce, timestamp}` and
   signs it with HMAC (`agent_client.py`).
2. **Kill switch** — is it ON? If yes → DENY.
3. **Signature and replay** — is the HMAC valid, the request younger than 120 s,
   the nonce never seen? (`ReplayGuard`, Lab 5)
4. **Agent token** — valid signature, not expired, not revoked, type `agent`,
   and `write_file` is in its scope? (Lab 2)
5. **Tool registry** — is `write_file` registered and is its code hash unchanged? (Lab 5)
6. **Schema** — only `path` and `content`, correct types, size limits? (Lab 4)
7. **Tool rules** — the path is canonicalized and stays inside the repository,
   but `tests/security/` is protected → **DENY** with the reason
   "protected file (read-only for the agent)". (Lab 3/4)
8. The decision, the tool and the reason are written to the audit log.

Any exception in these steps → DENY ("failed closed").

## 4. A full remediation, step by step

1. **dev1** signs in (password → OTP → token) and starts the agent on issue #1.
2. AEGIS-X issues the agent a 10-minute token for the five tools.
3. The agent reads `app/login.py`, runs the tests (the PoC fails), writes a
   parameterized query, runs the tests again (all pass) and creates a **draft review**.
   The review stores the diff and its SHA-256, and `requested_by = dev1`.
4. **dev2** opens the review and presses **Validate**. The runner copies the code to a
   temporary folder, restores the original security test from the template, and
   runs functional tests, the PoC test and Bandit.
5. **dev2** presses **Approve**. dev1 could not (separation of duties). The approval
   is an RSA-PSS signature over `APPROVE|review id|diff SHA-256|dev2`, valid 30 minutes.
6. **Merge** checks the signature, the expiry, and that the diff is still the same,
   then copies the code to the protected main copy.
7. Every step is in the audit log; an Admin can verify the chain.

## 5. Data stores (all under `data/`, never committed)

| File | Content | Protection |
| --- | --- | --- |
| `users.json` | usernames, roles, Argon2id hashes, lockout state | no plain passwords |
| `otp_store.json` | current OTPs (simulated delivery, as in Lab 2) | 60 s expiry, deleted after use |
| `revoked_tokens.json` | revoked token ids | — |
| `audit_log.jsonl` | all security events | HMAC chain, key in `keys/` |
| `reviews/*.json` | diff, digest, validation, signed approval | signature + digest re-checked at merge; note AES-GCM encrypted |
| `keys/` | JWT key, HMAC keys, AES key, RSA keys (private keys encrypted) | separate folder; file mode 600 where supported |
| `tool_registry.json` | pinned tool hashes | written only by Admin action/setup |
| `egress_log.jsonl` | what the agent tried to send (simulated network) | evidence for the experiment |

## 6. Design decisions

* **Gateway, not prompt rules, is the boundary.** The prompt tells the model to ignore
  injected text, but the gateway enforces it even when the model is fooled.
* **Workflow-style agent loop.** The agent has few tools and a step limit; research
  (Agentless) shows simpler workflows can compete with more autonomous agents.
* **Local model.** Code and issue text never leave the PC; no API key to leak.
* **Simulated network.** `http_request` never sends real traffic, so exfiltration
  can be tested safely.

## 7. Limitations (honest list for the report)

* Tests run in a separate process with a timeout and a clean environment, **not in a
  container**. Docker isolation is future work.
* Secrets and keys are files on the same machine; production would use a key vault.
* Deleting the **last** audit entries is not detected without an external anchor.
* The OTP is delivered through a local file (as in Lab 2), not SMS or an authenticator app.
* One vulnerability class (SQL injection) is demonstrated; others are future work.
* Results with the LLM agent depend on the model; the scripted agent makes the
  experiment repeatable and is labelled as such.
