# 03 – Where each lab and assignment is used

The project adapts the work done in the labs and
assignments. Each AEGIS-X control below comes from one of them.

| Source | What was built there | AEGIS-X file | What changed for the agent setting |
| --- | --- | --- | --- |
| **Lab 1** – DevSecOps & secure storage | DevSecOps pipeline; encrypted records with integrity hashes (`Lab1_secure_storage.py`) | `runner/validate.py`, `security/crypto.py` | The pipeline's quality gates (tests, static analysis) become the validation runner. Record encryption becomes AES-256-GCM for reviewer notes. |
| **Lab 2** – Authentication | Salted password hashing, 5-try lockout, 6-digit OTP (60 s, 3 tries, one use), JWT with expiry and revocation, login log (`lab2.py`) | `security/auth.py` | Same rules for console login, with Argon2id. The JWT now carries a **role**. The agent gets its **own** token type whose `scope` lists its tools. "Revoke all" becomes the **kill switch**. |
| **Lab 3** – Access control & secure file system | RBAC with role hierarchy, Unix-style permissions, safe path handling, hash-chained audit log (`secure_fs.py`) | `security/rbac.py`, `security/audit.py`, `security/validators.py` | Roles Analyst < Developer < Admin. The agent is outside the hierarchy (no human permissions). Read-only "protected paths" for the agent. Audit chain uses HMAC with a separate key. |
| **Lab 4** – Input validation & injection | Path/filename validation, parameterized SQL, XSS escaping (`secure_input.py`) | `security/validators.py`, `gateway/tools.py`, `demo_repo/` | The agent's tool arguments are treated as untrusted form input: strict schemas, canonical paths, URL allow-list, escaping in the GUI. The vulnerable login the agent fixes is the Lab 4 "before" code. |
| **Lab 5** – Hashing & anti-tampering | SHA-256, HMAC, `ReplayGuard` (nonce + timestamp), `FileIntegrityMonitor` (`integrity.py`) | `security/integrity.py`, `gateway/registry.py`, `review/service.py` | `ReplayGuard` signs every agent request. The integrity monitor becomes the tool registry. A SHA-256 digest of the diff is bound to the approval. |
| **Lab 6** – Public-key cryptography | RSA-3072 keys, PSS signatures, AES-GCM, key exchange (`secure_comm.py`) | `security/crypto.py`, `make_cert.py` | The reviewer's approval is an RSA-PSS signature checked before merge. Private keys are stored encrypted. TLS certificate for HTTPS. |
| **Assignment 5** – Bandit + secure app | Bandit remediation to zero findings; secure patient app | `runner/validate.py` | Bandit is the independent security check on the agent's patch (B608 = SQL injection). AEGIS-X itself is scanned with Bandit: 0 findings. |
| **Module 4** + discussion | Password vs token vs MFA | `security/auth.py` | Password + OTP for people, short-lived scoped tokens for the agent. |
| **Topic 7 literature review** | AI agents for vulnerability remediation | whole design | Validation beyond tests (PVBench, FCV patches), repository files as attack surface (GitInject), bound approval, workflow-style agent (Agentless). |
