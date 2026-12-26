# 03 – Control mapping

Where each security control lives, and how it was adapted for AI agents.

| Control | AEGIS-X file | How it works for an AI agent |
| --- | --- | --- |
| Quality gates | `runner/validate.py` | Tests and static analysis run independently on every patch the agent proposes. |
| Authentication | `security/auth.py` | People sign in with Argon2id passwords, lockout and a one-time code. The agent gets its own short-lived token whose `scope` lists its tools. A kill switch revokes it. |
| Access control | `security/rbac.py` | Roles are Analyst < Developer < Admin. The agent is outside the hierarchy and holds no human permission. |
| Audit log | `security/audit.py` | Hash-chained entries protected by HMAC with a separate key. |
| Input validation | `security/validators.py`, `gateway/tools.py` | Tool arguments are treated as untrusted input: strict schemas, canonical paths, URL allow-list, output escaping. |
| Integrity and replay protection | `security/integrity.py`, `gateway/registry.py` | Every agent request is signed with HMAC, a nonce and a timestamp. Tools are pinned by SHA-256. |
| Signed approval | `review/service.py`, `security/crypto.py` | A reviewer signs the SHA-256 digest of the diff with RSA-PSS. The signature is checked again before merge. |
| Encryption | `security/crypto.py`, `make_cert.py` | Reviewer notes use AES-256-GCM. Private keys are stored encrypted. HTTPS is optional. |
