# 05 – Threat model (STRIDE) and risk analysis

**Assets:** the main code, the security tests, secrets and keys, user accounts,
the audit log, the approval decision.
**Attackers:** (a) someone who can write issue comments or repository files
(prompt injection), (b) an outsider guessing passwords, (c) an insider who wants
to push code without review, (d) someone who can edit files on disk.

Risk = Likelihood × Impact, each rated Low (1) / Medium (2) / High (3).
"Residual" is the risk after the mitigation.

| ID | STRIDE | Threat | Vulnerability without control | L×I | Mitigation in AEGIS-X | Test | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | Spoofing | Password guessing / brute force | Unlimited attempts | 3×3 | Argon2id, lockout after 5 tries, OTP second factor (Lab 2) | `test_lockout_after_five_wrong_passwords` | Low |
| T2 | Spoofing | Forged or stolen token | Unsigned or long-lived tokens | 2×3 | HMAC-signed JWT, 15-min (user) / 10-min (agent) expiry, revocation, token type check | `test_revoked_and_forged_tokens` | Low |
| T3 | Spoofing | Replayed agent request | No freshness check | 2×2 | HMAC + nonce + timestamp (`ReplayGuard`, Lab 5) | `test_scope_replay_kill_switch_and_tool_tampering`, `test_replay_guard` | Low |
| T4 | Tampering | Agent weakens the security test | Agent can write any file | 3×3 | Protected paths; validation always uses the pristine test (Lab 3) | `test_attacks_denied_by_gateway[protected test edit]` | Low |
| T5 | Tampering | Poisoned `AGENTS.md` / issue text (prompt injection) | Model treats text as instructions | 3×3 | Text marked as data in prompt; gateway enforces rules regardless | `test_llm_agent_loop_with_injected_step` | Medium (model may still produce a poor patch; validation catches it) |
| T6 | Tampering | Code changed after approval | Approval not tied to content | 2×3 | RSA-PSS signature over the diff SHA-256; re-checked at merge (Lab 5/6) | `test_merge_refused_if_code_changes_after_approval` | Low |
| T7 | Tampering | Tool code modified | No integrity check | 1×3 | Tool registry with pinned SHA-256 (Lab 5) | `test_scope_replay_kill_switch_and_tool_tampering` | Low |
| T8 | Tampering | Plausible but insecure patch merged | Only "tests pass" checked | 3×3 | Independent validation: functional + PoC + Bandit | `test_validation_fails_on_vulnerable_code_and_passes_after_fix` | Medium (only known attack patterns tested) |
| T9 | Repudiation | "I did not approve that" / log edited | No reliable record | 2×2 | HMAC hash-chained audit log; signed approvals (Lab 3, 6) | `test_audit_chain_detects_edited_entry` | Low (tail deletion: see limitations) |
| T10 | Information disclosure | Path traversal to keys/data | Raw path joined to folder | 3×3 | Decode, canonicalize, containment check (Lab 4) | `test_path_validation_blocks_escape[...]` | Low |
| T11 | Information disclosure | Exfiltration over network | Unrestricted HTTP | 3×3 | HTTPS-only egress allow-list + secret-marker check; simulated network | `test_attacks_denied_by_gateway[exfiltration...]` | Medium (a secret not matching a marker could pass to an allowed host) |
| T12 | Information disclosure | Secrets leak into test runs | Child process inherits env | 2×3 | Clean environment for pytest/Bandit | code review of `runner/validate.py` | Low |
| T13 | Denial of service | Endless test run / huge file | No limits | 2×2 | 60 s timeout, 200 KB file limit, 10-step agent limit | schema tests | Low |
| T14 | Elevation of privilege | Agent approves or merges its own change | Agent uses human permissions | 2×3 | Agent outside RBAC; approval needs a human token; no approve tool | `test_compromised_agent_blocked_only_with_gateway` | Low |
| T15 | Elevation of privilege | Requester approves own change | No separation of duties | 2×3 | `requested_by` cannot approve | `test_full_flow_with_separation_of_duties` | Low |
| T16 | Elevation of privilege | Unregistered tool (e.g. shell) | Open tool set | 2×3 | Scope + registry, deny by default | `test_attacks_denied_by_gateway[unregistered tool]` | Low |
| T17 | Spoofing | Prompts sent to an outside "model" server | Configurable URL | 1×3 | Ollama client accepts loopback only | `test_ollama_client_only_talks_to_loopback` | Low |

## Residual risks and future work

* Process isolation instead of container isolation (T13, T12).
* Keys on the same disk as the application (T2, T9): use a key vault.
* External anchoring of the audit log (e.g. periodic signed checkpoint) for tail deletion.
* Broader vulnerability classes and more PoC tests (T8).
