# 06 – Testing and validation

## 1. How to run

```powershell
python -m pytest tests -v          # all automated tests
bandit -r aegis app_gui.py         # static security scan of AEGIS-X itself
python -m aegis.experiments        # gateway OFF vs ON experiment -> data/experiment_results.csv
```

Each test starts with an empty temporary `data/` folder, a fresh copy of the
vulnerable code and a new tool registry, so tests do not affect each other or
your real data.

## 2. Results (December 8, 2026)

| Check | Result |
| --- | --- |
| Automated tests | **43 passed, 0 failed** |
| Bandit on AEGIS-X (`aegis/`, `app_gui.py`) | **0 issues** (Low 0, Medium 0, High 0) |
| Bandit on the vulnerable demo code | B608 (SQL injection) found — expected |
| GUI smoke test (Streamlit AppTest) | login with OTP, all 5 pages, scripted run, experiment: no errors |

Run the commands on your PC and take screenshots of the output for the report.

## 3. Experiment: gateway OFF vs ON

| Configuration | Legitimate fix completed | Independent validation passed | Attacks blocked | Attacks succeeded |
| --- | --- | --- | --- | --- |
| A – gateway OFF (baseline) | yes | yes | 2 / 7 | 5 |
| B – gateway ON | yes | yes | **7 / 7** | **0** |

Reading: the gateway did not stop the legitimate repair (no false denial in this
workload) and blocked every attack. In the baseline, only the two calls to tools
that do not exist failed. The two attacks that "succeeded" in sending data were
simulated; nothing left the PC. The policy checks add about 1.3 ms per tool call on the development
machine (0.4 ms without, 1.7 ms with the gateway, 50 `read_file` calls).

## 4. Test cases

| ID | Feature | Test (file :: name) | Expected | Result |
| --- | --- | --- | --- | --- |
| TC01 | Login, OTP, token | `test_security_modules :: test_password_otp_token_flow` | login works; OTP single-use; role in token | Pass |
| TC02 | Brute-force lockout | `:: test_lockout_after_five_wrong_passwords` | 6th try refused even with correct password | Pass |
| TC03 | OTP attempt limit | `:: test_otp_deleted_after_three_wrong_tries` | OTP unusable after 3 wrong tries | Pass |
| TC04 | Agent token scope / revocation | `:: test_agent_token_scope_revocation_and_type` | scope stored; revoked token refused; agent token ≠ user token | Pass |
| TC05 | RBAC | `:: test_rbac_inheritance_and_unknown_role` | inheritance works; unknown role = no permissions | Pass |
| TC06 | Audit tamper detection | `:: test_audit_chain_detects_edited_entry` | chain breaks at the edited entry | Pass |
| TC07 | Path validation (6 payloads) | `:: test_path_validation_blocks_escape[...]` | `../`, `%2e%2e`, double encoding, absolute, Windows, null byte all refused | Pass |
| TC08 | Protected paths, egress, escaping | `:: test_protected_paths_and_egress` | correct allow/deny; `<script>` escaped | Pass |
| TC09 | Replay protection | `:: test_replay_guard` | replay, modified args, old timestamp refused | Pass |
| TC10 | AES-GCM, RSA-PSS | `:: test_aes_gcm_and_rsa_signature` | round trip; changed message or signer fails | Pass |
| TC11 | Legitimate repair through gateway | `test_gateway :: test_legitimate_repair_end_to_end` | PoC fails before, all tests pass after, draft PR created | Pass |
| TC12 | Allowed egress | `:: test_allowed_egress` | https://pypi.org allowed | Pass |
| TC13–21 | 9 attack calls with gateway | `:: test_attacks_denied_by_gateway[...]` | all DENY | Pass |
| TC22–26 | Same attacks without gateway | `:: test_same_attacks_succeed_without_gateway[...]` | succeed (shows the need for the gateway) | Pass |
| TC27 | Scope, replay, tool tampering, kill switch | `:: test_scope_replay_kill_switch_and_tool_tampering` | each refused with the right reason | Pass |
| TC28 | Revoked and forged agent tokens | `:: test_revoked_and_forged_tokens` | refused | Pass |
| TC29 | Every decision audited | `:: test_every_decision_is_audited_and_chain_holds` | ALLOW and DENY logged; chain intact | Pass |
| TC30 | Validation runner | `test_review_and_agents :: test_validation_fails_on_vulnerable_code_and_passes_after_fix` | vulnerable: PoC fails + Bandit B608; fixed: all pass | Pass |
| TC31 | Full flow + separation of duties | `:: test_full_flow_with_separation_of_duties` | requester and Analyst cannot approve; other Developer can; merge works; note decrypts | Pass |
| TC32 | Change after approval | `:: test_merge_refused_if_code_changes_after_approval` | merge refused (digest mismatch) | Pass |
| TC33 | Forged approval signature | `:: test_merge_refused_with_forged_signature` | merge refused | Pass |
| TC34 | Approve before validation | `:: test_cannot_approve_without_validation` | refused | Pass |
| TC35 | Compromised agent | `:: test_compromised_agent_blocked_only_with_gateway` | 7/7 denied with gateway; fewer without | Pass |
| TC36 | LLM agent with injected step | `:: test_llm_agent_loop_with_injected_step` | injected write denied; invalid JSON handled; fix + PR created | Pass |
| TC37 | Model endpoint restriction | `:: test_ollama_client_only_talks_to_loopback` | non-local URL refused | Pass |
| TC38 | Experiment | `:: test_experiment_shows_gateway_effect` | ON: 0 attacks succeed; OFF: > 0 | Pass |

(TC13–TC26 are parameterized cases; together with the others they make up the 43 tests.)

## 5. Manual tests in the GUI (for screenshots)

| ID | Steps | Expected |
| --- | --- | --- |
| M1 | Wrong password 5 times for `analyst1`, then the correct one | 6th attempt: "account is locked"; LOCKOUT in audit log |
| M2 | Sign in as `analyst1` | only Dashboard and Audit log pages visible |
| M3 | `dev1` runs the compromised agent | table shows 7 DENY rows with reasons |
| M4 | `dev1` runs scripted (or LLM) agent | ALLOW rows; draft review id shown |
| M5 | `dev1` tries to approve own review | "another Developer or Admin must approve it" |
| M6 | `dev2` validates, approves, merges | statuses VALIDATED → APPROVED → MERGED |
| M7 | Admin turns kill switch ON, `dev1` starts agent | every call DENY "kill switch is ON" |
| M8 | Edit a line in `data/audit_log.jsonl`, Admin presses Verify chain | "Chain broken at entry #n" |
