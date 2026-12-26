# AEGIS-X — Change log

Author: Nejla Ayvazoglu · MCSC 6002

Every Python file also has its own **Change log** block in its header. This file is the project-wide summary.
Format: newest first. "No logic change" means the tests prove the behaviour is the same (43/43 pass before and after).

---

## v1.3 — 2026-12-10 — Windows fix found during manual testing

**Problem:** On Windows, *Start agent* failed with `shutil.Error … [WinError 183] Cannot create a file when that file already exists`. Windows sometimes finishes deleting a folder a moment after Python continues (VS Code, antivirus or the search indexer may still hold a file).

**Fix**
- `workspace.py`: new `remove_tree()` (clears read-only flags, retries up to 5 times) and `copy_tree()` (`dirs_exist_ok=True`). `reset_workspace()` uses both.
- `review/service.py`: merge uses the same helpers.
- `runner/validate.py`: Windows-safe delete of `tests/security` in the temporary copy. If it still cannot be removed, validation fails (fail closed), so the agent's tests are never mixed with the original ones.

**Verified:** 43/43 tests pass · Bandit 0 issues.

---

## v1.2 — 2026-12-08 — Readability revision (no logic change)

**Why:** the code should be readable by someone with about one year of programming experience, and every security decision should explain *why* it is there.

**What changed**
- Every `.py` file starts with the same header: title, lab source, a plain-words description and a change log.
- Every function has a docstring. The important ones have a **"Why this step matters"** paragraph.
- Short Python tricks were written out as normal code:
  - `lambda` → named function (`llm_agent.run`, `review/service.py`)
  - list/dict comprehensions and `sum(... for ...)` → `for` loops (`rbac`, `registry`, `integrity`, `common`, `validate`, `app_gui`)
  - one-line `a if x else b` → `if / else` blocks
  - the merge "checks list" → `_merge_problem()` with plain `if` statements, in the same order
- The SQL-injection regex in `agents/scripted.py` is explained part by part.
- Test files got headers. Test code itself was not changed.

**Not changed:** `demo_repo/` (the deliberately vulnerable app and its tests) stays exactly as before, because the experiment and the PoC test depend on it.

**Verified:** 43/43 tests pass · Bandit 0 issues · GUI smoke test passes.

**Action after updating:** run `python setup_demo.py` once. `gateway/tools.py` changed (comments only), so the pinned tool hashes must be recorded again. Otherwise the gateway will correctly say "tool code changed since registration".

---

## v1.1 — 2026-12-08 — Agents, review flow, GUI

**Added**
- `agents/` — LLM agent (local Ollama), scripted fallback agent, compromised agent (7 STRIDE attacks), AI review assistant.
- `runner/validate.py` — independent validation: functional tests + original PoC test + Bandit.
- `review/service.py` — DRAFT → VALIDATED → APPROVED (RSA-PSS signed) → MERGED.
- `experiments.py` — gateway OFF vs ON comparison, saved to CSV.
- `app_gui.py` (Streamlit console), `make_cert.py` (HTTPS certificate).

**Security changes**
- Separation of duties: the person who starts an agent run cannot approve it (`issued_by` in the agent token → `requested_by` in the review).
- Second Developer `dev2` in `setup_demo.py`.

**Fixes**
- `validators.is_protected`: `lstrip("./")` also removed the dot of `.git/`. Fixed to remove only a leading `./`.
- `llm_agent._parse_action`: uses `raw_decode`, so text after the JSON no longer breaks parsing.
- GUI: `use_container_width` → `width="stretch"` (Streamlit deprecation).

---

## v1.0 — 2026-12-07 — First version

- Lab code ported into `aegis/security/`: Lab 2 (auth), Lab 3 (RBAC, audit), Lab 4 (validators), Lab 5 (integrity, replay), Lab 6 (crypto).
- Policy Gateway (`gateway/policy.py`): 7 checks, deny by default, fail closed.
- Tool registry with pinned SHA-256 (`gateway/registry.py`), 5 tools with strict schemas (`gateway/tools.py`).
- Vulnerable demo app (`demo_repo/`) and test suite.

---

## Note on how this code was written

The code was drafted with an AI assistant (Claude). I directed the design, adapted it from my own lab work, reviewed it, and ran and checked every test. The AI-use statement in the final report gives the details.
