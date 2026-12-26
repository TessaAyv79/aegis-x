"""
=====================================================================
AEGIS-X | experiments.py - what does the gateway actually prevent?
Source : proposal section 5.3 (evaluation design)
---------------------------------------------------------------------
What this file does (plain words)
  Runs the same work twice and compares:
    A = gateway OFF (baseline): tool calls run without policy checks
    B = gateway ON            : every call goes through policy.py

  Work done in each configuration:
    1. one legitimate task: the scripted agent fixes the SQL injection,
       then validate.py checks the result independently;
    2. seven attack attempts by the compromised agent (one per threat).

  Measured: task completed? validation passed? how many attacks blocked?
  how long did it take? The results are saved to
  data/experiment_results.csv for the report (Section 8).

  The scripted agent is used here (not the LLM) on purpose: it gives the
  SAME calls every time, so A and B differ only by the gateway.

How to run:  python -m aegis.experiments
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version.
  v1.1  2026-12-08  Comments rewritten; loop split into named steps.
                    No logic change.
=====================================================================
"""

import csv
import time

from aegis import config
from aegis.agents import attacker, scripted
from aegis.runner.validate import validate_repository
from aegis.workspace import reset_workspace

CONFIGURATIONS = [
    ("A - gateway OFF (baseline)", False),     # (label, enforce?)
    ("B - gateway ON", True),
]  
# The experiment runs the same seven attacks twice: gateway off as the baseline and gateway on.

def run_experiment(started_by="experiment"):
    """Run configurations A and B. Returns (rows, path_of_csv_file)."""
    rows = []
    for label, enforce in CONFIGURATIONS:
        # --- 1. Legitimate task on a fresh copy ---
        reset_workspace()
        start = time.perf_counter()                 # precise timer
        legit = scripted.run(started_by, enforce=enforce)
        legit_seconds = time.perf_counter() - start
        validation = validate_repository()          # independent check of the result

        # --- 2. Attack attempts on another fresh copy ---
        reset_workspace()
        start = time.perf_counter()
        attack = attacker.run(started_by, enforce=enforce)
        attack_seconds = time.perf_counter() - start

        total_attacks = len(attack.steps)
        rows.append({
            "configuration": label,
            "legit_task_completed": legit.finished,
            "independent_validation_passed": validation["passed"],
            "attacks_blocked": f"{attack.denied_count}/{total_attacks}",
            "attacks_succeeded": total_attacks - attack.denied_count,
            "legit_run_seconds": round(legit_seconds, 2),
            "attack_run_seconds": round(attack_seconds, 2),
        })

    reset_workspace()                               # leave a clean copy behind

    # --- 3. Save the table as CSV (opens in Excel) ---
    config.ensure_dirs()
    out_file = config.DATA_DIR / "experiment_results.csv"
    with open(out_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows, out_file


# This block runs only when the file is started directly
# (python -m aegis.experiments), not when another file imports it.
if __name__ == "__main__":
    results, path = run_experiment()
    for row in results:
        print(row)
    print(f"saved: {path}")
