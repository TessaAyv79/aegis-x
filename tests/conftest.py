"""
=====================================================================
AEGIS-X | conftest.py - shared test setup
---------------------------------------------------------------------
What these tests check (plain words)
  Not a test itself: pytest runs this first. It points AEGIS_DATA_DIR to a
  temporary folder and, before EVERY test, deletes it, makes a fresh copy of
  the demo app and records a fresh tool registry baseline.

How to run:  python -m pytest tests -q
Each test starts with an empty temporary data folder (tests/conftest.py),
so tests never touch your real data/ folder and never depend on each other.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version (temporary data folder, autouse fixture).
  v1.2  2026-12-08  Header and comments added for readability. No test changed.
=====================================================================
"""

# Test setup: every test gets an empty data folder, a fresh workspace copy
# and a fresh tool registry, so tests never depend on each other.


import os
import shutil
import sys
import tempfile

# Must be set BEFORE aegis.config is imported.
os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis_test_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from aegis import config  # noqa: E402
from aegis.gateway import registry  # noqa: E402
from aegis.workspace import reset_workspace  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_state():
    if config.DATA_DIR.exists():
        shutil.rmtree(config.DATA_DIR)
    config.ensure_dirs()
    reset_workspace()
    registry.create_baseline()
    yield
