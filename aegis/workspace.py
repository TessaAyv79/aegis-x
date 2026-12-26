"""
=====================================================================
AEGIS-X | workspace.py - the agent's working copy of the demo app
Source : NEW for AEGIS-X (proposal section 5.3, fair experiment setup)
---------------------------------------------------------------------
What this file does (plain words)
  demo_repo/ holds the ORIGINAL vulnerable app and is never changed.
  Before each run we copy it to data/workspace/repo, and the agent edits
  only that copy. So every run (gateway ON or OFF) starts from exactly
  the same code, and the original stays clean for the PoC test.

  current_diff() shows what the agent changed, line by line, in the
  same "unified diff" format that Git uses.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version (reset_workspace, current_diff).
  v1.1  2026-12-08  Comments rewritten; set/list shortcuts written out.
                    No logic change.
  v1.2  2026-12-10  Windows fix: reset failed with "WinError 183 Cannot
                    create a file when that file already exists".
                    Windows sometimes finishes deleting a folder a moment
                    later (VS Code, antivirus or the search indexer may
                    still hold a file). New helper remove_tree() clears
                    read-only flags, retries, and copytree now accepts a
                    folder that still exists (dirs_exist_ok=True).
=====================================================================
"""

import difflib          # standard library: computes differences between texts
import os
import shutil           # standard library: copy and delete whole folders
import stat             # file permission flags (used to clear "read-only")
import sys
import time

from aegis import config

# Files and folders we never copy or compare (Python's own cache files).
IGNORED = shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc")
SKIPPED_FOLDERS = ("__pycache__", ".pytest_cache")


def _make_writable_and_retry(func, path, _error):
    """Called by shutil.rmtree when it cannot delete one file.

    Why this step matters (Windows):
      Files marked "read-only" (Git and pytest sometimes create them)
      cannot be deleted on Windows. We remove the read-only flag and try
      the same delete again.
    """
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass        # still busy (another program has it open); remove_tree retries


def remove_tree(folder, attempts=5):
    """Delete a folder completely, also on Windows.

    Why this step matters:
      On Windows a delete can finish a moment later than Python thinks,
      for example while VS Code, an antivirus or the search indexer still
      looks at a file. Creating the folder again too early then fails with
      "WinError 183". So we try up to 5 times and wait a little between tries.
    """
    for _ in range(attempts):
        if not os.path.exists(folder):
            return
        if sys.version_info >= (3, 12):
            shutil.rmtree(folder, onexc=_make_writable_and_retry)   # Python 3.12+ name
        else:
            shutil.rmtree(folder, onerror=_make_writable_and_retry)  # older Python name
        if not os.path.exists(folder):
            return
        time.sleep(0.3)                       # give Windows a moment, then try again


def copy_tree(source, target):
    """Copy a whole folder. dirs_exist_ok=True: no error if an (empty)
    folder is still there because Windows has not finished deleting it."""
    shutil.copytree(source, target, ignore=IGNORED, dirs_exist_ok=True)


def reset_workspace():
    """Delete the working copy and copy the original app again."""
    config.ensure_dirs()
    remove_tree(config.WORKSPACE_REPO)                 # delete the old copy completely
    copy_tree(config.DEMO_REPO_TEMPLATE, config.WORKSPACE_REPO)
    return config.WORKSPACE_REPO


def _text_files(root):
    """Read every file under `root`.
    Returns {"app/login.py": [line1, line2, ...], ...}."""
    files = {}
    for folder, subfolders, names in os.walk(root):
        # Tell os.walk NOT to go into cache folders.
        # (We change the list in place with [:] so os.walk sees the change.)
        subfolders[:] = [d for d in subfolders if d not in SKIPPED_FOLDERS]

        for name in names:
            if name.endswith(".pyc"):
                continue
            full_path = os.path.join(folder, name)
            relative = os.path.relpath(full_path, root).replace(os.sep, "/")
            with open(full_path, encoding="utf-8", errors="replace") as f:
                files[relative] = f.read().splitlines(keepends=True)
    return files


def current_diff():
    """Unified diff from the original app to the working copy (empty if unchanged).

    Why this step matters:
      The reviewer approves this DIFF, not the agent's description of it.
      The diff is hashed (SHA-256) and the hash is signed at approval.
    """
    before = _text_files(config.DEMO_REPO_TEMPLATE)
    after = _text_files(config.WORKSPACE_REPO)

    # All file names that exist in either version (| = set union), sorted A-Z.
    all_names = sorted(set(before) | set(after))

    chunks = []
    for rel in all_names:
        old_lines = before.get(rel, [])     # [] = file did not exist before (new file)
        new_lines = after.get(rel, [])      # [] = file was deleted
        if old_lines != new_lines:
            diff_lines = difflib.unified_diff(old_lines, new_lines,
                                              fromfile=f"a/{rel}", tofile=f"b/{rel}")
            chunks.extend(diff_lines)
    return "".join(chunks)
