"""
=====================================================================
AEGIS-X | setup_demo.py - one-time setup for the demo
---------------------------------------------------------------------
How to run
  python setup_demo.py            asks you for a password for each demo user
  python setup_demo.py --random   makes random passwords and prints them ONCE

What it does
  1. creates one user per role: admin1 (Admin), dev1 (Developer),
     dev2 (Developer, the second reviewer), analyst1 (Analyst)
  2. records the tool registry baseline (SHA-256 of each tool, Lab 5)
  3. creates a fresh working copy of the vulnerable demo app

Run it again after you change aegis/gateway/tools.py, otherwise the
gateway will (correctly) report "tool code changed since registration".
Existing users are not overwritten ("user already exists").
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version (admin1, dev1, analyst1).
  v1.1  2026-12-08  Added dev2 as second reviewer (separation of duties).
  v1.2  2026-12-08  Comments rewritten for readability. No logic change.
=====================================================================
"""

import getpass          # reads a password without showing it on the screen
import secrets
import sys

from aegis import config
from aegis.gateway import registry
from aegis.security.auth import AuthService
from aegis.workspace import reset_workspace

# (username, role)
DEMO_USERS = [
    ("admin1", "Admin"),
    ("dev1", "Developer"),
    ("dev2", "Developer"),
    ("analyst1", "Analyst"),
]


def main():
    config.ensure_dirs()
    auth = AuthService()
    random_mode = "--random" in sys.argv       # sys.argv = the words typed after "python"
    print("AEGIS-X setup\n")

    # --- 1. users ---
    for username, role in DEMO_USERS:
        if random_mode:
            password = secrets.token_urlsafe(12)   # about 16 random characters
        else:
            password = getpass.getpass(f"Password for {username} ({role}), min 10 characters: ")

        ok, message = auth.register(username, password, role)
        # {username:<9} = left-aligned in 9 characters, so the columns line up
        if ok and random_mode:
            print(f"  {username:<9} {role:<10} password: {password}")
        elif ok:
            print(f"  {username:<9} {role:<10} created")
        else:
            print(f"  {username:<9} {message}")

    # --- 2. tool registry baseline ---
    registry.create_baseline()
    print("\nTool registry baseline recorded (pinned SHA-256 per tool).")

    # --- 3. working copy ---
    reset_workspace()
    print("Working copy of demo_repo created in data/workspace/repo.")

    if random_mode:
        print("\nWrite the passwords down now; they are not stored in plain text anywhere.")
    print("\nNext: streamlit run app_gui.py")


if __name__ == "__main__":
    main()
