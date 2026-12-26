"""
=====================================================================
AEGIS-X | security/rbac.py - role-based access control (RBAC)
Source : Lab 3 (secure_fs.py: ROLE_HIERARCHY, role_permissions), adapted
---------------------------------------------------------------------
What this file does (plain words)
  Decides whether a ROLE may do an ACTION, e.g. "may a Developer approve
  a review?". Roles are ordered from lowest to highest, and each role
  automatically has all permissions of the roles below it (inheritance),
  exactly like Guest < Nurse < Doctor < Admin in Lab 3.

  Roles in AEGIS-X:  Analyst < Developer < Admin
  The AI agent is NOT a role here. It never gets a human permission such
  as APPROVE_PR. It only gets a list of tools in its own token (auth.py).
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version (3 roles, inheritance, deny unknown role).
  v1.1  2026-12-08  Comments rewritten for readability. No logic change.
=====================================================================
"""

# Lowest to highest. Each role inherits everything from the roles before it.
ROLE_HIERARCHY = ["Analyst", "Developer", "Admin"]

# The permissions each role ADDS on top of the role below it.
ROLE_OWN_PERMISSIONS = {
    "Analyst":   {"VIEW_DASHBOARD", "VIEW_AUDIT"},
    "Developer": {"RUN_AGENT", "REVIEW_PR", "APPROVE_PR"},
    "Admin":     {"MANAGE_USERS", "KILL_SWITCH", "VERIFY_AUDIT", "RESET_WORKSPACE"},
}

# Permissions that only a human may ever hold (documentation for the report).
HUMAN_ONLY = {"APPROVE_PR", "MANAGE_USERS", "KILL_SWITCH"}


def role_permissions(role):
    """Return the full set of permissions of a role, including inherited ones.

    Why this step matters:
      Inherited permissions are calculated, not copied into every role, so
      adding a permission to Analyst automatically gives it to Developer
      and Admin as well (same design as Lab 3).

    Example:
      role_permissions("Developer")
      -> {"VIEW_DASHBOARD", "VIEW_AUDIT", "RUN_AGENT", "REVIEW_PR", "APPROVE_PR"}
    """
    if role not in ROLE_HIERARCHY:
        return set()        # unknown role -> no permissions at all (deny by default)

    position = ROLE_HIERARCHY.index(role)       # Analyst=0, Developer=1, Admin=2
    permissions = set()
    # Go through this role and every role below it, and collect their permissions.
    for lower_role in ROLE_HIERARCHY[: position + 1]:
        permissions = permissions | ROLE_OWN_PERMISSIONS[lower_role]   # | = set union
    return permissions


def has_permission(role, permission):
    """True if the role may perform the action.

    Why this step matters:
      This check runs on the SERVER before every privileged action. Hiding
      a button in the GUI is only convenience; this function is the control.
    """
    return permission in role_permissions(role)
