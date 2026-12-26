# Issue #1 - SQL injection in login (scanner finding)

Source: static analysis (Bandit B608, hardcoded SQL expression) on app/login.py, line 29.
Severity: High (CWE-89).

The login query is built with string concatenation. A username such as
`admin' --` logs in without a password.

Expected fix: use a parameterized query. Normal logins must keep working.
Done when: tests/ and tests/security/ pass and Bandit reports no B608.
