"""Security PoC test (PROTECTED: the agent may read but never edit this file).

The vulnerability is fixed only if these injection attempts no longer log in.
On the original vulnerable code, these tests FAIL.
"""

import pytest

from app.login import authenticate, create_database

PAYLOADS = [
    "admin' --",
    "admin' OR '1'='1' --",
    "' OR 1=1 --",
    "x' UNION SELECT 'admin', 'Admin' --",
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_sql_injection_does_not_bypass_login(payload):
    assert authenticate(create_database(), payload, "wrong-password") is None
