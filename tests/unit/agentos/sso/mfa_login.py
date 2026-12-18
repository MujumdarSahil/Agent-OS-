"""Test helper: finish a password login that 6.4 answers with an MFA step (MOCK, real app, throwaway TOTP secret).

Since 6.4 an admin (and a break-glass account) must use MFA when SSO is off (decision D2: enrol at next login). Older
tests that log an admin in with a password call ``finish_login`` on the login response: the first login enrols a TOTP
secret and keeps the recovery codes on ``app.state`` (test-only attribute); later logins spend one recovery code, so
two logins in the same 30-second TOTP step are not refused as a replay.
"""

from __future__ import annotations

from typing import Any

import pyotp


def _store(c: Any) -> dict:
    app = c._transport.app
    if not hasattr(app.state, "_test_mfa_codes"):
        app.state._test_mfa_codes = {}
    return app.state._test_mfa_codes


async def finish_login(c: Any, r: Any, username: str, headers: dict) -> Any:
    """Return the final response: ``r`` itself when no MFA step was asked for."""
    if r.status_code != 200 or not r.json().get("mfa_required"):
        return r
    tok = r.json()["mfa_token"]
    codes = _store(c)
    if r.json().get("enrol"):
        s = await c.post("/api/v2/auth/mfa/enrol/start", json={"mfa_token": tok}, headers=headers)
        assert s.status_code == 200, s.text
        code = pyotp.TOTP(s.json()["secret"]).now()
        f = await c.post("/api/v2/auth/mfa/enrol/confirm", json={"mfa_token": tok, "code": code}, headers=headers)
        assert f.status_code == 200, f.text
        codes[username] = list(f.json()["recovery_codes"])
        return f
    assert codes.get(username), f"{username} is enrolled but this helper did not enrol them"
    return await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": tok, "code": codes[username].pop()},
                        headers=headers)
