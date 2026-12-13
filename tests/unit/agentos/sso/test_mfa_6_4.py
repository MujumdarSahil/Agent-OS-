"""6.4 local MFA domain (MOCK: file stores in a temp dir, fake clock, throwaway master key).

Threats T-44 .. T-46 and T-49 of docs/evidence/6.4.md: TOTP verify, +-1 step drift, replay of the same or an older step,
recovery codes hashed and single use, brute-force lock, pending-token expiry / tries / single use, secret encrypted.
"""

from __future__ import annotations

import json

import pyotp
import pytest

from agentos.security.access.mfa import (
    LOCK_FAILURES, LOCK_WINDOW_S, PENDING_MAX_TRIES, PENDING_TTL_S, MFAError, MFALocked, MFAService,
)
from agentos.integrations.notify.store import FileDocs
from agentos.security.vault import MasterKey


class Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_015.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def mfa(tmp_path):
    clock = Clock()
    svc = MFAService(FileDocs(tmp_path / "mfa.json"), FileDocs(tmp_path / "used.json"),
                     FileDocs(tmp_path / "pending.json"), MasterKey.generate(), clock=clock)
    svc.clock = clock
    svc.tmp = tmp_path
    return svc


async def _enrol(svc, uid="u1"):
    info = await svc.begin_enrolment(uid, "alice")
    totp = pyotp.TOTP(info["secret"])
    codes = await svc.confirm_enrolment(uid, totp.at(svc.clock()))
    svc.clock.t += 30  # next step for the next code
    return totp, codes


@pytest.mark.asyncio
async def test_enrol_confirm_and_status(mfa):
    info = await mfa.begin_enrolment("u1", "alice")
    assert info["otpauth_uri"].startswith("otpauth://totp/AgentOS:alice?") and len(info["secret"]) == 32
    assert not await mfa.is_enrolled("u1")
    with pytest.raises(MFAError):
        await mfa.confirm_enrolment("u1", "000000")
    codes = await mfa.confirm_enrolment("u1", pyotp.TOTP(info["secret"]).at(mfa.clock()))
    assert len(codes) == 10 and len(set(codes)) == 10
    assert await mfa.status("u1") == {"enrolled": True, "method": "totp", "recovery_codes_left": 10}
    with pytest.raises(MFAError):
        await mfa.begin_enrolment("u1", "alice")  # cannot silently replace a confirmed secret


@pytest.mark.asyncio
async def test_secret_and_codes_not_stored_in_clear(mfa):
    info = await mfa.begin_enrolment("u1", "alice")
    codes = await mfa.confirm_enrolment("u1", pyotp.TOTP(info["secret"]).at(mfa.clock()))
    stored = (mfa.tmp / "mfa.json").read_text() + (mfa.tmp / "used.json").read_text()
    assert info["secret"] not in stored and info["secret"][:8] not in stored and info["secret"][-6:] not in stored
    for c in codes:
        assert c not in stored and c.replace("-", "") not in stored
    sealed = json.loads((mfa.tmp / "mfa.json").read_text())
    assert "AES-256-GCM" in json.dumps(sealed) and '"hint": ""' in json.dumps(sealed)


@pytest.mark.asyncio
async def test_mfa_totp_verify_and_drift(mfa):
    totp, _ = await _enrol(mfa)
    mfa.clock.t += 30  # the step before "now" must not be the one already used to enrol
    assert await mfa.verify("u1", totp.at(mfa.clock() - 30)) == "totp"  # one step behind is accepted
    mfa.clock.t += 60
    assert await mfa.verify("u1", totp.at(mfa.clock() + 30)) == "totp"  # one step ahead is accepted
    mfa.clock.t += 120
    with pytest.raises(MFAError):
        await mfa.verify("u1", totp.at(mfa.clock() - 90))  # three steps behind is not


@pytest.mark.asyncio
async def test_mfa_totp_replay(mfa):
    totp, _ = await _enrol(mfa)
    code = totp.at(mfa.clock())
    assert await mfa.verify("u1", code) == "totp"
    with pytest.raises(MFAError):
        await mfa.verify("u1", code)  # same code, same step: refused
    mfa.clock.t += 30
    assert await mfa.verify("u1", totp.at(mfa.clock())) == "totp"
    with pytest.raises(MFAError):
        await mfa.verify("u1", totp.at(mfa.clock() - 30))  # an older step after a newer one: refused


@pytest.mark.asyncio
async def test_mfa_recovery_single_use(mfa):
    _, codes = await _enrol(mfa)
    assert await mfa.verify("u1", codes[0].upper()) == "recovery"  # case and dashes do not matter
    with pytest.raises(MFAError):
        await mfa.verify("u1", codes[0])
    assert (await mfa.status("u1"))["recovery_codes_left"] == 9
    new = await mfa.new_recovery_codes("u1")
    with pytest.raises(MFAError):
        await mfa.verify("u1", codes[1])  # regenerating voids the old set
    assert await mfa.verify("u1", new[0]) == "recovery"


@pytest.mark.asyncio
async def test_recovery_codes_are_per_user(mfa):
    _, codes = await _enrol(mfa, "u1")
    await _enrol(mfa, "u2")
    with pytest.raises(MFAError):
        await mfa.verify("u2", codes[0])


@pytest.mark.asyncio
async def test_mfa_bruteforce_locks(mfa):
    totp, _ = await _enrol(mfa)
    for _ in range(LOCK_FAILURES):
        with pytest.raises(MFAError):
            await mfa.verify("u1", "123456" if totp.at(mfa.clock()) != "123456" else "654321")
    with pytest.raises(MFALocked):
        await mfa.verify("u1", totp.at(mfa.clock()))  # even the right code while locked
    mfa.clock.t += LOCK_WINDOW_S + 1
    assert await mfa.verify("u1", totp.at(mfa.clock())) == "totp"


@pytest.mark.asyncio
async def test_disable_removes_everything(mfa):
    _, codes = await _enrol(mfa)
    assert await mfa.disable("u1")
    assert not await mfa.is_enrolled("u1")
    assert (mfa.tmp / "used.json").read_text().count("u1") == 0
    with pytest.raises(MFAError):
        await mfa.verify("u1", codes[0])


@pytest.mark.asyncio
async def test_enrolment_expires(mfa):
    info = await mfa.begin_enrolment("u1", "alice")
    mfa.clock.t += 16 * 60
    with pytest.raises(MFAError, match="expired"):
        await mfa.confirm_enrolment("u1", pyotp.TOTP(info["secret"]).at(mfa.clock()))


@pytest.mark.asyncio
async def test_sealed_record_bound_to_user(mfa):
    await _enrol(mfa, "u1")
    rec = await mfa.mfa.get("u1")
    await mfa.mfa.put({**rec, "id": "u2"})  # copy u1's secret record onto u2
    with pytest.raises(MFAError):
        await mfa.verify("u2", "123456")


# ------------------------------------------------------------------ pending tokens (T-49)


@pytest.mark.asyncio
async def test_pending_token_lifecycle(mfa):
    raw = await mfa.create_pending("u1", "verify")
    assert raw.startswith("aos_mfa_") and raw not in (mfa.tmp / "pending.json").read_text()
    d = await mfa.get_pending(raw, "verify")
    with pytest.raises(MFAError):
        await mfa.get_pending(raw, "enrol")  # purpose is checked
    assert await mfa.consume_pending(d) is True
    assert await mfa.consume_pending(d) is False  # single use
    with pytest.raises(MFAError):
        await mfa.get_pending(raw, "verify")


@pytest.mark.asyncio
async def test_pending_token_expires_and_tries(mfa):
    raw = await mfa.create_pending("u1", "verify")
    for _ in range(PENDING_MAX_TRIES):
        await mfa.pending_failed(await mfa.get_pending(raw, "verify"))
    with pytest.raises(MFAError):
        await mfa.get_pending(raw, "verify")
    raw2 = await mfa.create_pending("u1", "verify")
    mfa.clock.t += PENDING_TTL_S + 1
    with pytest.raises(MFAError):
        await mfa.get_pending(raw2, "verify")
    for bad in (None, 123, "aos_pat_x", "aos_mfa_" + "x" * 200):
        with pytest.raises(MFAError):
            await mfa.get_pending(bad, "verify")
