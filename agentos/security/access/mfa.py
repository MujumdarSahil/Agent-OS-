"""6.4 local MFA: TOTP (RFC 6238) with recovery codes, and the pending-login tokens between password and code.

Design and threats: docs/evidence/6.4.md (T-44 .. T-49). No FastAPI or Mongo imports (ports and adapters).

- TOTP via ``pyotp`` (SHA-1, 6 digits, 30 s steps, +-1 step). The shared secret is encrypted with the vault's
  AES-256-GCM envelope (``encrypt_secret``, master key, associated data ``mfa-totp:<user id>``) and stored on the MFA
  record; it is shown once at enrolment and never returned again.
- Replay: every accepted (user, time step) is claimed with ``insert_if_absent`` (atomic in both backends), and a code for
  a step at or before the last accepted one is refused.
- Recovery codes: 10 codes of 80 random bits, shown once, each stored as its own document keyed by
  SHA-256(user id + code); using one deletes that document (atomic single use).
- Pending tokens (password correct, code still needed): 256-bit random, stored as SHA-256, 5 minutes, 5 tries. They are
  NOT sessions or API tokens: the access middleware never resolves them, only the /auth/mfa routes read them.
- Per-user lock: 10 failed codes within 15 minutes lock MFA verification for that user until the window passes.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any, Callable, Optional

TOTP_STEP_S = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # +-1 step (30 s) of clock drift
ISSUER = "AgentOS"
RECOVERY_CODES = 10
PENDING_TTL_S = 300
PENDING_MAX_TRIES = 5
LOCK_FAILURES = 10
LOCK_WINDOW_S = 15 * 60
ENROL_TTL_S = 15 * 60  # an unconfirmed enrolment secret expires
PENDING_PREFIX = "aos_mfa_"


class MFAError(Exception):
    """Safe to show (never contains a code or secret)."""

    status = 400


class MFALocked(MFAError):
    status = 429


def _h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _norm_recovery(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch.isalnum())


class MFAService:
    """``mfa`` (one record per user), ``used`` (single-use claims: TOTP steps and recovery codes) and ``pending``
    (pending-login tokens) are FileDocs / MongoDocs."""

    def __init__(self, mfa: Any, used: Any, pending: Any, master_key: Any,
                 clock: Callable[[], float] = time.time) -> None:
        self.mfa = mfa
        self.used = used
        self.pending = pending
        self._master = master_key  # agentos.security.vault.MasterKey (only used to encrypt / decrypt TOTP secrets)
        self._clock = clock

    # ------------------------------------------------------------------ secrets

    def _seal(self, user_id: str, secret: str) -> dict[str, Any]:
        from agentos.security.vault import encrypt_secret

        doc = encrypt_secret(self._master, f"mfa-totp:{user_id}", secret).model_dump(mode="json")
        doc["hint"] = ""  # rule 6: no part of the secret (the vault's masked hint) is stored
        return doc

    def _open(self, user_id: str, sealed: dict[str, Any]) -> str:
        from agentos.security.vault import decrypt_secret
        from agentos.storage.models import EncryptedSecretRecord

        rec = EncryptedSecretRecord(**sealed)
        if rec.name != f"mfa-totp:{user_id}":  # a record copied from another user does not decrypt
            raise MFAError("MFA record is not valid for this user")
        return decrypt_secret(self._master, rec)

    # ------------------------------------------------------------------ status

    async def is_enrolled(self, user_id: str) -> bool:
        r = await self.mfa.get(user_id)
        return bool(r and r.get("confirmed"))

    async def recovery_left(self, user_id: str) -> int:
        return sum(1 for d in await self.used.list()
                   if d.get("kind") == "recovery" and d.get("user_id") == user_id)

    async def status(self, user_id: str) -> dict[str, Any]:
        r = await self.mfa.get(user_id)
        enrolled = bool(r and r.get("confirmed"))
        return {"enrolled": enrolled, "method": "totp" if enrolled else None,
                "recovery_codes_left": await self.recovery_left(user_id) if enrolled else 0}

    # ------------------------------------------------------------------ enrolment

    async def begin_enrolment(self, user_id: str, account_name: str) -> dict[str, Any]:
        """New unconfirmed secret (replaces an unconfirmed one; refused while a confirmed one exists)."""
        import pyotp

        r = await self.mfa.get(user_id)
        if r and r.get("confirmed"):
            raise MFAError("MFA is already set up; disable it first to set it up again")
        secret = pyotp.random_base32(32)  # 160 bits
        now = self._clock()
        await self.mfa.put({"id": user_id, "confirmed": False, "sealed": self._seal(user_id, secret),
                            "created_ts": now, "last_step": -1, "failures": []})
        uri = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_STEP_S).provisioning_uri(
            name=account_name, issuer_name=ISSUER)
        return {"secret": secret, "otpauth_uri": uri, "digits": TOTP_DIGITS, "period": TOTP_STEP_S}

    async def confirm_enrolment(self, user_id: str, code: Any) -> list[str]:
        """Checks the first code; on success marks MFA set up and returns new recovery codes (shown once)."""
        r = await self.mfa.get(user_id)
        if r is None or r.get("confirmed"):
            raise MFAError("No MFA set-up is in progress")
        if self._clock() - r["created_ts"] > ENROL_TTL_S:
            await self.mfa.delete(user_id)
            raise MFAError("The MFA set-up expired; start again")
        if self._locked(r, self._clock()):
            raise MFALocked("Too many wrong codes; try again in 15 minutes")
        if not await self._check_totp(user_id, r, code):
            await self._fail(user_id)
            raise MFAError("The code is not correct")
        r = await self.mfa.get(user_id) or r
        await self.mfa.put({**r, "confirmed": True, "confirmed_ts": self._clock(), "failures": []})
        return await self.new_recovery_codes(user_id)

    async def new_recovery_codes(self, user_id: str) -> list[str]:
        for d in await self.used.list():
            if d.get("kind") == "recovery" and d.get("user_id") == user_id:
                await self.used.delete(d["id"])
        codes = []
        for _ in range(RECOVERY_CODES):
            raw = secrets.token_hex(10)  # 80 bits
            code = "-".join(raw[i:i + 5] for i in range(0, 20, 5))
            await self.used.put({"id": _h(f"{user_id}:recovery:{_norm_recovery(code)}"), "kind": "recovery",
                                 "user_id": user_id, "created_ts": self._clock()})
            codes.append(code)
        return codes

    async def disable(self, user_id: str) -> bool:
        existed = await self.mfa.delete(user_id)
        for d in await self.used.list():
            if d.get("user_id") == user_id:
                await self.used.delete(d["id"])
        return existed

    # ------------------------------------------------------------------ verification

    def _locked(self, r: dict[str, Any], now: float) -> bool:
        return len([t for t in r.get("failures") or [] if now - t < LOCK_WINDOW_S]) >= LOCK_FAILURES

    async def _fail(self, user_id: str) -> None:
        r = await self.mfa.get(user_id)
        if r is None:
            return
        now = self._clock()
        fails = [t for t in r.get("failures") or [] if now - t < LOCK_WINDOW_S] + [now]
        await self.mfa.put({**r, "failures": fails[-(LOCK_FAILURES + 5):]})

    async def _check_totp(self, user_id: str, r: dict[str, Any], code: Any) -> bool:
        import pyotp

        if not isinstance(code, str):
            return False
        code = code.strip().replace(" ", "")
        if len(code) != TOTP_DIGITS or not code.isdigit():
            return False
        totp = pyotp.TOTP(self._open(user_id, r["sealed"]), digits=TOTP_DIGITS, interval=TOTP_STEP_S)
        now = self._clock()
        current = int(now // TOTP_STEP_S)
        for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
            if hmac.compare_digest(totp.at(step * TOTP_STEP_S), code):
                if step <= int(r.get("last_step", -1)):
                    return False  # T-45: replay of an already used (or older) step
                if not await self.used.insert_if_absent({"id": _h(f"{user_id}:totp:{step}"), "kind": "totp",
                                                         "user_id": user_id, "created_ts": now}):
                    return False  # the same code raced in twice: only one wins
                latest = await self.mfa.get(user_id) or r
                await self.mfa.put({**latest, "last_step": max(step, int(latest.get("last_step", -1)))})
                await self._prune_used(user_id)
                return True
        return False

    async def _prune_used(self, user_id: str) -> None:
        now = self._clock()
        for d in await self.used.list():
            if d.get("kind") == "totp" and d.get("user_id") == user_id and now - d.get("created_ts", 0) > 600:
                await self.used.delete(d["id"])

    async def verify(self, user_id: str, code: Any) -> str:
        """Checks a TOTP code or a recovery code. Returns "totp" or "recovery"; raises MFAError / MFALocked."""
        r = await self.mfa.get(user_id)
        if r is None or not r.get("confirmed"):
            raise MFAError("MFA is not set up for this user")
        if self._locked(r, self._clock()):
            raise MFALocked("Too many wrong codes; try again in 15 minutes")
        if await self._check_totp(user_id, r, code):
            return "totp"
        if isinstance(code, str) and len(_norm_recovery(code)) == 20:
            if await self.used.delete(_h(f"{user_id}:recovery:{_norm_recovery(code)}")):
                return "recovery"
        await self._fail(user_id)
        raise MFAError("The code is not correct")

    # ------------------------------------------------------------------ pending logins

    async def create_pending(self, user_id: str, purpose: str, extra: Optional[dict[str, Any]] = None) -> str:
        """purpose: "verify" (enter a code) or "enrol" (set up MFA before the first session)."""
        if purpose not in ("verify", "enrol"):
            raise ValueError("purpose")
        raw = PENDING_PREFIX + secrets.token_urlsafe(32)
        now = self._clock()
        for d in await self.pending.list():  # prune expired
            if now - d.get("created_ts", 0) > PENDING_TTL_S:
                await self.pending.delete(d["id"])
        await self.pending.put({"id": _h(raw), "user_id": user_id, "purpose": purpose, "created_ts": now,
                                "tries": 0, **(extra or {})})
        return raw

    async def get_pending(self, raw: Any, purpose: str) -> dict[str, Any]:
        if not isinstance(raw, str) or not raw.startswith(PENDING_PREFIX) or len(raw) > 128:
            raise MFAError("The sign-in step expired; log in again")
        d = await self.pending.get(_h(raw))
        if d is None or d.get("purpose") != purpose:
            raise MFAError("The sign-in step expired; log in again")
        if self._clock() - d["created_ts"] > PENDING_TTL_S or d.get("tries", 0) >= PENDING_MAX_TRIES:
            await self.pending.delete(d["id"])
            raise MFAError("The sign-in step expired; log in again")
        return d

    async def pending_failed(self, d: dict[str, Any]) -> None:
        tries = d.get("tries", 0) + 1
        if tries >= PENDING_MAX_TRIES:
            await self.pending.delete(d["id"])
        else:
            await self.pending.put({**d, "tries": tries})

    async def consume_pending(self, d: dict[str, Any]) -> bool:
        """Single use: True only for the first caller."""
        return await self.pending.delete(d["id"])
