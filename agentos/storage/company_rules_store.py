"""6.1 (D5, D6): versioned company rules over the shared doc stores (File: Standalone, Mongo: Platform).

- ``company_rules_versions``: one document per version (status moves pending -> active / rejected, active ->
  superseded; the YAML of a version never changes). ``insert_if_absent`` on the version number makes concurrent
  proposals take distinct numbers.
- ``company_rules_state``: ``{"id": "active", "version": n}``. Activation is a compare-and-set through ``update``.
- ``company_rule_blocks``: published flow versions that the active rules newly refuse (D6), shown in the UI.

The rules language and the evaluator are in agentos.engine.flows.company_rules; nothing here evaluates a rule.
"""

from __future__ import annotations

import difflib
import hashlib
import time
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from agentos.engine.flows.company_rules import CompanyRules, parse_rules_yaml

COLLECTIONS = ("company_rules_versions", "company_rules_state", "company_rule_blocks")
MAX_COMMENT = 500


class RulesVersion(BaseModel):
    id: str  # "v000001"
    version: int
    yaml: str
    status: Literal["pending", "active", "rejected", "superseded"]
    base_version: int = 0  # the active version this change was written against (0 = none)
    proposed_by: str
    proposed_ts: float
    comment: str = Field(default="", max_length=MAX_COMMENT)
    diff: str = ""  # unified diff of the YAML against base_version
    needs_second_admin: bool = False
    decided_by: Optional[str] = None
    decided_ts: Optional[float] = None


class RulesChangeRefused(ValueError):
    """A change or decision that is not allowed (message safe to show)."""


def vid(n: int) -> str:
    return f"v{n:06d}"


def make_diff(old_yaml: str, new_yaml: str, old_v: int, new_v: int) -> str:
    return "".join(difflib.unified_diff(
        old_yaml.splitlines(keepends=True), new_yaml.splitlines(keepends=True),
        fromfile=f"v{old_v}" if old_v else "(none)", tofile=f"v{new_v}"))


def _short_id(rule_id: str) -> str:
    # audit details refuse 40+ character opaque runs (key-material check); long ids are shortened with a "~"
    return rule_id if len(rule_id) < 40 else rule_id[:32] + "~"


def audit_diff_summary(old_yaml: str, new_yaml: str, diff: str, comment: str = "") -> dict[str, Any]:
    """Audit details for a rules change (metadata only: the audit log refuses long text and secret-like values).

    The audit entry commits to the full diff by its SHA-256 and names the rules added, removed and changed; the diff
    itself is kept, unchangeable, in the version record (GET /company-rules/versions), so it can be checked against
    the audited hash."""
    from agentos.governance.audit.chain import AuditDetailsError, sanitize_details

    def by_id(text: str) -> dict[str, Any]:
        if not text.strip():
            return {}
        try:
            return {r.id: r.model_dump(mode="json") for r in parse_rules_yaml(text).rules}
        except Exception:  # an older stored version that no longer parses: compare as "no rules"
            return {}

    old, new = by_id(old_yaml), by_id(new_yaml)
    lines = diff.splitlines()
    out: dict[str, Any] = {
        "diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(),
        "lines_added": sum(1 for x in lines if x.startswith("+") and not x.startswith("+++")),
        "lines_removed": sum(1 for x in lines if x.startswith("-") and not x.startswith("---")),
        "rules_added": [_short_id(i) for i in sorted(set(new) - set(old))][:50],
        "rules_removed": [_short_id(i) for i in sorted(set(old) - set(new))][:50],
        "rules_changed": [_short_id(i) for i in sorted(set(old) & set(new)) if old[i] != new[i]][:50],
    }
    if comment:
        try:  # the reason, when it is plain metadata; otherwise only its hash (the text is in the version record)
            sanitize_details({"comment": comment[:200]})
            out["comment"] = comment[:200]
        except AuditDetailsError:
            out["comment_sha256"] = hashlib.sha256(comment.encode("utf-8")).hexdigest()
    return out


class CompanyRulesStore:
    def __init__(self, versions: Any, state: Any, blocks: Any) -> None:
        self.versions = versions
        self.state = state
        self.blocks = blocks

    # ------------------------------------------------------------------ read
    async def active_version(self) -> int:
        d = await self.state.get("active")
        return int(d.get("version") or 0) if d else 0

    async def get(self, n: int) -> Optional[RulesVersion]:
        d = await self.versions.get(vid(n))
        return RulesVersion.model_validate(d) if d else None

    async def active(self) -> tuple[int, Optional[CompanyRules], str]:
        """(version, parsed rules or None, yaml)."""
        n = await self.active_version()
        if not n:
            return 0, None, ""
        v = await self.get(n)
        if v is None:  # pointer without its version: fail closed (no silent "no rules")
            raise RuntimeError(f"company rules v{n} is active but its document is missing")
        return n, parse_rules_yaml(v.yaml), v.yaml

    async def history(self) -> list[RulesVersion]:
        return sorted((RulesVersion.model_validate(d) for d in await self.versions.list()), key=lambda v: v.version)

    async def pending(self) -> list[RulesVersion]:
        return [v for v in await self.history() if v.status == "pending"]

    # ------------------------------------------------------------------ write
    async def propose(self, yaml_text: str, by: str, *, admin_count: int, comment: str = "",
                      now: Optional[float] = None) -> RulesVersion:
        """Validate and store a new version. Active at once unless the CURRENT rules require a second admin.
        Turning ``rules_change_approval`` on needs at least two admins."""
        new_doc = parse_rules_yaml(yaml_text)  # raises RulesDocumentError
        now = time.time() if now is None else now
        base_n, base_doc, base_yaml = await self.active()
        if new_doc.rules_change_approval and admin_count < 2:
            raise RulesChangeRefused("'rules_change_approval' needs at least two active admins; add a second admin "
                                     "first, or nobody could ever change the rules again")
        needs_second = bool(base_doc is not None and base_doc.rules_change_approval)
        rec: Optional[RulesVersion] = None
        for _ in range(20):
            n = max([v.version for v in await self.history()] + [base_n]) + 1
            cand = RulesVersion(id=vid(n), version=n, yaml=yaml_text, status="pending", base_version=base_n,
                                proposed_by=by, proposed_ts=now, comment=comment[:MAX_COMMENT],
                                diff=make_diff(base_yaml, yaml_text, base_n, n), needs_second_admin=needs_second)
            if await self.versions.insert_if_absent(cand.model_dump()):
                rec = cand
                break
        if rec is None:  # pragma: no cover - 20 concurrent proposals
            raise RulesChangeRefused("too many concurrent rule changes; try again")
        if not needs_second:
            return await self._activate(rec, by, now)
        return rec

    async def approve(self, n: int, by: str, now: Optional[float] = None) -> RulesVersion:
        rec = await self.get(n)
        if rec is None or rec.status != "pending":
            raise RulesChangeRefused(f"version {n} is not waiting for approval")
        if rec.proposed_by == by:
            raise RulesChangeRefused("a rules change needs a second admin: you proposed this version")
        if rec.base_version != await self.active_version():
            raise RulesChangeRefused(f"the rules changed since v{n} was proposed (it was written against "
                                     f"v{rec.base_version}); propose it again")
        parse_rules_yaml(rec.yaml)  # still valid
        return await self._activate(rec, by, time.time() if now is None else now)

    async def reject(self, n: int, by: str, now: Optional[float] = None) -> RulesVersion:
        now = time.time() if now is None else now

        def fn(d: dict[str, Any]) -> Optional[dict[str, Any]]:
            if d.get("status") != "pending":
                return None
            return {**d, "status": "rejected", "decided_by": by, "decided_ts": now}

        d = await self.versions.update(vid(n), fn)
        if not d:
            raise RulesChangeRefused(f"version {n} is not waiting for approval")
        return RulesVersion.model_validate(d)

    async def _activate(self, rec: RulesVersion, by: str, now: float) -> RulesVersion:
        base = rec.base_version

        def cas(d: dict[str, Any]) -> Optional[dict[str, Any]]:
            if int(d.get("version") or 0) != base:
                return None
            return {"id": "active", "version": rec.version}

        if base == 0 and await self.state.get("active") is None:
            ok = await self.state.insert_if_absent({"id": "active", "version": rec.version})
        else:
            ok = bool(await self.state.update("active", cas))
        if not ok:
            await self.versions.update(rec.id, lambda d: {**d, "status": "rejected", "decided_by": "system",
                                                          "decided_ts": now})
            raise RulesChangeRefused("the rules changed at the same time; reload and propose again")
        if base:
            await self.versions.update(vid(base), lambda d: {**d, "status": "superseded"})
        d = await self.versions.update(rec.id, lambda d: {**d, "status": "active", "decided_by": by,
                                                          "decided_ts": now})
        return RulesVersion.model_validate(d)

    # ------------------------------------------------------------------ D6 blocks
    async def set_blocks(self, blocks: list[dict[str, Any]], rules_version: int, now: Optional[float] = None) -> None:
        """Replace the blocked-flow list with the result of the latest re-evaluation."""
        now = time.time() if now is None else now
        keep = {f"{b['flow_id']}:{b['version']}" for b in blocks}
        for d in await self.blocks.list():
            if d["id"] not in keep:
                await self.blocks.delete(d["id"])
        for b in blocks:
            await self.blocks.put({"id": f"{b['flow_id']}:{b['version']}", **b, "rules_version": rules_version,
                                   "ts": now})

    async def list_blocks(self) -> list[dict[str, Any]]:
        return sorted(await self.blocks.list(), key=lambda d: d["id"])


def company_rules_store_for(storage: Any) -> CompanyRulesStore:
    """One store per storage object (so the file backend's locks are shared by every caller)."""
    cached = getattr(storage, "_company_rules_store", None)
    if cached is not None:
        return cached
    if getattr(storage, "backend", "file") == "mongo":
        from agentos.integrations.oauth.store import _LazyMongoDocs

        db = storage.runs._c.database
        store = CompanyRulesStore(*(_LazyMongoDocs(db, c) for c in COLLECTIONS))
    else:
        from agentos.integrations.notify.store import FileDocs

        base = Path(storage.location) / ".agentos" / "state"
        store = CompanyRulesStore(*(FileDocs(base / f"{c}.json") for c in COLLECTIONS))
    try:
        storage._company_rules_store = store
    except AttributeError:  # pragma: no cover
        pass
    return store


async def refresh_policy(storage: Any, policy: Any) -> None:
    """Load the active company rules into ``policy`` (in place). Called before publish checks and before each queued
    job so every process enforces the same active version. Errors propagate (fail closed)."""
    if storage is None or policy is None or not hasattr(policy, "company_rules"):
        return
    if getattr(storage, "backend", "file") != "mongo" and not getattr(storage, "location", None):
        return  # an in-memory test storage without a location has no company rules store
    _, doc, _ = await company_rules_store_for(storage).active()
    policy.company_rules = doc
