"""5.3: pack v2 preview / install / approve / upgrade / uninstall / setup wizard / export (D1, D5-D10).

No FastAPI or Mongo here (ports and adapters). The caller passes an async ``audit(action, target_type, target_id,
outcome=..., details=...)`` that RAISES when the entry cannot be written (fail closed): every state change is
audited before it is applied. Roles are checked by the caller with ``require``.

Invariants (tests in tests/unit/packaging/test_packs_v2_*.py):
- install never publishes a flow and never activates a policy proposal (D5, D7);
- the signature state is read only by ``install_permission`` (D1);
- an upgrade with a widening item is refused unless the caller re-approves exactly those items (D8);
- uninstall deactivates approved entries no other source supplies, deletes pending ones (D9);
- export never reads the vault (D10);
- a pack's secrets live under ``pack.<pack_id>.<NAME>``: it can neither set nor read any other vault entry (F1).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Awaitable, Callable, Optional

from agentos.engine.flows.policy import SecurityPolicy
from agentos.packs import analysis as an
from agentos.packs import policy_overlay as ov
from agentos.packs.manifest import (
    SCHEMA,
    LoadedPack,
    ManifestV2,
    PolicyProposal,
    RequiredConnection,
    RequiredSecret,
    build_pack_bytes,
    load_pack,
)
from agentos.packs.reader import PackReadError
from agentos.packs.signing import SignatureState, verify_signature
from agentos.packs.store import InstalledPack, PackPolicyEntry, PackStore, PromptTemplate
from agentos.security.reserved_secrets import pack_secret_name, reserved_reason

logger = logging.getLogger(__name__)

Audit = Callable[..., Awaitable[Any]]
ROLE_RANK = {"viewer": 0, "approver": 1, "builder": 2, "admin": 3}
TEMPLATE_FIELD = {"llm": "system_prompt", "agent": "backstory"}  # where a template's text is materialised


class PackError(Exception):
    def __init__(self, message: str, status: int = 400, data: Optional[dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.status = status
        self.data = data or {}


def require(role: Optional[str], needed: str, what: str) -> None:
    if ROLE_RANK.get(role or "", -1) < ROLE_RANK[needed]:
        raise PackError(f"{what} needs the {needed} role", 403)


def install_permission(sig: SignatureState, role: Optional[str], confirm_unverified: bool) -> None:
    """D1: the ONLY place the signature state is used. It decides who may install, never what gets enabled."""
    if sig.state == "invalid":
        raise PackError(f"refused: {sig.detail or 'invalid signature'}", 400, {"signature": sig.as_dict()})
    require(role, "builder", "installing a pack")
    if sig.needs_admin_confirmation:
        if ROLE_RANK.get(role or "", -1) < ROLE_RANK["admin"]:
            raise PackError(f"a pack that is {sig.as_dict()['label']} can only be installed by an admin", 403,
                            {"signature": sig.as_dict()})
        if not confirm_unverified:
            raise PackError(f"this pack is {sig.as_dict()['label']}: confirm explicitly to install it", 409,
                            {"signature": sig.as_dict(), "needs_confirmation": True})


@dataclass
class PackContext:
    storage: Any
    store: PackStore
    base_policy: SecurityPolicy  # admin YAML base (immutable copy)
    live_policy: SecurityPolicy  # shared object (engine, worker, notify ...)
    catalog: Any = None
    vault: Any = None
    oauth_store: Any = None
    test_env: Optional[Callable[[], Awaitable[Any]]] = None
    agentos_version: str = "2.0.0"
    after_policy_change: list[Callable[[], Awaitable[None]]] = field(default_factory=list)
    # Slack channels as the admin configured them (notify store), before the pack overlay marks any internal
    slack_base: Optional[Callable[[], dict[str, bool]]] = None


class PackService:
    def __init__(self, ctx: PackContext) -> None:
        self.ctx = ctx
        self._setup_lock = asyncio.Lock()  # create-only secrets: check and write are one step in this process

    # ================================================================== reading
    async def load(self, data: bytes) -> tuple[LoadedPack, SignatureState]:
        pack = load_pack(data, agentos_version=self.ctx.agentos_version)
        keys = [k.model_dump() for k in await self.ctx.store.trusted_keys()]
        return pack, verify_signature(pack, keys)

    def _flows(self, pack: LoadedPack) -> list[dict[str, Any]]:
        out = []
        for p in pack.manifest.flows:
            doc = pack.json(p)
            if not isinstance(doc, dict) or not isinstance(doc.get("id"), str):
                raise PackReadError("bad_flow", f"{p!r} is not a flow (object with an id)")
            out.append(doc)
        return out

    async def catalog(self) -> Any:
        """Built-ins + approved MCP tools + KB index (same lookup as the publish gate)."""
        if self.ctx.catalog is not None:
            return self.ctx.catalog
        try:
            from agentos.engine.flows.tool_catalog import catalog_for_storage

            return await catalog_for_storage(self.ctx.storage)
        except Exception:
            return None

    async def current_policy(self) -> SecurityPolicy:
        return self.ctx.live_policy.model_copy(deep=True)

    # ================================================================== preview (A4)
    async def preview(self, data: bytes) -> dict[str, Any]:
        pack, sig = await self.load(data)
        m = pack.manifest
        flows = self._flows(pack)
        current = await self.current_policy()
        with_props = ov.merged(current, m.policy_proposals)
        catalog = await self.catalog()
        flow_views = []
        for doc in flows:
            perms = an.flow_permissions(doc)
            flow_views.append({"id": doc["id"], "name": doc.get("name", ""), "nodes": len(doc.get("nodes") or {}),
                               "sinks": perms["sinks"], "destinations": perms["destinations"],
                               "secrets": perms["secrets"], "code": perms["code"],
                               "analysis": an.double_analysis(doc, current, with_props, catalog)})
        proposals = [{**p.model_dump(), "key": p.key(), "status": self._proposal_status(p, current)}
                     for p in m.policy_proposals]
        secrets = []
        for s in m.required_secrets:
            present = False
            if self.ctx.vault is not None:
                present = (await self.ctx.vault.get_info(pack_secret_name(m.id, s.name))) is not None
            secrets.append({**s.model_dump(), "present": present})
        conns = []
        for rc in m.required_connections:
            avail = await self._connections_for(rc.provider)
            conns.append({**rc.model_dump(), "available": avail})
        existing = await self.ctx.store.get_pack(m.id)
        upgrade = None
        if existing is not None:
            upgrade = await self._upgrade_diff(existing, pack, flows)
        return {
            "manifest": {k: v for k, v in m.model_dump(mode="json", by_alias=True).items() if k != "files"},
            "files": len(m.files), "sha256": pack.sha256, "signature": sig.as_dict(),
            "flows": flow_views,
            "templates": [{"path": p, "chars": len(pack.text(p)), "findings": scan_text(pack.text(p))}
                          for p in m.templates],
            "kb_docs": [{"path": p, "size": len(pack.files[p]), "findings": scan_text(pack.text(p))}
                        for p in m.kb_docs],
            "flowtests": [{"path": p, "cases": len(_cases(pack.json(p)))} for p in m.flowtests],
            "policy_proposals": proposals,
            "required_secrets": secrets,
            "required_connections": conns,
            "model_requirements": [r.model_dump() for r in m.model_requirements],
            "mcp_servers": [s.model_dump() for s in m.mcp_servers],
            "installed": existing.version if existing else None,
            "upgrade": upgrade,
        }

    @staticmethod
    def _proposal_status(p: PolicyProposal, current: SecurityPolicy) -> str:
        v = p.value.strip()
        if p.kind == "internal_domain":
            return "already_in_effect" if v.lower() in current.internal_domains else "new"
        if p.kind == "allowlist":
            return "already_in_effect" if v in current.allowlists.get(str(p.list), []) else "new"
        if p.kind == "http_allowlist":
            return "already_in_effect" if v.lower() in [h.lower() for h in current.http_allowlist] else "new"
        if p.kind == "slack_channel":
            if v not in current.slack_channels:
                return "channel_not_configured"
            return "already_in_effect" if (current.slack_channels.get(v) or not p.internal) else "new"
        return "new"  # trusted_tool

    async def _connections_for(self, provider: str) -> list[dict[str, Any]]:
        st = self.ctx.oauth_store
        if st is None:
            return []
        try:
            conns = await st.list_connections()
        except Exception:
            return []
        return [{"id": c.id, "provider": c.provider, "label": getattr(c, "label", "") or getattr(c, "account", ""),
                 "granted_scopes": list(getattr(c, "granted_scopes", []) or [])}
                for c in conns if c.provider == provider]

    # ================================================================== install (A4)
    async def install(self, data: bytes, *, actor: Optional[str], role: Optional[str], audit: Audit,
                      confirm_unverified: bool = False, kb_confidentiality: str = "internal") -> InstalledPack:
        pack, sig = await self.load(data)
        install_permission(sig, role, confirm_unverified)
        m = pack.manifest
        if await self.ctx.store.get_pack(m.id) is not None:
            raise PackError(f"pack {m.id!r} is already installed: use upgrade", 409)
        flows = self._flows(pack)
        await self._check_collisions(m, flows, owner=None)
        items = an.permission_items(m, flows)
        await audit("pack.install", "pack", m.id, details={
            "version": m.version, "sha256": pack.sha256, "signature": sig.state, "fingerprint": sig.fingerprint,
            "flows": [f["id"] for f in flows], "proposals": len(m.policy_proposals),
            "mcp_servers": [s.name for s in m.mcp_servers]})
        rec = InstalledPack(id=m.id, name=m.name, version=m.version, publisher=m.publisher, sha256=pack.sha256,
                            signature=sig.as_dict(), manifest=m.model_dump(mode="json", by_alias=True),
                            installed_by=actor, secrets_namespaced=True)
        rec.templates = await self._put_templates(pack)
        rec.flows = await self._put_flows(pack, flows, rec.templates)
        rec.flowtests = await self._put_tests(pack)
        rec.kb_id = await self._put_kb(pack, kb_confidentiality, rec.flows, actor)
        rec.mcp_servers = await self._put_mcp(m, previous=None)
        for p in m.policy_proposals:  # D5: pending, inert
            await self.ctx.store.put_entry(PackPolicyEntry(id=PackPolicyEntry.make_id(m.id, p.key()), pack_id=m.id,
                                                           key=p.key(), kind=p.kind, value=p.value, list=p.list,
                                                           internal=p.internal, reason=p.reason))
        rec.items = {k: {**v, "state": _initial_state(v), "approved_by": actor if _initial_state(v) == "approved"
                         else None} for k, v in items.items()}
        rec.history.append({"ts": time.time(), "action": "install", "version": m.version, "by": actor})
        await self.ctx.store.put_pack(rec)
        return rec

    async def _check_collisions(self, m: ManifestV2, flows: list[dict[str, Any]], owner: Optional[str]) -> None:
        packs = await self.ctx.store.list_packs()
        owned = {f for p in packs for f in p.flows}
        mine = set(next((p.flows for p in packs if p.id == owner), []))
        for f in flows:
            if await self.ctx.storage.flows.get_draft(f["id"]) is not None and f["id"] not in mine:
                why = "another pack" if f["id"] in owned else "an existing flow"
                raise PackError(f"flow id {f['id']!r} is already used by {why}", 409)
        if getattr(self.ctx.storage, "mcp_servers", None) is not None:
            mine_mcp = {s["name"] for p in packs if p.id == owner for s in p.mcp_servers}
            for s in m.mcp_servers:
                if await self.ctx.storage.mcp_servers.get(s.name) is not None and s.name not in mine_mcp:
                    raise PackError(f"an MCP server named {s.name!r} already exists", 409)

    async def _put_templates(self, pack: LoadedPack) -> list[str]:
        ids = []
        for p in pack.manifest.templates:
            tid = template_id(pack.manifest.id, p)
            text = pack.text(p)
            await self.ctx.store.put_template(PromptTemplate(id=tid, name=PurePosixPath(p).stem, text=text,
                                                             pack_id=pack.manifest.id, findings=scan_text(text)))
            ids.append(tid)
        return ids

    async def _put_flows(self, pack: LoadedPack, flows: list[dict[str, Any]], template_ids: list[str]) -> list[str]:
        from agentos.storage.models import FlowRecord

        out = []
        for doc in flows:
            doc = materialise_templates(doc, pack)
            # load_pack checked every reference is a declared, unreserved name of this pack
            doc = an.map_vault_refs(doc, lambda n: pack_secret_name(pack.manifest.id, n))
            rec = FlowRecord(id=doc["id"], name=doc.get("name", ""), status="draft", entrypoint=doc["entrypoint"],
                             nodes=doc.get("nodes") or {}, edges=doc.get("edges") or [], loops=doc.get("loops") or {})
            an.flow_definition(rec.model_dump())  # structural check before saving
            await self.ctx.storage.flows.put_draft(rec)  # D7: a draft, never published
            out.append(doc["id"])
        return out

    async def _put_tests(self, pack: LoadedPack) -> list[str]:
        from agentos.builder.flowtests.models import TestCase
        from agentos.builder.flowtests.store import flowtests_store_for

        store = flowtests_store_for(self.ctx.storage)
        ids = []
        flow_ids = {f["id"] for f in self._flows(pack)}
        for p in pack.manifest.flowtests:
            for raw in _cases(pack.json(p)):
                case = TestCase.model_validate({**raw, "id": f"tc_pack_{pack.manifest.id}_{len(ids)}"[:64],
                                                "source": "manual", "secret_values_included": False})
                if case.flow_id not in flow_ids:
                    raise PackError(f"flow test {case.name!r} targets {case.flow_id!r}, not a flow of this pack")
                await store.put_case(case)
                ids.append(case.id)
        return ids

    async def _put_kb(self, pack: LoadedPack, confidentiality: str, flows: list[str], actor: Optional[str]
                      ) -> Optional[str]:
        if not pack.manifest.kb_docs:
            return None
        from agentos.integrations.knowledge.service import KnowledgeService

        svc = KnowledgeService.for_storage(self.ctx.storage)
        kid = f"pack-{pack.manifest.id}"[:64]
        kb = await svc.get_kb(kid)
        if kb is None:
            await svc.create_kb(name=f"{pack.manifest.name} (pack)", kb_id=kid, confidentiality=confidentiality,
                                allowed_flows=flows, created_by=actor,
                                description=f"Seed documents from pack {pack.manifest.id} (untrusted)")
        existing = {d.sha256 for d in await svc.list_docs(kid)}
        from agentos.packs.manifest import sha256_hex

        for p in pack.manifest.kb_docs:
            if sha256_hex(pack.files[p]) in existing:
                continue
            await svc.upload(kid, PurePosixPath(p).name, pack.files[p], uploaded_by=actor)
        return kid

    async def _put_mcp(self, m: ManifestV2, previous: Optional[InstalledPack]) -> list[dict[str, Any]]:
        repo = getattr(self.ctx.storage, "mcp_servers", None)
        prev = {s["name"]: s for s in (previous.mcp_servers if previous else [])}
        out = []
        for s in m.mcp_servers:
            same = prev.get(s.name, {}).get("fingerprint") == _mcp_fp(s)
            if repo is not None and not same:
                from agentos.storage.models import MCPServerRecord

                # registered DISABLED; the admin reviews it on the MCP page (existing review + tool hash pin)
                await repo.put(MCPServerRecord(name=s.name, transport=s.transport, command=s.command, args=s.args,
                                               url=s.url, enabled=False))
            out.append({"name": s.name, "sha256": s.sha256, "fingerprint": _mcp_fp(s),
                        "state": prev[s.name]["state"] if same else "pending_review"})
        return out

    # ================================================================== proposals (D5)
    async def decide_entry(self, entry_id: str, approve: bool, *, actor: Optional[str], role: Optional[str],
                           audit: Audit) -> PackPolicyEntry:
        require(role, "admin", "approving a pack policy proposal")
        e = await self.ctx.store.get_entry(entry_id)
        if e is None:
            raise PackError("no such proposal", 404)
        if e.state not in ("pending", "deactivated", "rejected") and approve:
            raise PackError(f"proposal is already {e.state}", 409)
        new = e.model_copy(update={"state": "approved" if approve else "rejected", "decided_by": actor,
                                   "decided_ts": time.time()})
        await audit("pack.policy.approve" if approve else "pack.policy.reject", "pack_policy", e.id,
                    details={"pack": e.pack_id, "kind": e.kind, "value": e.value, "list": e.list})
        await self.ctx.store.put_entry(new)
        await self.refresh_policy()
        return new

    async def refresh_policy(self) -> None:
        slack = self.ctx.slack_base() if self.ctx.slack_base is not None else None
        ov.apply_in_place(self.ctx.live_policy, self.ctx.base_policy, await self.ctx.store.approved_entries(),
                          slack_from_channels=slack)
        for cb in self.ctx.after_policy_change:
            await cb()

    # ================================================================== upgrade (A5)
    async def _upgrade_diff(self, existing: InstalledPack, pack: LoadedPack,
                            flows: list[dict[str, Any]]) -> dict[str, Any]:
        new_items = an.permission_items(pack.manifest, flows)
        d = an.diff_items(existing.items, new_items)
        return {"from": existing.version, "to": pack.manifest.version, "diff": d, "widening": an.widening(d)}

    async def upgrade(self, data: bytes, *, actor: Optional[str], role: Optional[str], audit: Audit,
                      reapprove: list[str], confirm_unverified: bool = False,
                      kb_confidentiality: str = "internal") -> InstalledPack:
        pack, sig = await self.load(data)
        install_permission(sig, role, confirm_unverified)
        m = pack.manifest
        old = await self.ctx.store.get_pack(m.id)
        if old is None:
            raise PackError(f"pack {m.id!r} is not installed", 404)
        flows = self._flows(pack)
        await self._check_collisions(m, flows, owner=m.id)
        if not old.secrets_namespaced:  # normally done at workspace start
            old = await self._namespace_secrets(old, audit)
        up = await self._upgrade_diff(old, pack, flows)
        missing = [k for k in up["widening"] if k not in set(reapprove)]
        if missing:  # D8: anything that widens permissions needs explicit re-approval
            raise PackError("this upgrade widens permissions: re-approve each listed item", 409,
                            {"needs_reapproval": missing, "diff": up["diff"]})
        await audit("pack.upgrade", "pack", m.id, details={
            "from": old.version, "to": m.version, "sha256": pack.sha256, "signature": sig.state,
            "widening": up["widening"][:100]})
        new_items = an.permission_items(m, flows)
        items: dict[str, dict[str, Any]] = {}
        for k, v in new_items.items():
            prev = old.items.get(k)
            if prev is not None and k not in up["widening"]:
                items[k] = {**v, "state": prev.get("state"), "approved_by": prev.get("approved_by")}
            else:
                st = _initial_state(v)
                items[k] = {**v, "state": st, "approved_by": actor if st == "approved" else None}
        # proposals: unchanged keep their state, new are pending, removed are withdrawn
        new_keys = {p.key(): p for p in m.policy_proposals}
        old_entries = {e.key: e for e in await self.ctx.store.entries(m.id)}
        for k, p in new_keys.items():
            if k not in old_entries:
                await self.ctx.store.put_entry(PackPolicyEntry(id=PackPolicyEntry.make_id(m.id, k), pack_id=m.id,
                                                               key=k, kind=p.kind, value=p.value, list=p.list,
                                                               internal=p.internal, reason=p.reason))
        for k, e in old_entries.items():
            if k not in new_keys:
                await self._withdraw(e)
        # content: drafts replaced, removed flows deleted when unpublished
        for fid in set(old.flows) - {f["id"] for f in flows}:
            await self._remove_flow(fid)
        for tid in set(old.templates):
            await self.ctx.store.delete_template(tid)
        await self._remove_tests(old.flowtests)
        rec = old.model_copy(update={"version": m.version, "name": m.name, "publisher": m.publisher,
                                     "sha256": pack.sha256, "signature": sig.as_dict(),
                                     "manifest": m.model_dump(mode="json", by_alias=True),
                                     "items": items, "upgraded_ts": time.time()})
        rec.templates = await self._put_templates(pack)
        rec.flows = await self._put_flows(pack, flows, rec.templates)
        rec.flowtests = await self._put_tests(pack)
        rec.kb_id = await self._put_kb(pack, kb_confidentiality, rec.flows, actor) or old.kb_id
        rec.mcp_servers = await self._put_mcp(m, previous=old)
        rec.history = [*old.history, {"ts": time.time(), "action": "upgrade", "from": old.version,
                                      "to": m.version, "by": actor, "reapproved": list(up["widening"])}]
        await self.ctx.store.put_pack(rec)
        await self.refresh_policy()
        return rec

    async def _withdraw(self, e: PackPolicyEntry) -> str:
        """Pending/rejected: deleted. Approved: deactivated (kept for the record)."""
        if e.state == "approved":
            await self.ctx.store.put_entry(e.model_copy(update={"state": "deactivated", "decided_ts": time.time()}))
            return "deactivated"
        await self.ctx.store.delete_entry(e.id)
        return "removed"

    async def _remove_flow(self, fid: str) -> str:
        versions = await self.ctx.storage.flows.list_versions(fid)
        if versions:
            return "kept_published"  # published versions and run history stay
        await self.ctx.storage.flows.delete_flow(fid)
        return "removed"

    async def _remove_tests(self, ids: list[str]) -> None:
        from agentos.builder.flowtests.store import flowtests_store_for

        store = flowtests_store_for(self.ctx.storage)
        for cid in ids:
            await store.delete_case(cid)

    # ================================================================== uninstall (A5, D9)
    async def uninstall_preview(self, pid: str) -> dict[str, Any]:
        rec = await self.ctx.store.get_pack(pid)
        if rec is None:
            raise PackError(f"pack {pid!r} is not installed", 404)
        entries = await self.ctx.store.entries(pid)
        others = [e for e in await self.ctx.store.approved_entries() if e.pack_id != pid]
        policy = []
        for e in entries:
            if e.state == "approved":
                still = ov.entry_effective_elsewhere(e, self.ctx.base_policy, others)
                policy.append({"id": e.id, "kind": e.kind, "value": e.value, "list": e.list,
                               "action": "deactivate", "still_in_effect_from_other_source": still})
            else:
                policy.append({"id": e.id, "kind": e.kind, "value": e.value, "list": e.list, "action": "remove"})
        flows = []
        for fid in rec.flows:
            published = bool(await self.ctx.storage.flows.list_versions(fid))
            flows.append({"id": fid, "action": "keep (published versions)" if published else "remove draft"})
        return {"pack": pid, "version": rec.version, "flows": flows, "templates": rec.templates,
                "flowtests": len(rec.flowtests), "policy": policy, "kb_id": rec.kb_id,
                "mcp_servers": [s["name"] for s in rec.mcp_servers], "run_history": "kept"}

    async def uninstall(self, pid: str, *, actor: Optional[str], role: Optional[str], audit: Audit
                        ) -> dict[str, Any]:
        require(role, "builder", "uninstalling a pack")
        preview = await self.uninstall_preview(pid)
        if any(p["action"] == "deactivate" for p in preview["policy"]):
            require(role, "admin", "uninstalling a pack with approved policy entries")
        await audit("pack.uninstall", "pack", pid, details={
            "version": preview["version"], "flows": [f["id"] for f in preview["flows"]],
            "deactivated": [p["id"] for p in preview["policy"] if p["action"] == "deactivate"]})
        rec = await self.ctx.store.get_pack(pid)
        assert rec is not None
        result = {"flows": {}, "policy": {}}
        for fid in rec.flows:
            result["flows"][fid] = await self._remove_flow(fid)
        for tid in rec.templates:
            await self.ctx.store.delete_template(tid)
        await self._remove_tests(rec.flowtests)
        for e in await self.ctx.store.entries(pid):
            result["policy"][e.id] = await self._withdraw(e)
        repo = getattr(self.ctx.storage, "mcp_servers", None)
        for s in rec.mcp_servers:
            if repo is not None:
                cur = await repo.get(s["name"])
                if cur is not None:
                    await repo.put(cur.model_copy(update={"enabled": False}))  # disabled, kept for review history
        await self.ctx.store.delete_pack(pid)
        await self.refresh_policy()
        return {**preview, "result": result}

    # ================================================================== setup wizard (A4)
    async def model_options(self, pid: str) -> list[dict[str, Any]]:
        rec = await self._get(pid)
        from agentos.integrations.llm.provider_registry import PROVIDER_REGISTRY, enabled_model_ids
        from agentos.integrations.llm.router_factory import get_fallback_policy_cache

        enabled = enabled_model_ids(get_fallback_policy_cache())
        reqs = {(r["flow"], r["node"]): r["capabilities"] for r in rec.manifest.get("model_requirements", [])}
        out = []
        for fid in rec.flows:
            draft = await self.ctx.storage.flows.get_draft(fid)
            if draft is None:
                continue
            doc = draft.model_dump(mode="json")
            secret_nodes = _secret_nodes(doc, await self.current_policy(), await self.catalog())
            for nid, node in (doc.get("nodes") or {}).items():
                if node.get("type") not in ("llm", "agent"):
                    continue
                caps = reqs.get((fid, nid), [])
                needs_local = nid in secret_nodes
                models = []
                for prov in PROVIDER_REGISTRY:
                    if prov["name"] not in enabled:
                        continue
                    reason = an.capability_ok(prov, caps, needs_local)
                    models.append({"id": prov["name"], "display_name": prov.get("display_name", prov["name"]),
                                   "allowed": reason is None, "reason": reason})
                out.append({"flow": fid, "node": nid, "capabilities": caps, "secret_input": needs_local,
                            "current": (node.get("config") or {}).get("model"), "models": models})
        return out

    async def setup(self, pid: str, *, actor: Optional[str], role: Optional[str], audit: Audit,
                    secrets: Optional[dict[str, str]] = None, models: Optional[dict[str, str]] = None,
                    connections: Optional[dict[str, str]] = None, run_tests: bool = True) -> dict[str, Any]:
        require(role, "builder", "pack setup")
        rec = await self._get(pid)
        required = _required_names(rec)
        secrets = secrets or {}
        bad = sorted(set(secrets) - required)
        if bad:
            raise PackError(f"not a secret this pack requires: {bad}")
        for n in sorted(secrets):  # packs installed before F1 may still declare a reserved name
            why = reserved_reason(n)
            if why is not None:
                raise PackError(f"secret name {n!r} is reserved for AgentOS ({why})", 403)
        if secrets and self.ctx.vault is None:
            raise PackError("the vault is not available", 503)
        choices = models or {}
        opts = {(o["flow"], o["node"]): o for o in await self.model_options(pid)}
        for key, model in choices.items():
            fid, _, nid = key.partition(".")
            o = opts.get((fid, nid))
            if o is None:
                raise PackError(f"{key!r} is not a model node of this pack")
            m = next((x for x in o["models"] if x["id"] == model), None)
            if m is None or not m["allowed"]:
                raise PackError(f"{model!r} cannot be used for {key}: {m['reason'] if m else 'not enabled'}")
        conn_req = {rc["provider"] for rc in rec.manifest.get("required_connections", [])}
        for prov, cid in (connections or {}).items():
            if prov not in conn_req:
                raise PackError(f"the pack does not require a {prov!r} connection")
            if cid not in {c["id"] for c in await self._connections_for(prov)}:
                raise PackError(f"no {prov} connection {cid!r}")
        async with self._setup_lock:
            existing = [n for n in sorted(secrets)
                        if await self.ctx.vault.get_info(pack_secret_name(pid, n)) is not None]
            if existing and ROLE_RANK.get(role or "", -1) < ROLE_RANK["admin"]:
                raise PackError(f"already set: {', '.join(existing)}; only an admin can replace an existing secret",
                                409, {"already_set": existing})
            await audit("pack.setup", "pack", pid, details={"secrets": sorted(secrets), "replaced": existing,
                                                            "models": choices,
                                                            "connections": dict(connections or {})})
            for name, value in secrets.items():
                await self.ctx.vault.put(pack_secret_name(pid, name), value)
        for key, model in choices.items():
            fid, _, nid = key.partition(".")
            draft = await self.ctx.storage.flows.get_draft(fid)
            nodes = dict(draft.nodes)
            node = dict(nodes[nid])
            node["config"] = {**(node.get("config") or {}), "model": model}
            nodes[nid] = node
            await self.ctx.storage.flows.put_draft(draft.model_copy(update={"nodes": nodes}))
        setup = {**rec.setup, "secrets": sorted(set(rec.setup.get("secrets", [])) | set(secrets)),
                 "models": {**rec.setup.get("models", {}), **choices},
                 "connections": {**rec.setup.get("connections", {}), **(connections or {})}}
        if run_tests:
            setup["tests"] = await self.run_tests(pid)
        await self.ctx.store.put_pack(rec.model_copy(update={"setup": setup}))
        return setup

    # ================================================================== F1 migration
    async def migrate_secret_names(self, audit: Audit) -> list[str]:
        """Packs installed before secrets were namespaced: copy each declared secret to its pack name and point the
        drafts at it. Never overwrites or deletes. Returns the migrated pack ids. Idempotent."""
        done = []
        for rec in await self.ctx.store.list_packs():
            if rec.secrets_namespaced:
                continue
            await self._namespace_secrets(rec, audit)
            done.append(rec.id)
        return done

    async def _namespace_secrets(self, rec: InstalledPack, audit: Audit) -> InstalledPack:
        names = sorted(_required_names(rec))
        own = [n for n in names if reserved_reason(n) is None]
        reserved = [n for n in names if n not in own]
        if reserved:
            logger.warning("Pack %s declares secret names reserved for AgentOS (%s): not copied; upgrade or remove it",
                           rec.id, ", ".join(reserved))
        copy = []
        if self.ctx.vault is not None:
            for n in own:
                if (await self.ctx.vault.get_info(n) is not None
                        and await self.ctx.vault.get_info(pack_secret_name(rec.id, n)) is None):
                    copy.append(n)
        await audit("pack.secrets.namespace", "pack", rec.id, details={"copied": copy, "reserved": reserved})
        for n in copy:
            await self.ctx.vault.put(pack_secret_name(rec.id, n), await self.ctx.vault.reveal(n))
        for fid in rec.flows:
            draft = await self.ctx.storage.flows.get_draft(fid)
            if draft is None:
                continue
            nodes = an.map_vault_refs(draft.nodes, lambda n: pack_secret_name(rec.id, n) if n in own else n)
            if nodes != draft.nodes:
                await self.ctx.storage.flows.put_draft(draft.model_copy(update={"nodes": nodes}))
        rec = rec.model_copy(update={"secrets_namespaced": True})
        await self.ctx.store.put_pack(rec)
        return rec

    async def run_tests(self, pid: str) -> dict[str, Any]:
        """The pack's flow tests in TEST mode (test runs: simulated sinks, never the app's transports)."""
        rec = await self._get(pid)
        if self.ctx.test_env is None:
            return {"ran": False, "reason": "no test environment"}
        from agentos.builder.flowtests.service import execute_suite
        from agentos.builder.flowtests.store import flowtests_store_for

        env = await self.ctx.test_env()
        store = flowtests_store_for(self.ctx.storage)
        res: dict[str, Any] = {"ran": True, "flows": {}}
        for fid in rec.flows:
            if not await store.list_cases(fid):
                continue
            suite = await execute_suite(store, env, fid, target="draft", model="mock", purpose="manual")
            res["flows"][fid] = {"counts": suite.counts, "passed": suite.all_passed}
        res["passed"] = all(v["passed"] for v in res["flows"].values()) if res["flows"] else None
        return res

    async def _get(self, pid: str) -> InstalledPack:
        rec = await self.ctx.store.get_pack(pid)
        if rec is None:
            raise PackError(f"pack {pid!r} is not installed", 404)
        return rec

    # ================================================================== export (A6, D10)
    async def export_flow(self, flow_id: str, *, pack_id: str, version: str = "1.0.0", publisher: str,
                          name: Optional[str] = None, description: str = "") -> bytes:
        """Flow draft (+ templates it references + its flow tests) -> unsigned pack v2 bytes. Never reads the vault:
        vault references stay names (required_secrets), connections become required providers + scopes, policy the
        flow needs becomes proposals."""
        draft = await self.ctx.storage.flows.get_draft(flow_id)
        if draft is None:
            raise PackError(f"flow {flow_id!r} not found", 404)
        doc = {k: v for k, v in draft.model_dump(mode="json").items()
               if k in ("id", "name", "entrypoint", "nodes", "edges", "loops")}
        files: dict[str, bytes] = {}
        templates: list[str] = []
        conns: dict[str, set[str]] = {}
        nodes = {}
        for nid, node in (doc.get("nodes") or {}).items():
            node = json.loads(json.dumps(node))
            cfg = node.get("config") or {}
            tid = cfg.get("template_id")
            if isinstance(tid, str):
                t = await self.ctx.store.get_template(tid)
                if t is not None:
                    path = f"templates/{_safe_stem(t.name)}.md"
                    files[path] = t.text.encode("utf-8")
                    templates.append(path)
                    cfg["template_id"] = path
                    cfg.pop(TEMPLATE_FIELD.get(node.get("type"), ""), None)
            auth = cfg.get("auth")
            if isinstance(auth, dict) and auth.get("connection"):
                prov, scopes = await self._conn_meta(str(auth["connection"]))
                conns.setdefault(prov, set()).update(scopes)
                cfg.pop("auth")
            if node.get("type") == "inbox_trigger" and cfg.get("connection"):
                prov, scopes = await self._conn_meta(str(cfg["connection"]))
                conns.setdefault(prov, set()).update(scopes)
                cfg.pop("connection")
            node["config"] = cfg
            nodes[nid] = node
        doc["nodes"] = nodes
        doc = an.map_vault_refs(doc, _portable_secret_name)
        refs = sorted(an.vault_refs(doc))
        for n in refs:
            why = reserved_reason(n)
            if why is not None:
                raise PackError(f"this flow uses vault secret {n!r}, reserved for AgentOS ({why}): a pack cannot carry "
                                "it; give the flow its own secret first")
        perms = an.flow_permissions(doc)
        files[f"flows/{flow_id}.json"] = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
        from agentos.builder.flowtests.store import flowtests_store_for

        cases = [c.model_dump(mode="json", exclude={"created_by", "created_at", "updated_at", "id"})
                 for c in await flowtests_store_for(self.ctx.storage).list_cases(flow_id)
                 if not c.secret_values_included]
        tests = []
        if cases:
            files[f"flowtests/{flow_id}.json"] = json.dumps({"cases": cases}, indent=2, sort_keys=True).encode()
            tests.append(f"flowtests/{flow_id}.json")
        manifest = {
            "schema": SCHEMA, "id": pack_id, "name": name or doc.get("name") or flow_id, "version": version,
            "publisher": publisher, "description": description, "flows": [f"flows/{flow_id}.json"],
            "templates": templates, "flowtests": tests,
            "required_secrets": [RequiredSecret(name=s, description="vault secret used by an http_request header")
                                 .model_dump() for s in refs],
            "required_connections": [RequiredConnection(provider=p, scopes=sorted(s)).model_dump()
                                     for p, s in sorted(conns.items())],
            "policy_proposals": [p.model_dump() for p in self._needed_proposals(doc, perms)],
        }
        return build_pack_bytes(manifest, files)

    async def _conn_meta(self, cid: str) -> tuple[str, list[str]]:
        st = self.ctx.oauth_store
        conn = await st.get_connection(cid) if st is not None else None
        if conn is None:
            return "unknown", []
        return conn.provider, list(conn.granted_scopes or conn.requested_scopes or [])

    def _needed_proposals(self, doc: dict[str, Any], perms: dict[str, Any]) -> list[PolicyProposal]:
        pol = self.ctx.live_policy
        out: dict[str, PolicyProposal] = {}

        def add(p: PolicyProposal) -> None:
            out[p.key()] = p

        for d in perms["destinations"]:
            v = d["value"]
            if d["arg"] in ("to", "cc", "bcc", "recipients") and "@" in v:
                dom = v.rsplit("@", 1)[1].lower()
                if dom in pol.internal_domains:
                    add(PolicyProposal(kind="internal_domain", value=dom, reason=f"recipient of {d['node']}"))
            elif d["arg"] == "url" and pol.is_http_allowlisted(v):
                add(PolicyProposal(kind="http_allowlist", value=v, reason=f"host used by {d['node']}"))
            elif d["arg"] == "channel" and v in pol.slack_channels:
                add(PolicyProposal(kind="slack_channel", value=v, internal=bool(pol.slack_channels[v]),
                                   reason=f"channel used by {d['node']}"))
        for nid, node in (doc.get("nodes") or {}).items():
            lst = (node.get("config") or {}).get("allowlist")
            if node.get("type") == "validator" and isinstance(lst, str) and lst in pol.allowlists:
                for v in pol.allowlists[lst]:
                    add(PolicyProposal(kind="allowlist", list=lst, value=v, reason=f"validator {nid}"))
        return list(out.values())


# ====================================================================== helpers

def _required_names(rec: InstalledPack) -> set[str]:
    return {s["name"] for s in rec.manifest.get("required_secrets", [])}


def _portable_secret_name(name: str) -> str:
    """``pack.<id>.<NAME>`` -> ``<NAME>``: an exported pack declares plain names again."""
    if name.startswith("pack."):
        return name.split(".", 2)[-1]
    return name


def _initial_state(item: dict[str, Any]) -> str:
    # proposals: separate admin approval (entries); MCP: admin review on the MCP page; the rest is acknowledged by
    # the installer in the preview
    return "pending" if item.get("kind") in ("proposal", "mcp") else "approved"


def _mcp_fp(s: Any) -> str:
    import hashlib

    return hashlib.sha256(s.key().encode()).hexdigest()


def _cases(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, dict) and isinstance(doc.get("cases"), list):
        return [c for c in doc["cases"] if isinstance(c, dict)]
    if isinstance(doc, list):
        return [c for c in doc if isinstance(c, dict)]
    raise PackReadError("bad_flowtests", "flow test files are {\"cases\": [...]} or a list of cases")


def _safe_stem(name: str) -> str:
    import re

    return re.sub(r"[^A-Za-z0-9_-]", "_", name)[:64] or "template"


def template_id(pack_id: str, path: str) -> str:
    return f"{pack_id}.{_safe_stem(PurePosixPath(path).stem)}"


def materialise_templates(doc: dict[str, Any], pack: LoadedPack) -> dict[str, Any]:
    """A node ``config.template_id`` naming a pack template path -> the stored template id, and the template text in
    the node's prompt field (llm: system_prompt, agent: backstory). The text stays third-party content."""
    doc = json.loads(json.dumps(doc))
    for nid, node in (doc.get("nodes") or {}).items():
        cfg = node.get("config") or {}
        ref = cfg.get("template_id")
        if not isinstance(ref, str):
            continue
        if ref not in pack.manifest.templates:
            raise PackReadError("bad_template_ref", f"node {nid!r} names template {ref!r}, not a template of the pack")
        fld = TEMPLATE_FIELD.get(node.get("type"))
        if fld is None:
            raise PackReadError("bad_template_ref", f"node {nid!r} ({node.get('type')}) cannot use a template")
        cfg["template_id"] = template_id(pack.manifest.id, ref)
        cfg[fld] = pack.text(ref)
        node["config"] = cfg
    return doc


def _secret_nodes(doc: dict[str, Any], policy: SecurityPolicy, catalog: Any) -> set[str]:
    """Model nodes whose inputs may carry SECRET data (T-13: local models only)."""
    from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer

    try:
        a = StaticFlowAnalyzer(an.flow_definition(doc), policy=policy, tool_catalog=catalog)
        a.verify()
    except Exception:
        return set()
    out = set()
    for nid, labels in getattr(a, "_labels", {}).items():
        if any(str(getattr(lbl, "confidentiality", "")).lower().endswith("secret") for lbl in (labels or {}).values()):
            out.add(nid)
    return out


def scan_text(text: str) -> list[dict[str, Any]]:
    """Signals for third-party text (KB poisoning signals + instruction smuggling, Part B) with line numbers."""
    try:
        from agentos.packs.smuggling import scan
    except ImportError:  # pragma: no cover (Part B module)
        return []
    return scan(text)
