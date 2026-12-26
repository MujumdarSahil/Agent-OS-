"""Right-to-erasure discovery and execution (Milestone 6.3).

Scans runs, inbox messages, knowledge bases, and pack data for a subject identifier
(email, phone, customer id). Previews all matching stores, then deletes or redacts
on confirmation.

Security invariants:
- The raw identifier is NEVER written to the audit log or Python logs.
- Audit records only "erasure performed, N items" and a salted/keyed SHA-256 digest.
- Existing backup archives are immutable snapshots and expire by backup retention.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
from typing import Any, Callable, Dict, List, Optional, Pattern

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from agentos.governance.compliance.models import ErasureMatch, ErasurePreview, ErasureResult
from agentos.builder.flowtests.store import flowtests_store_for
from agentos.integrations.knowledge.store import knowledge_store_for
from agentos.packs.store import pack_store_for
from agentos.governance.review.store import review_store_for

logger = logging.getLogger(__name__)

_ERASURE_SALT_INFO = b"agentos-erasure-v1"
_ERASURE_HKDF_SALT = b"agentos-erasure-salt"
REDACTED_MARKER = "[ERASED]"


def normalize_identifier(identifier: str) -> str:
    if not isinstance(identifier, str):
        raise ValueError("Identifier must be a string")
    cleaned = identifier.strip()
    if len(cleaned) < 3:
        raise ValueError("Identifier must be at least 3 characters")
    if len(cleaned) > 320:
        raise ValueError("Identifier is too long (max 320 characters)")
    return cleaned


def salted_identifier_hash(identifier: str, master_key: Optional[bytes] = None) -> str:
    """Return a 64-char hex salted/keyed SHA-256 digest (never reversible without key/salt)."""
    norm = normalize_identifier(identifier).casefold()
    if master_key is not None and not isinstance(master_key, (bytes, bytearray)):
        from agentos.security.kms.manager import key_bytes  # 6.6a: a key handle, resolved now

        master_key = key_bytes(master_key)
    if master_key:
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_ERASURE_HKDF_SALT,
            info=_ERASURE_SALT_INFO,
        ).derive(master_key)
        return hmac.new(derived, norm.encode("utf-8"), hashlib.sha256).hexdigest()
    salt = secrets.token_hex(16)
    return hashlib.sha256(f"{salt}:{norm}".encode("utf-8")).hexdigest()


def _compile_matcher(identifier: str) -> Pattern[str]:
    norm = normalize_identifier(identifier)
    parts = [re.escape(norm)]
    # If identifier looks like a phone number (7+ digits, phone punctuation only), also match
    # common spacing/dash variations of the same digit sequence.
    if re.fullmatch(r"[+0-9()\-\s.]+", norm):
        digits = re.sub(r"\D", "", norm)
        if len(digits) >= 7:
            sep = r"[\s\-().]*"
            parts.append(r"(?<!\d)" + sep.join(re.escape(d) for d in digits) + r"(?!\d)")
    return re.compile("|".join(parts), re.IGNORECASE)


def _with_tokens(raw: Pattern[str], token_ids: set[str]) -> Pattern[str]:
    """``raw`` plus the 6.2 PII tokens (storage ``[[pii:t:id|hint]]`` and redaction ``[pii-token:t:id]``) of
    ``token_ids``, so data stored tokenized is found and redacted like the raw identifier."""
    if not token_ids:
        return raw
    ids = "|".join(re.escape(t) for t in sorted(token_ids))
    tokens = rf"\[\[pii:[a-z_]+:(?:{ids})(?:\|[^\[\]]{{0,64}})?\]\]|\[pii-token:[a-z_]+:(?:{ids})\]"
    return re.compile(f"{tokens}|{raw.pattern}", re.IGNORECASE)


def _count_matches(value: Any, pattern: Pattern[str], _depth: int = 0) -> int:
    if _depth > 32 or value is None:
        return 0
    if isinstance(value, str):
        return len(pattern.findall(value))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return len(pattern.findall(str(value)))
    if isinstance(value, dict):
        return sum(_count_matches(k, pattern, _depth + 1) + _count_matches(v, pattern, _depth + 1) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return sum(_count_matches(item, pattern, _depth + 1) for item in value)
    return 0


def _redact_value(value: Any, pattern: Pattern[str], _depth: int = 0) -> tuple[Any, int]:
    if _depth > 32 or value is None:
        return value, 0
    if isinstance(value, str):
        new_s, n = pattern.subn(REDACTED_MARKER, value)
        return new_s, n
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        s = str(value)
        if pattern.search(s):
            return pattern.sub(REDACTED_MARKER, s), 1
        return value, 0
    if isinstance(value, dict):
        total = 0
        out: Dict[Any, Any] = {}
        for k, v in value.items():
            nk, ck = _redact_value(k, pattern, _depth + 1) if isinstance(k, str) else (k, 0)
            nv, cv = _redact_value(v, pattern, _depth + 1)
            total += ck + cv
            out[nk] = nv
        return out, total
    if isinstance(value, list):
        total = 0
        out_list: List[Any] = []
        for item in value:
            ni, ci = _redact_value(item, pattern, _depth + 1)
            total += ci
            out_list.append(ni)
        return out_list, total
    return value, 0


class ErasureService:
    """Right-to-erasure scanner and executor across runs, inbox, KB, and pack data."""

    def __init__(
        self,
        storage: Any,
        audit_log: Any = None,
        master_key: Optional[bytes] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.storage = storage
        self.audit = audit_log
        self.master_key = master_key
        self.clock = clock

    def _token_vault(self) -> Any:
        """The 6.2 PII token vault of this storage, or None where the storage has none (test doubles)."""
        if getattr(self.storage, "location", None) is None and getattr(self.storage, "backend", "file") != "mongo":
            return None
        try:
            from agentos.security.pii.tokens import pii_vault_for

            return pii_vault_for(self.storage)
        except Exception as exc:  # never fail erasure discovery on the vault; the raw scan still runs
            logger.warning("Erasure: PII token vault unavailable (%s)", type(exc).__name__)
            return None

    async def _matcher(self, identifier: str) -> tuple[Pattern[str], set[str], int, Any]:
        """Pattern matching the identifier as raw text AND as the 6.2 PII tokens that hold it.

        Since 6.2 detected PII is stored as tokens (events, run outputs, checkpoints); the value itself is only in the
        encrypted ``pii_tokens`` store. Every token record is decrypted in memory and checked with the same raw
        matcher (so case and phone-format variants are found too); matching token ids join the pattern."""
        raw = _compile_matcher(identifier)
        vault = self._token_vault()
        if vault is None:
            return raw, set(), 0, None
        token_ids, unreadable = await vault.find_ids(lambda value: bool(raw.search(value)))
        if unreadable:
            logger.warning("Erasure: %d PII token record(s) could not be decrypted with the current key", unreadable)
        return _with_tokens(raw, token_ids), token_ids, unreadable, vault

    async def _scan(self, pattern: Pattern[str]) -> Dict[str, Any]:
        matches: List[ErasureMatch] = []
        matched_runs: List[tuple[str, Any, List[Any]]] = []  # (store_cat, run_rec, events)
        matched_checkpoints: List[str] = []
        matched_reviews: List[Dict[str, Any]] = []
        matched_kb_docs: List[tuple[str, str]] = []
        matched_packs: List[Any] = []
        matched_templates: List[Any] = []
        matched_test_cases: List[Any] = []
        matched_suite_runs: List[Any] = []

        # 1 & 2. Runs and Inbox runs
        runs = await self.storage.runs.list(limit=100_000)
        for r in runs:
            store_cat = "inbox" if r.trigger == "inbox" else "runs"
            run_hits = (
                _count_matches(r.outputs, pattern)
                + _count_matches(r.error, pattern)
                + _count_matches(r.flow_snapshot, pattern)
                + _count_matches(r.started_by, pattern)
                + _count_matches(r.mission_name, pattern)
            )
            evs = await self.storage.events.list(r.run_id, after_seq=0)
            ev_hits = sum(_count_matches(ev.data, pattern) for ev in evs)
            if run_hits > 0 or ev_hits > 0:
                matched_runs.append((store_cat, r, evs))
                if run_hits > 0:
                    matches.append(
                        ErasureMatch(
                            store=store_cat,
                            record_type="inbox_run" if store_cat == "inbox" else "run",
                            record_id=r.run_id,
                            flow_id=r.flow_id,
                            location="run.outputs/metadata",
                            action="redact",
                            match_count=run_hits,
                        )
                    )
                if ev_hits > 0:
                    matches.append(
                        ErasureMatch(
                            store=store_cat,
                            record_type="inbox_events" if store_cat == "inbox" else "run_events",
                            record_id=r.run_id,
                            flow_id=r.flow_id,
                            location="events.data",
                            action="redact",
                            match_count=ev_hits,
                        )
                    )

        # Checkpoints (v1/flow checkpoints)
        cp_runs = await self.storage.checkpoints.list_runs()
        seen_cp_missions: set[str] = set()
        for cp in cp_runs:
            mid = cp.get("mission_id")
            if not mid or mid in seen_cp_missions:
                continue
            seen_cp_missions.add(mid)
            state = await self.storage.checkpoints.load_latest_checkpoint(mid)
            hits = _count_matches(state, pattern)
            if hits > 0:
                matched_checkpoints.append(mid)
                matches.append(
                    ErasureMatch(
                        store="runs",
                        record_type="checkpoint",
                        record_id=mid,
                        location="checkpoint.state",
                        action="delete",
                        match_count=hits,
                    )
                )

        # Review items
        rev_store = review_store_for(self.storage)
        for rd in await rev_store.items.list():
            hits = _count_matches(
                {k: rd.get(k) for k in ("input_text", "output_text", "corrected_output", "note")},
                pattern,
            )
            if hits > 0:
                matched_reviews.append(rd)
                matches.append(
                    ErasureMatch(
                        store="runs",
                        record_type="review_item",
                        record_id=str(rd.get("id") or ""),
                        flow_id=rd.get("flow_id"),
                        location="review_item",
                        action="redact",
                        match_count=hits,
                    )
                )

        # 3. Knowledge Base documents & chunks
        kb_store = knowledge_store_for(self.storage)
        for kb in await kb_store.list_kbs():
            for doc in await kb_store.list_docs(kb.id):
                doc_hits = _count_matches(doc.filename, pattern) + _count_matches(doc.quarantine_reason, pattern)
                chunks = await kb_store.chunks.get(kb.id, doc.id)
                chunk_hits = sum(_count_matches(c.text, pattern) for c in chunks)
                total_doc_hits = doc_hits + chunk_hits
                if total_doc_hits > 0:
                    matched_kb_docs.append((kb.id, doc.id))
                    matches.append(
                        ErasureMatch(
                            store="kb",
                            record_type="kb_document",
                            record_id=doc.id,
                            kb_id=kb.id,
                            location=f"kb:{kb.id}/doc:{doc.id}",
                            action="delete",
                            match_count=total_doc_hits,
                        )
                    )

        # 4. Pack data (installed packs, prompt templates, pack flowtests)
        pstore = pack_store_for(self.storage)
        for pack in await pstore.list_packs():
            hits = (
                _count_matches(pack.setup, pattern)
                + _count_matches(pack.history, pattern)
                + _count_matches(pack.manifest, pattern)
                + _count_matches(pack.items, pattern)
            )
            if hits > 0:
                matched_packs.append(pack)
                matches.append(
                    ErasureMatch(
                        store="pack_data",
                        record_type="installed_pack",
                        record_id=pack.id,
                        location="pack.setup/manifest",
                        action="redact",
                        match_count=hits,
                    )
                )

        for tpl in await pstore.list_templates():
            hits = _count_matches(tpl.text, pattern) + _count_matches(tpl.name, pattern)
            if hits > 0:
                matched_templates.append(tpl)
                matches.append(
                    ErasureMatch(
                        store="pack_data",
                        record_type="prompt_template",
                        record_id=tpl.id,
                        location="template.text",
                        action="redact",
                        match_count=hits,
                    )
                )

        ft_store = flowtests_store_for(self.storage)
        for raw_case in await ft_store.cases.list():
            hits = _count_matches(
                {k: raw_case.get(k) for k in ("input", "fixtures", "mock_responses", "expectations", "notes", "name")},
                pattern,
            )
            if hits > 0:
                matched_test_cases.append(raw_case)
                matches.append(
                    ErasureMatch(
                        store="pack_data",
                        record_type="flow_test_case",
                        record_id=str(raw_case.get("id") or ""),
                        flow_id=raw_case.get("flow_id"),
                        location="flow_test_case",
                        action="redact",
                        match_count=hits,
                    )
                )

        for raw_srun in await ft_store.runs.list():
            hits = _count_matches(raw_srun.get("results"), pattern)
            if hits > 0:
                matched_suite_runs.append(raw_srun)
                matches.append(
                    ErasureMatch(
                        store="pack_data",
                        record_type="flow_test_run",
                        record_id=str(raw_srun.get("id") or ""),
                        flow_id=raw_srun.get("flow_id"),
                        location="flow_test_run.results",
                        action="redact",
                        match_count=hits,
                    )
                )

        by_store = {"runs": 0, "inbox": 0, "kb": 0, "pack_data": 0}
        for m in matches:
            by_store[m.store] = by_store.get(m.store, 0) + 1

        return {
            "matches": matches,
            "by_store": by_store,
            "matched_runs": matched_runs,
            "matched_checkpoints": matched_checkpoints,
            "matched_reviews": matched_reviews,
            "matched_kb_docs": matched_kb_docs,
            "matched_packs": matched_packs,
            "matched_templates": matched_templates,
            "matched_test_cases": matched_test_cases,
            "matched_suite_runs": matched_suite_runs,
        }

    async def preview(self, identifier: str) -> ErasurePreview:
        pattern, token_ids, unreadable, _ = await self._matcher(identifier)
        digest = salted_identifier_hash(identifier, self.master_key)
        scan = await self._scan(pattern)
        return ErasurePreview(
            identifier_sha256=digest,
            total_matches=len(scan["matches"]),
            by_store=scan["by_store"],
            matches=scan["matches"],
            pii_tokens_matched=len(token_ids),
            pii_tokens_unreadable=unreadable,
        )

    async def execute(
        self,
        identifier: str,
        *,
        actor: str = "local-admin",
        source: str = "api",
    ) -> ErasureResult:
        pattern, token_ids, _, vault = await self._matcher(identifier)
        digest = salted_identifier_hash(identifier, self.master_key)
        scan = await self._scan(pattern)
        total_items = len(scan["matches"])
        by_store = dict(scan["by_store"])
        audit_msg = f"erasure performed, {total_items} items"

        # Audit BEFORE applying deletions/redactions (fail closed if audit is unavailable).
        # Never store or log the raw identifier.
        audit_seq: Optional[int] = None
        if self.audit is not None:
            entry = await self.audit.record(
                "erasure.perform",
                "erasure",
                f"erasure_{digest[:16]}",
                outcome="ok",
                actor=actor,
                source=source,
                details={
                    "message": audit_msg,
                    "items_erased": total_items,
                    "identifier_sha256": digest,
                    "stores": by_store,
                },
            )
            audit_seq = entry.get("seq")

        # 1 & 2. Redact matched runs & inbox runs + their events
        for _, run_rec, evs in scan["matched_runs"]:
            new_outputs, _ = _redact_value(run_rec.outputs, pattern)
            new_error, _ = _redact_value(run_rec.error, pattern)
            new_snap, _ = _redact_value(run_rec.flow_snapshot, pattern)
            new_started, _ = _redact_value(run_rec.started_by, pattern)
            new_mname, _ = _redact_value(run_rec.mission_name, pattern)
            await self.storage.runs.put(
                run_rec.model_copy(
                    update={
                        "outputs": new_outputs,
                        "error": new_error,
                        "flow_snapshot": new_snap,
                        "started_by": new_started,
                        "mission_name": new_mname,
                    }
                )
            )
            if evs and hasattr(self.storage.events, "replace_run_events"):
                new_evs = []
                changed = False
                for ev in evs:
                    nd, cnt = _redact_value(ev.data, pattern)
                    if cnt > 0:
                        changed = True
                        new_evs.append(ev.model_copy(update={"data": nd}))
                    else:
                        new_evs.append(ev)
                if changed:
                    await self.storage.events.replace_run_events(run_rec.run_id, new_evs)

        # Checkpoints
        for mid in scan["matched_checkpoints"]:
            if hasattr(self.storage.checkpoints, "delete_run"):
                await self.storage.checkpoints.delete_run(mid)

        # Review items
        rev_store = review_store_for(self.storage)
        for rd in scan["matched_reviews"]:
            rid = rd.get("id")
            if rid:
                def _redact_review(doc: Dict[str, Any]) -> Dict[str, Any]:
                    out = dict(doc)
                    for k in ("input_text", "output_text", "corrected_output", "note"):
                        if k in out and out[k] is not None:
                            out[k], _ = _redact_value(out[k], pattern)
                    return out

                await rev_store.items.update(rid, _redact_review)

        # 3. KB documents + chunks
        kb_store = knowledge_store_for(self.storage)
        for kb_id, doc_id in scan["matched_kb_docs"]:
            await kb_store.delete_doc(kb_id, doc_id)

        # 4. Pack data
        pstore = pack_store_for(self.storage)
        for pack in scan["matched_packs"]:
            ns, _ = _redact_value(pack.setup, pattern)
            nh, _ = _redact_value(pack.history, pattern)
            nm, _ = _redact_value(pack.manifest, pattern)
            ni, _ = _redact_value(pack.items, pattern)
            await pstore.put_pack(
                pack.model_copy(update={"setup": ns, "history": nh, "manifest": nm, "items": ni})
            )

        for tpl in scan["matched_templates"]:
            nt, _ = _redact_value(tpl.text, pattern)
            nn, _ = _redact_value(tpl.name, pattern)
            await pstore.put_template(tpl.model_copy(update={"text": nt, "name": nn}))

        ft_store = flowtests_store_for(self.storage)
        for raw_case in scan["matched_test_cases"]:
            cid = raw_case.get("id")
            if cid:
                def _redact_case(doc: Dict[str, Any]) -> Dict[str, Any]:
                    out = dict(doc)
                    for k in ("input", "fixtures", "mock_responses", "expectations", "notes", "name"):
                        if k in out and out[k] is not None:
                            out[k], _ = _redact_value(out[k], pattern)
                    return out

                await ft_store.cases.update(cid, _redact_case)

        for raw_srun in scan["matched_suite_runs"]:
            sid = raw_srun.get("id")
            if sid:
                def _redact_srun(doc: Dict[str, Any]) -> Dict[str, Any]:
                    out = dict(doc)
                    if "results" in out and out["results"] is not None:
                        out["results"], _ = _redact_value(out["results"], pattern)
                    return out

                await ft_store.runs.update(sid, _redact_srun)

        # 5. The PII token vault records themselves (after the redactions above, so nothing still points at them):
        # tokens left in older backups can no longer be turned back into the value.
        tokens_deleted = await vault.forget(token_ids) if (vault is not None and token_ids) else 0

        logger.info("Erasure completed: items=%d pii_tokens=%d digest=%s", total_items, tokens_deleted, digest[:12])
        return ErasureResult(
            identifier_sha256=digest,
            items_erased=total_items,
            by_store=by_store,
            audit_seq=audit_seq,
            audit_message=audit_msg,
            pii_tokens_deleted=tokens_deleted,
        )
