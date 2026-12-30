"""Milestone 6.3 tests: Data map, compliance report (HTML+PDF), retention, and right-to-erasure (MOCK)."""

from __future__ import annotations

import datetime as _dt
import io
import json
import logging
import time

import pytest
from pypdf import PdfReader

from agentos.governance.audit import AuditLog, audit_anchor_for, audit_store_for
from agentos.storage.backup import create_backup
from agentos.governance.compliance import (
    AUDIT_EVIDENCE_DISCLAIMER,
    ErasureService,
    RetentionPolicy,
    RetentionService,
    RetentionSettings,
    build_compliance_report,
    build_data_map,
    compliance_store_for,
    data_map_to_csv,
    data_map_to_json,
    render_report_html,
    render_report_pdf,
)
from agentos.governance.compliance.models import FlowRetentionOverride
from agentos.engine.flows.policy import SecurityPolicy
from agentos.builder.flowtests.models import CaseResult, SuiteRun, TestCase
from agentos.builder.flowtests.store import flowtests_store_for
from agentos.integrations.knowledge.service import KnowledgeService
from agentos.packs.store import InstalledPack, PromptTemplate, pack_store_for
from agentos.governance.review.models import ReviewItem
from agentos.governance.review.store import review_store_for
from agentos.security.vault import MasterKey
from agentos.storage import open_storage
from agentos.storage.models import DeploymentRecord, FlowRecord, RunRecord
from agentos.engine.triggers.scheduler import FlowScheduler, InProcessLeaderLock
from agentos.engine.queue.in_process import InProcessQueueBackend


async def _seed_published_flow(
    storage,
    flow_id: str,
    name: str,
    *,
    deploy_prod: bool = True,
    with_approval: bool = True,
    model_name: str = "groq/openai/gpt-oss-20b",
    recipient: str = "team@corp.local",
):
    nodes = {
        "hook": {"id": "hook", "type": "webhook_trigger", "config": {}},
        "triage": {
            "id": "triage",
            "type": "agent",
            "config": {"role": "Triager", "goal": "Summarize", "backstory": "Careful", "model": model_name, "tools": []},
        },
        "send": {
            "id": "send",
            "type": "send_email",
            "config": {},
            "pinned_args": {"to": recipient},
        },
    }
    edges = [{"source": "hook", "target": "triage", "arg_mapping": {"task": "payload"}}]
    if with_approval:
        nodes["gate"] = {
            "id": "gate",
            "type": "approval",
            "config": {"prompt": "Approve send", "approves": {"sink_node": "send", "args": ["body"]}},
        }
        edges.append({"source": "triage", "target": "gate", "arg_mapping": {"body": "output"}})
        edges.append({"source": "gate", "target": "send", "arg_mapping": {"body": "body"}})
    else:
        edges.append({"source": "triage", "target": "send", "arg_mapping": {"body": "output"}})

    draft = FlowRecord(id=flow_id, name=name, entrypoint="hook", nodes=nodes, edges=edges)
    await storage.flows.put_draft(draft)
    pub = await storage.flows.publish(
        flow_id,
        content_sha256="a" * 64,
        policy_hash="b" * 64,
        published_by="user_admin",
        change_note="initial compliance release",
    )
    if deploy_prod:
        await storage.deployments.set(
            DeploymentRecord(
                flow_id=flow_id,
                environment="production",
                version=pub.version,
                action="promote",
                deployed_by="user_admin",
                note="prod deploy",
            ),
            None,
        )
    return pub


@pytest.mark.asyncio
async def test_data_map_per_flow_org_wide_and_exports(tmp_path):
    storage = await open_storage(str(tmp_path), backend="file", vault_path=str(tmp_path / "vault.json"))
    try:
        await _seed_published_flow(storage, "flow_alpha", "Alpha Support", deploy_prod=True, with_approval=True)
        await _seed_published_flow(
            storage,
            "flow_beta",
            "=CMD|'/C calc'!A0",  # CSV formula injection test
            deploy_prod=False,
            with_approval=False,
            model_name="zai/glm-4.7-flash",
            recipient="ops@corp.local",
        )
        # Draft-only flow must not appear in published data map
        await storage.flows.put_draft(
            FlowRecord(
                id="draft_only",
                name="Draft",
                entrypoint="t",
                nodes={"t": {"id": "t", "type": "manual_trigger", "config": {}}},
                edges=[],
            )
        )

        policy = SecurityPolicy(internal_domains={"corp.local"})
        org = await build_data_map(storage, policy=policy, generated_at="2026-12-05T10:00:00+00:00")
        assert org.flow_count == 2
        assert org.entry_count == 2
        assert {f.flow_id for f in org.flows} == {"flow_alpha", "flow_beta"}

        alpha_entry = next(e for e in org.entries if e.flow_id == "flow_alpha")
        assert alpha_entry.in_production is True
        assert alpha_entry.destination == "team@corp.local"
        assert alpha_entry.label_integrity == "untrusted"
        assert alpha_entry.approval_required is True
        assert alpha_entry.models[0]["model"] == "groq/openai/gpt-oss-20b"
        assert alpha_entry.pii_note is not None  # 2.0 labels gap clearly noted

        beta_entry = next(e for e in org.entries if e.flow_id == "flow_beta")
        assert beta_entry.in_production is False
        assert beta_entry.label_integrity == "untrusted"
        assert beta_entry.approval_required is False

        # Per-flow filter
        per_flow = await build_data_map(storage, policy=policy, flow_id="flow_alpha", generated_at="2026-12-05T10:00:00+00:00")
        assert per_flow.flow_count == 1
        assert per_flow.entries[0].flow_id == "flow_alpha"

        # JSON & CSV exports
        js = json.loads(data_map_to_json(org))
        assert js["entry_count"] == 2
        csv_text = data_map_to_csv(org)
        assert "flow_id,flow_name,version" in csv_text
        assert "'=CMD|'/C calc'!A0" in csv_text
        assert "team@corp.local" in csv_text
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_compliance_report_deterministic_html_and_pdf(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    mk = MasterKey.load(path=home / "master.key", create=True)
    storage = await open_storage(str(tmp_path / "proj"), backend="file", vault_path=str(home / "vault.json"))
    try:
        audit = AuditLog(audit_store_for(storage), mk.key, anchor=audit_anchor_for(storage))
        await _seed_published_flow(storage, "flow_prod", "<script>alert(1)</script>Prod", deploy_prod=True)

        now = _dt.datetime.now(_dt.timezone.utc)
        run = RunRecord(
            run_id="run_rep_1",
            mission_name="flow_prod",
            flow_id="flow_prod",
            flow_version=1,
            status="failed",
            environment="production",
            created_at=now,
        )
        await storage.runs.put(run)
        await storage.events.append(
            "run_rep_1",
            "approval_decision",
            {"node_id": "gate", "approved": True, "channel": "ui", "decided_by": {"username": "alice", "user_id": "u1"}},
        )
        await storage.events.append(
            "run_rep_1",
            "tool_call_blocked",
            {"agent_node": "triage", "tool_name": "send_email", "arg": "to", "reason": "[send_email:to] requires trusted argument 'to'"},
        )
        await audit.record("user.role_change", "user", "u2", actor="admin", details={"from": "viewer", "to": "approver"})
        await audit.record("config.changed", "config", "agentos.config.yaml", actor="admin", details={"config_sha256": "c" * 64})
        await audit.record("flow.publish", "flow", "flow_prod", outcome="refused", actor="bob", details={"violated_rules": ["send.to"]})

        # Create a backup so backups_done is populated
        bkp_path = tmp_path / "bkp.tar.gz"
        await create_backup(
            project_path=str(tmp_path / "proj"),
            out_path=str(bkp_path),
            storage=storage,
            vault_path=str(home / "vault.json"),
            master_key_path=str(home / "master.key"),
        )

        since = (now - _dt.timedelta(days=1)).isoformat(timespec="seconds")
        until = (now + _dt.timedelta(days=1)).isoformat(timespec="seconds")
        gen = "2026-12-05T12:00:00+00:00"
        policy = SecurityPolicy(internal_domains={"corp.local"}, http_allowlist=["api.corp.local"])

        rep1 = await build_compliance_report(
            storage=storage, audit_log=audit, policy=policy, since=since, until=until, generated_at=gen
        )
        rep2 = await build_compliance_report(
            storage=storage, audit_log=audit, policy=policy, since=since, until=until, generated_at=gen
        )

        assert rep1.disclaimer == AUDIT_EVIDENCE_DISCLAIMER
        assert len(rep1.flows_in_production) == 1
        assert len(rep1.approvals) == 1
        assert rep1.approvals[0]["who"] == "alice"
        assert rep1.blocked_attempts_total == 2  # 1 runtime + 1 publish refused
        assert len(rep1.policy_and_rule_changes) >= 1
        assert len(rep1.user_and_role_changes) == 1
        assert rep1.audit_verification["status"] == "ok"
        assert len(rep1.backups_done) >= 1
        assert "soc2" in rep1.frameworks and "iso_27001" in rep1.frameworks
        assert "gdpr_art_30" in rep1.frameworks and "india_dpdp_2023" in rep1.frameworks

        html1 = render_report_html(rep1)
        html2 = render_report_html(rep2)
        assert html1 == html2
        assert "<script>alert(1)</script>" not in html1
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html1
        assert "NOT a formal certification" in html1

        pdf1 = render_report_pdf(rep1)
        pdf2 = render_report_pdf(rep2)
        assert pdf1 == pdf2
        assert pdf1.startswith(b"%PDF-1.4")
        reader = PdfReader(io.BytesIO(pdf1))
        extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
        assert "Compliance Evidence Report" in extracted
        assert "SOC 2 (CC6 / CC7 / CC8)" in extracted
        assert "GDPR Article 30" in extracted
        assert "India DPDP Act 2023" in extracted
        assert "NOT a formal certification" in extracted
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_retention_deletes_only_expired_and_preserves_audit_chain(tmp_path):
    mk = MasterKey.load(path=tmp_path / "master.key", create=True)
    storage = await open_storage(str(tmp_path / "proj"), backend="file", vault_path=str(tmp_path / "vault.json"))
    try:
        audit = AuditLog(audit_store_for(storage), mk.key, anchor=audit_anchor_for(storage))
        await audit.record("system.startup", "system", "server")

        now_ts = time.time()
        now_dt = _dt.datetime.fromtimestamp(now_ts, tz=_dt.timezone.utc)
        old_95d = now_dt - _dt.timedelta(days=95)
        fresh_10d = now_dt - _dt.timedelta(days=10)
        flow_12d = now_dt - _dt.timedelta(days=12)
        flow_3d = now_dt - _dt.timedelta(days=3)

        # Global default: 90 days for run data, 90 days for runs, 90 days for inbox
        # Override for flow_short: 7 days runs & run_data
        comp_store = compliance_store_for(storage)
        defaults = await comp_store.get_retention()
        assert defaults.global_policy.run_data_days == 90

        settings = RetentionSettings(
            enabled=True,
            sweep_interval_seconds=60,
            global_policy=RetentionPolicy(runs_days=90, run_data_days=90, inbox_messages_days=90, kb_documents_days=30),
            per_flow={"flow_short": FlowRetentionOverride(runs_days=7, run_data_days=7, inbox_messages_days=7)},
        )
        ret = RetentionService(storage, comp_store, audit_log=audit, clock=lambda: now_ts)
        await ret.update_settings(settings)

        # Seed runs: expired global (95d), fresh global (10d), expired per-flow (12d), fresh per-flow (3d), running (95d)
        for rid, fid, ts, trig, st in [
            ("run_old_global", "flow_std", old_95d, "manual", "succeeded"),
            ("run_fresh_global", "flow_std", fresh_10d, "manual", "succeeded"),
            ("run_old_short", "flow_short", flow_12d, "inbox", "succeeded"),
            ("run_fresh_short", "flow_short", flow_3d, "inbox", "succeeded"),
            ("run_still_running", "flow_std", old_95d, "manual", "running"),
        ]:
            await storage.runs.put(
                RunRecord(
                    run_id=rid,
                    mission_name=fid,
                    flow_id=fid,
                    flow_version=1,
                    status=st,
                    trigger=trig,
                    outputs={"out": f"out_{rid}"},
                    created_at=ts,
                )
            )
            await storage.events.append(rid, "run_started", {"inputs": {"msg": f"ev_{rid}"}})
            await storage.checkpoints.save_checkpoint(rid, 0, {"step": rid})

        # Seed KB docs: one 40 days old (expired under 30d), one 5 days old (kept)
        kb_svc = KnowledgeService.for_storage(storage)
        await kb_svc.create_kb(name="ret-kb", kb_id="ret-kb")
        old_doc = await kb_svc.upload("ret-kb", "old.txt", b"old knowledge content")
        fresh_doc = await kb_svc.upload("ret-kb", "fresh.txt", b"fresh knowledge content")
        # Backdate old_doc uploaded_at to 40 days ago
        await kb_svc.store.put_doc(old_doc.model_copy(update={"uploaded_at": now_ts - 40 * 86400}))

        # Run via FlowScheduler leader loop hook
        queue = InProcessQueueBackend(storage=storage)
        sched = FlowScheduler(storage, queue, leader_lock=InProcessLeaderLock())
        sched.retention_runner = ret
        res = await sched.retention_runner.run_if_due(now=now_ts)
        assert res is not None
        assert res.runs_deleted == 2
        assert res.kb_documents_deleted == 1

        # Exact deletion checks
        assert await storage.runs.get("run_old_global") is None
        assert await storage.runs.get("run_old_short") is None
        assert await storage.runs.get("run_fresh_global") is not None
        assert await storage.runs.get("run_fresh_short") is not None
        assert await storage.runs.get("run_still_running") is not None

        assert await storage.events.list("run_old_global") == []
        assert len(await storage.events.list("run_fresh_global")) == 1
        assert await storage.checkpoints.load_latest_checkpoint("run_old_global") is None

        assert await kb_svc.store.get_doc("ret-kb", old_doc.id) is None
        assert await kb_svc.store.get_doc("ret-kb", fresh_doc.id) is not None

        # Audit entries are kept and still verify cleanly
        verify = await audit.verify()
        assert verify["status"] == "ok"
        sweep_entry = await audit.last("retention.sweep")
        assert sweep_entry is not None
        assert sweep_entry["details"]["runs_deleted"] == 2
        assert sweep_entry["details"]["kb_documents_deleted"] == 1
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_erasure_finds_all_stores_removes_and_never_logs_identifier(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    mk = MasterKey.load(path=tmp_path / "master.key", create=True)
    storage = await open_storage(str(tmp_path / "proj"), backend="file", vault_path=str(tmp_path / "vault.json"))
    try:
        audit = AuditLog(audit_store_for(storage), mk.key, anchor=audit_anchor_for(storage))
        synth_email = "synthetic.person.9876@example.test"
        synth_phone = "+1-555-867-5309"
        synth_cid = "cust_synth_448822"

        # 1. Runs store (run, event, checkpoint, review item)
        await storage.runs.put(
            RunRecord(
                run_id="run_er_1",
                mission_name="support",
                flow_id="support",
                status="succeeded",
                trigger="manual",
                outputs={"summary": f"Handled {synth_cid}"},
            )
        )
        await storage.events.append("run_er_1", "run_started", {"inputs": {"email": synth_email, "phone": synth_phone}})
        await storage.events.append("run_er_1", "node_succeeded", {"outputs": {"contact": synth_email}})
        await storage.checkpoints.save_checkpoint("run_er_1", 0, {"customer": synth_cid})
        await review_store_for(storage).put_item(
            ReviewItem(
                flow_id="support",
                run_id="run_er_1",
                node_id="n1",
                input_text=f"Ticket for {synth_email}",
                output_text=f"Reply to {synth_cid}",
            )
        )

        # 2. Inbox store (inbox-triggered run + event)
        await storage.runs.put(
            RunRecord(
                run_id="run_inbox_er",
                mission_name="inbox_flow",
                flow_id="inbox_flow",
                status="succeeded",
                trigger="inbox",
                outputs={"note": f"Inbox {synth_cid}"},
            )
        )
        await storage.events.append(
            "run_inbox_er",
            "run_started",
            {"inputs": {"from": synth_email, "body": f"Please call {synth_phone} ({synth_cid})"}},
        )

        # 3. KB store (doc + chunks)
        kb_svc = KnowledgeService.for_storage(storage)
        await kb_svc.create_kb(name="er-kb", kb_id="er-kb")
        doc_email = await kb_svc.upload("er-kb", "customer-record.txt", f"Customer {synth_cid} email {synth_email} phone {synth_phone}".encode())
        doc_clean = await kb_svc.upload("er-kb", "clean.txt", b"Public FAQ document with no subject PII")

        # 4. Pack data store (installed pack, prompt template, flow test case & suite run)
        pstore = pack_store_for(storage)
        await pstore.put_pack(
            InstalledPack(
                id="pack_er",
                name="Pack ER",
                version="1.0.0",
                publisher="Test",
                sha256="c" * 64,
                setup={"contact": synth_email},
            )
        )
        await pstore.put_template(PromptTemplate(id="tpl_er", name="tpl", text=f"Escalate {synth_cid}", pack_id="pack_er"))
        ft_store = flowtests_store_for(storage)
        await ft_store.put_case(TestCase(id="tc_er", flow_id="support", name="case", input={"phone": synth_phone}))
        await ft_store.save_run(
            SuiteRun(
                id="sr_er",
                flow_id="support",
                target="draft",
                results=[CaseResult(case_id="tc_er", name="case", status="fail", error=synth_email)],
            )
        )

        svc = ErasureService(storage, audit_log=audit, master_key=mk.key)

        for ident in (synth_email, synth_phone, synth_cid):
            prev = await svc.preview(ident)
            assert prev.by_store["runs"] >= 1
            assert prev.by_store["inbox"] >= 1
            if ident == synth_email:
                assert prev.by_store["kb"] == 1
            assert prev.by_store["pack_data"] >= 1
            assert prev.total_matches >= 3

            res = await svc.execute(ident, actor="admin", source="api")
            assert res.items_erased == prev.total_matches
            assert f"erasure performed, {res.items_erased} items" == res.audit_message

            # Second preview must find zero occurrences
            after = await svc.preview(ident)
            assert after.total_matches == 0

        # Clean KB doc was untouched
        assert await kb_svc.store.get_doc("er-kb", doc_clean.id) is not None
        assert await kb_svc.store.get_doc("er-kb", doc_email.id) is None

        # Verify identifier NEVER appears in audit log or Python logs
        audit_jsonl = await audit.export_jsonl()
        for ident in (synth_email, synth_phone, synth_cid):
            assert ident not in audit_jsonl
            assert ident not in caplog.text

        # Audit chain still verifies cleanly
        assert (await audit.verify())["status"] == "ok"
    finally:
        await storage.close()


def test_retention_purges_what_a_send_review_shows():
    """A run parked for review carries the sent arguments in ``sinks``: expired run data must not keep them (MOCK)."""
    from agentos.governance.compliance.retention import _EVENT_PAYLOAD_KEYS, _purge_event_data

    data = {"node_id": "agent", "reason": "committed_sink_needs_review",
            "sinks": [{"tool_name": "send_email", "args": {"body": "ARG-CANARY"}}]}
    purged, changed = _purge_event_data(data, _EVENT_PAYLOAD_KEYS, "[expired by retention]")
    assert changed and "ARG-CANARY" not in str(purged)
    assert purged["reason"] == "committed_sink_needs_review"
