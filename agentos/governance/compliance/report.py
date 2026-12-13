"""Local Compliance Evidence Report generator (HTML + PDF + JSON) for Milestone 6.3.

Collects operational evidence from local storage and the tamper-evident audit chain:
- Period metadata & explicit non-certification disclaimer
- Flows and versions in production
- Approvals (who/when/decision/channel)
- Blocked attempts grouped by rule (runtime + publish-time)
- Policy and company-rule changes
- User and role changes + role inventory
- Audit chain verification result covering the period
- Backups done
- Security settings snapshot

Maps evidence to SOC 2 (CC6/CC7/CC8), ISO 27001 Annex A (access, logging, change management),
GDPR Article 30 (Record of Processing Activities), and India DPDP Act 2023 (notice, purpose, retention).
"""

from __future__ import annotations

import datetime as _dt
import html
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from agentos.__version__ import __version__
from agentos.governance.compliance.datamap import build_data_map
from agentos.governance.compliance.models import ComplianceReportData
from agentos.governance.compliance.pdf import PdfBuilder
from agentos.governance.compliance.store import compliance_store_for
from agentos.storage.system_settings import get_system_settings_cache, is_offline_mode
from agentos.engine.flows.policy import SecurityPolicy

AUDIT_EVIDENCE_DISCLAIMER = (
    "EVIDENCE NOTICE: This report was generated locally from AgentOS operational records to provide "
    "evidence supporting an audit. It is NOT a formal certification, attestation, or legal compliance determination."
)

_SINK_VIOLATION_RE = re.compile(r"^\[([^:\]]+:[^\]]+)\]")
_SECURITY_ERROR_TYPES = (
    "SinkRuleViolationError",
    "PinnedArgumentOverrideError",
    "SSRFBlockedError",
    "SinkArgumentRejected",
    "BudgetExceeded",
    "RunLimitExceeded",
)

_POLICY_ACTION_PREFIXES = (
    "config.",
    "pack.policy.",
    "pack.trust.",
    "system.settings",
    "sandbox.settings",
    "budget",
    "budgets.",
    "provider.billing",
    "alert.",
    "alerts.",
    "retention.",
    "flow.env_settings",
    "flow.approval_settings",
    "company_rule.",
)

_USER_ACTION_PREFIXES = (
    "user.",
    "token.",
    "legacy_token.",
)


def _parse_iso(ts: Any, *, end_of_day: bool = False) -> Optional[_dt.datetime]:
    if ts is None:
        return None
    if isinstance(ts, _dt.datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=_dt.timezone.utc)
    if isinstance(ts, (int, float)):
        return _dt.datetime.fromtimestamp(float(ts), tz=_dt.timezone.utc)
    if not isinstance(ts, str):
        return None
    s = ts.strip()
    if not s:
        return None
    if len(s) == 10 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        s = f"{s}T23:59:59.999999+00:00" if end_of_day else f"{s}T00:00:00+00:00"
    try:
        dt = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def _in_period(ts: Any, since_dt: _dt.datetime, until_dt: _dt.datetime) -> bool:
    dt = _parse_iso(ts)
    if dt is None:
        return False
    return since_dt <= dt <= until_dt


def _iso(ts: Any) -> str:
    dt = _parse_iso(ts)
    return dt.isoformat(timespec="seconds") if dt else ""


def _rule_label_from_event(ev: Any) -> Optional[str]:
    d = ev.data or {}
    if ev.type in ("tool_call_blocked", "tool_call_rejected"):
        reason = str(d.get("reason") or "")
        m = _SINK_VIOLATION_RE.match(reason)
        if m:
            return m.group(1)
        tool = d.get("tool_name") or "tool"
        arg = d.get("arg")
        return f"{tool}:{arg}" if arg else f"{tool}:blocked"
    if ev.type == "node_failed":
        err = str(d.get("error") or "")
        if err == "rejected_by_operator":
            return None
        info = d.get("error_info") or {}
        etype = d.get("error_type") or info.get("error_type") or ""
        m = _SINK_VIOLATION_RE.match(err)
        if m:
            return m.group(1)
        if etype in _SECURITY_ERROR_TYPES:
            return str(etype)
    return None


async def build_compliance_report(
    *,
    storage: Any,
    audit_log: Any = None,
    policy: Optional[SecurityPolicy] = None,
    access_service: Any = None,
    sandbox_service: Any = None,
    separation_of_duties: bool = False,
    since: Optional[str] = None,
    until: Optional[str] = None,
    generated_at: Optional[str] = None,
    mode: Optional[str] = None,
) -> ComplianceReportData:
    """Gather all local evidence for [since, until] and map to compliance frameworks."""
    now_dt = _parse_iso(generated_at) or _dt.datetime.now(_dt.timezone.utc)
    until_dt = _parse_iso(until, end_of_day=True) or now_dt
    since_dt = _parse_iso(since, end_of_day=False) or (until_dt - _dt.timedelta(days=30))
    if since_dt > until_dt:
        since_dt, until_dt = until_dt, since_dt

    policy = policy or SecurityPolicy()
    comp_store = compliance_store_for(storage)
    retention_settings = await comp_store.get_retention()

    if mode is None:
        mode = "platform" if getattr(storage, "backend", "file") == "mongo" else "standalone"

    # ------------------------------------------------------------------ 1. Flows in production
    flows_in_prod: List[Dict[str, Any]] = []
    if getattr(storage, "flows", None) is not None:
        for f in sorted(await storage.flows.list_flows(), key=lambda x: x.id):
            dep = None
            if getattr(storage, "deployments", None) is not None:
                dep = await storage.deployments.get(f.id, "production")
            if dep is None:
                continue
            ver_rec = await storage.flows.get_version(f.id, dep.version)
            flows_in_prod.append({
                "flow_id": f.id,
                "flow_name": (ver_rec.name if ver_rec else f.name) or f.id,
                "version": dep.version,
                "published_at": _iso(ver_rec.published_at) if ver_rec else None,
                "published_by": ver_rec.published_by if ver_rec else None,
                "deployed_at": _iso(dep.deployed_at),
                "deployed_by": dep.deployed_by,
                "content_sha256": ver_rec.content_sha256 if ver_rec else None,
                "policy_hash": ver_rec.policy_hash if ver_rec else None,
                "change_note": (ver_rec.change_note if ver_rec else None) or dep.note or "",
            })

    # ------------------------------------------------------------------ 2. Approvals & blocked attempts from runs
    approvals: List[Dict[str, Any]] = []
    rule_counts: Dict[str, Dict[str, Any]] = {}
    blocked_total = 0

    def _add_block(rule: str, source_kind: str, flow_id: str, ref_id: str, ts_str: str) -> None:
        nonlocal blocked_total
        blocked_total += 1
        bucket = rule_counts.setdefault(
            rule,
            {"rule": rule, "source": source_kind, "count": 0, "flows": set(), "last_ts": ts_str},
        )
        bucket["count"] += 1
        if flow_id:
            bucket["flows"].add(flow_id)
        if ts_str and ts_str > (bucket.get("last_ts") or ""):
            bucket["last_ts"] = ts_str

    runs = await storage.runs.list(limit=10_000)
    for r in runs:
        if r.trigger == "test":
            continue
        events = await storage.events.list(r.run_id, after_seq=0)
        for ev in events:
            if not _in_period(ev.ts, since_dt, until_dt):
                continue
            d = ev.data or {}
            if ev.type == "approval_decision":
                by = d.get("decided_by") or {}
                approvals.append({
                    "when": _iso(ev.ts),
                    "who": str(by.get("username") or by.get("user_id") or "unknown"),
                    "user_id": by.get("user_id"),
                    "channel": str(d.get("channel") or by.get("via") or "ui"),
                    "decision": "approved" if d.get("approved", d.get("decision")) in (True, "approve", "approved") else "rejected",
                    "flow_id": r.flow_id or r.mission_name,
                    "flow_version": r.flow_version,
                    "run_id": r.run_id,
                    "node_id": d.get("node_id"),
                    "source": "run_event",
                })
            else:
                rule = _rule_label_from_event(ev)
                if rule:
                    _add_block(rule, "runtime", r.flow_id or r.mission_name, r.run_id, _iso(ev.ts))

    # ------------------------------------------------------------------ 3. Audit entries in period
    audit_verification: Dict[str, Any] = {
        "status": "unavailable",
        "entries_checked": 0,
        "first_broken_seq": None,
        "reason": "Audit log not configured",
        "period_entries_count": 0,
        "period_seq_range": None,
        "verification_scope": "full_chain_covering_period",
    }
    policy_changes: List[Dict[str, Any]] = []
    user_changes: List[Dict[str, Any]] = []
    audit_backups: List[Dict[str, Any]] = []
    erasure_count = 0
    erasure_items_total = 0
    has_company_rule_entries = False

    if audit_log is not None:
        v_res = await audit_log.verify()
        all_entries = await audit_log.entries()
        period_entries = [e for e in all_entries if _in_period(e.get("ts"), since_dt, until_dt)]
        outcomes = {"ok": 0, "refused": 0, "failed": 0}
        for e in period_entries:
            outc = e.get("outcome", "ok")
            if outc in outcomes:
                outcomes[outc] += 1
        seq_range = (
            [period_entries[0]["seq"], period_entries[-1]["seq"]] if period_entries else None
        )
        audit_verification = {
            **v_res,
            "period_entries_count": len(period_entries),
            "period_seq_range": seq_range,
            "period_outcomes": outcomes,
            "verification_scope": "full_chain_covering_period",
        }

        for e in period_entries:
            act = str(e.get("action") or "")
            outc = str(e.get("outcome") or "ok")
            det = e.get("details") or {}
            tgt = e.get("target") or {}
            ts_str = _iso(e.get("ts"))

            if act == "flow.publish" and outc == "refused":
                rules = det.get("violated_rules") or [det.get("reason") or "publish_refused"]
                for rname in rules:
                    _add_block(f"publish:{rname}", "publish_gate", str(tgt.get("id") or ""), str(e.get("seq")), ts_str)

            if act.startswith("company_rule."):
                has_company_rule_entries = True

            if any(act.startswith(pfx) for pfx in _POLICY_ACTION_PREFIXES):
                policy_changes.append({
                    "seq": e.get("seq"),
                    "ts": ts_str,
                    "actor": e.get("actor"),
                    "source": e.get("source"),
                    "action": act,
                    "target": f"{tgt.get('type')}:{tgt.get('id')}",
                    "outcome": outc,
                    "details": det,
                })

            if any(act.startswith(pfx) for pfx in _USER_ACTION_PREFIXES):
                user_changes.append({
                    "seq": e.get("seq"),
                    "ts": ts_str,
                    "actor": e.get("actor"),
                    "source": e.get("source"),
                    "action": act,
                    "target": f"{tgt.get('type')}:{tgt.get('id')}",
                    "outcome": outc,
                    "details": det,
                })

            if act == "approval.decide" and outc == "refused":
                approvals.append({
                    "when": ts_str,
                    "who": str(e.get("actor") or "unknown"),
                    "channel": str(det.get("channel") or e.get("source") or "api"),
                    "decision": f"refused ({det.get('reason') or 'refused'})",
                    "flow_id": det.get("flow_id"),
                    "run_id": tgt.get("id"),
                    "node_id": det.get("node_id"),
                    "source": "audit_refused",
                })

            if act == "backup.create":
                audit_backups.append({
                    "id": f"audit:{e.get('seq')}",
                    "created_at": ts_str,
                    "actor": e.get("actor"),
                    "outcome": outc,
                    "details": det,
                    "source": "audit",
                })

            if act == "erasure.perform" and outc == "ok":
                erasure_count += 1
                erasure_items_total += int(det.get("items_erased") or 0)

    approvals.sort(key=lambda a: (a.get("when") or "", str(a.get("run_id") or "")))
    blocked_list = sorted(
        (
            {
                "rule": v["rule"],
                "source": v["source"],
                "count": v["count"],
                "flows": sorted(v["flows"]),
                "last_ts": v["last_ts"],
            }
            for v in rule_counts.values()
        ),
        key=lambda x: (-x["count"], x["rule"]),
    )

    company_rule_note = (
        "Company-rule changes recorded from audit entries."
        if has_company_rule_entries
        else "No company-rule entries in period (Milestone 6.1 company_rules is not enabled in this 2.0 baseline)."
    )

    # ------------------------------------------------------------------ 4. User inventory (redacted)
    user_inventory: List[Dict[str, Any]] = []
    role_counts: Dict[str, int] = {}
    legacy_token_enabled: Optional[bool] = None
    if access_service is not None:
        for u in await access_service.list_users():
            pub = access_service.public_user(u)
            user_inventory.append({
                "id": pub["id"],
                "username": pub["username"],
                "role": pub["role"],
                "disabled": pub["disabled"],
                "created_at": pub["created_at"],
            })
            if not pub["disabled"]:
                role_counts[pub["role"]] = role_counts.get(pub["role"], 0) + 1
        try:
            legacy_token_enabled = not await access_service.legacy_token_disabled(max_age_s=0)
        except Exception:
            legacy_token_enabled = None

    # ------------------------------------------------------------------ 5. Backups done
    backups_done: List[Dict[str, Any]] = []
    seen_backup_ids: set[str] = set()
    for b in await comp_store.list_backups():
        if _in_period(b.created_at, since_dt, until_dt):
            item = b.model_dump(mode="json")
            item["source"] = "backup_history"
            backups_done.append(item)
            seen_backup_ids.add(b.archive_name)
    for ab in audit_backups:
        backups_done.append(ab)
    # Also inspect managed .agentos/backups directory in File mode
    if getattr(storage, "location", None):
        bdir = Path(storage.location) / ".agentos" / "backups"
        if bdir.is_dir():
            for p in sorted(bdir.iterdir(), key=lambda x: x.name):
                if p.is_file() and p.name.endswith((".tar.gz", ".agosbkp", ".bak")) and p.name not in seen_backup_ids:
                    mtime = _dt.datetime.fromtimestamp(p.stat().st_mtime, tz=_dt.timezone.utc)
                    if since_dt <= mtime <= until_dt:
                        backups_done.append({
                            "id": f"file:{p.name}",
                            "created_at": mtime.isoformat(timespec="seconds"),
                            "archive_name": p.name,
                            "size_bytes": p.stat().st_size,
                            "encrypted": p.name.endswith(".agosbkp"),
                            "source": "backups_dir",
                        })

    # ------------------------------------------------------------------ 6. Security settings snapshot
    sys_settings = None
    if getattr(storage, "system_settings", None) is not None:
        try:
            sys_settings = await storage.system_settings.get()
        except Exception:
            sys_settings = get_system_settings_cache()
    else:
        sys_settings = get_system_settings_cache()

    sandbox_snapshot: Dict[str, Any] = {}
    if sandbox_service is not None:
        try:
            sb = await sandbox_service.get_settings()
            sandbox_snapshot = sb.flat() if hasattr(sb, "flat") else sb.model_dump(mode="json")
        except Exception:
            sandbox_snapshot = {}

    security_snapshot: Dict[str, Any] = {
        "security_policy": {
            "internal_domains": sorted(policy.internal_domains),
            "http_allowlist": sorted(policy.http_allowlist),
            "allowlist_names": sorted((policy.allowlists or {}).keys()),
            "allow_declassified_for_destructive": bool(policy.allow_declassified_for_destructive),
            "github_repos": sorted((policy.github_repos or {}).keys()),
        },
        "system_settings": {
            "offline_mode": bool(sys_settings.offline_mode or is_offline_mode()),
            "confidential_local_only": bool(sys_settings.confidential_local_only),
            "trusted_private_hosts": list(sys_settings.trusted_private_hosts),
        },
        "sandbox": sandbox_snapshot,
        "access": {
            "separation_of_duties": bool(separation_of_duties),
            "legacy_token_enabled": legacy_token_enabled,
            "active_users_by_role": role_counts,
        },
        "retention": retention_settings.model_dump(mode="json"),
    }

    # ------------------------------------------------------------------ 7. Data Map summary
    data_map = await build_data_map(
        storage,
        policy=policy,
        generated_at=now_dt.isoformat(timespec="seconds"),
    )
    data_map_summary = {
        "published_flows_mapped": data_map.flow_count,
        "destination_mappings": data_map.entry_count,
        "confidentiality_levels": sorted({e.label_confidentiality for e in data_map.entries}),
        "destinations": sorted({e.destination for e in data_map.entries}),
        "models_used": sorted({m["model"] for e in data_map.entries for m in e.models}),
        "approval_gated_destinations": sum(1 for e in data_map.entries if e.approval_required),
    }

    erasure_summary = {
        "erasure_requests_in_period": erasure_count,
        "total_items_erased_in_period": erasure_items_total,
        "identifier_storage": "salted/keyed SHA-256 digest only (identifiers never logged or audited)",
        "backup_note": "Historical backup archives still contain backed-up snapshots until expired by backup retention.",
    }

    retention_summary = {
        "enabled": retention_settings.enabled,
        "sweep_interval_seconds": retention_settings.sweep_interval_seconds,
        "global_policy": retention_settings.global_policy.model_dump(mode="json"),
        "per_flow_count": len(retention_settings.per_flow),
        "last_sweep_at": _iso(retention_settings.last_sweep_at) if retention_settings.last_sweep_at else None,
    }

    # ------------------------------------------------------------------ 8. Framework mappings
    frameworks = {
        "soc2": {
            "title": "SOC 2 Trust Services Criteria (Evidence Mapping)",
            "note": "Operational evidence mapped to CC6, CC7, CC8; not a SOC 2 Type I/II attestation.",
            "CC6_access_controls": {
                "active_users_by_role": role_counts,
                "user_and_role_changes_count": len(user_changes),
                "separation_of_duties": bool(separation_of_duties),
                "legacy_token_enabled": legacy_token_enabled,
                "approvals_recorded": len(approvals),
            },
            "CC7_system_operations_monitoring": {
                "audit_chain_status": audit_verification.get("status"),
                "audit_entries_in_period": audit_verification.get("period_entries_count", 0),
                "blocked_attempts_total": blocked_total,
                "blocked_rules_count": len(blocked_list),
                "backups_recorded": len(backups_done),
            },
            "CC8_change_management": {
                "production_flows_count": len(flows_in_prod),
                "policy_and_rule_changes_count": len(policy_changes),
            },
        },
        "iso_27001": {
            "title": "ISO/IEC 27001 Annex A Controls (Evidence Mapping)",
            "note": "Operational evidence for Annex A access, logging, and change management; not an ISO 27001 certificate.",
            "access_control": {
                "users_total": len(user_inventory),
                "role_changes_in_period": len(user_changes),
                "separation_of_duties": bool(separation_of_duties),
                "approvals_in_period": len(approvals),
            },
            "logging_and_monitoring": {
                "audit_chain_status": audit_verification.get("status"),
                "entries_checked": audit_verification.get("entries_checked", 0),
                "period_entries_count": audit_verification.get("period_entries_count", 0),
                "blocked_attempts_by_rule": blocked_list,
            },
            "change_management": {
                "production_versions": [
                    {"flow_id": f["flow_id"], "version": f["version"], "content_sha256": f["content_sha256"]}
                    for f in flows_in_prod
                ],
                "policy_changes_in_period": len(policy_changes),
            },
        },
        "gdpr_art_30": {
            "title": "GDPR Article 30 -- Record of Processing Activities (RoPA)",
            "note": "Operational processing inventory derived from published flows, retention policies, and erasure logs.",
            "processing_activities": [
                {
                    "flow_id": e.flow_id,
                    "flow_name": e.flow_name,
                    "version": e.version,
                    "data_sources": e.data_sources,
                    "data_classification": e.label_confidentiality,
                    "pii_types": e.pii_types,
                    "recipients_destinations": e.destination,
                    "models_processors": [m["model"] for m in e.models],
                    "safeguards": {
                        "integrity": e.label_integrity,
                        "approval_required": e.approval_required,
                        "declassifiers": [d["node_type"] for d in e.declassifiers],
                    },
                }
                for e in data_map.entries
            ],
            "retention_schedule": retention_summary,
            "erasure_summary": erasure_summary,
        },
        "india_dpdp_2023": {
            "title": "India Digital Personal Data Protection (DPDP) Act 2023",
            "note": "Operational evidence mapped to Notice, Purpose Limitation, and Retention/Erasure duties.",
            "notice": {
                "data_sources_inventoried": sorted({s for e in data_map.entries for s in e.data_sources}),
                "coverage_note": "End-user consent/notice collection UI is external to the workflow engine; flows document inbound data sources and classifications.",
            },
            "purpose": {
                "production_flows_count": len(flows_in_prod),
                "pinned_and_allowlisted_controls": {
                    "internal_domains": sorted(policy.internal_domains),
                    "http_allowlist": sorted(policy.http_allowlist),
                    "blocked_policy_attempts": blocked_total,
                },
            },
            "retention": {
                "default_run_data_days": retention_settings.global_policy.run_data_days,
                "retention_summary": retention_summary,
                "erasure_summary": erasure_summary,
            },
        },
    }

    return ComplianceReportData(
        disclaimer=AUDIT_EVIDENCE_DISCLAIMER,
        period={
            "since": since_dt.isoformat(timespec="seconds"),
            "until": until_dt.isoformat(timespec="seconds"),
            "generated_at": now_dt.isoformat(timespec="seconds"),
            "mode": mode,
            "agentos_version": __version__,
        },
        flows_in_production=flows_in_prod,
        approvals=approvals,
        blocked_attempts_by_rule=blocked_list,
        blocked_attempts_total=blocked_total,
        policy_and_rule_changes=policy_changes,
        company_rule_note=company_rule_note,
        user_and_role_changes=user_changes,
        user_inventory=user_inventory,
        audit_verification=audit_verification,
        backups_done=backups_done,
        security_settings_snapshot=security_snapshot,
        retention_summary=retention_summary,
        erasure_summary=erasure_summary,
        data_map_summary=data_map_summary,
        frameworks=frameworks,
    )


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def render_report_html(report: ComplianceReportData) -> str:
    """Render deterministic, self-contained, XSS-safe HTML compliance evidence report."""
    p = report.period
    av = report.audit_verification
    fw = report.frameworks

    def _rows(items: List[List[str]]) -> str:
        return "".join(
            "<tr>" + "".join(f"<td>{_esc(cell)}</td>" for cell in row) + "</tr>"
            for row in items
        )

    prod_rows = _rows([
        [
            f"{f.get('flow_name') or f['flow_id']} ({f['flow_id']})",
            f"v{f['version']}",
            f.get("deployed_by") or f.get("published_by") or "-",
            f.get("deployed_at") or f.get("published_at") or "-",
            (f.get("content_sha256") or "")[:16],
            f.get("change_note") or "",
        ]
        for f in report.flows_in_production
    ]) or '<tr><td colspan="6">No flows currently deployed to production.</td></tr>'

    app_rows = _rows([
        [a.get("when", ""), a.get("who", ""), a.get("decision", ""), a.get("channel", ""),
         a.get("flow_id") or "", a.get("run_id") or "", a.get("node_id") or ""]
        for a in report.approvals
    ]) or '<tr><td colspan="7">No approval decisions recorded in this period.</td></tr>'

    blk_rows = _rows([
        [b["rule"], b["source"], str(b["count"]), ", ".join(b["flows"]), b.get("last_ts") or ""]
        for b in report.blocked_attempts_by_rule
    ]) or '<tr><td colspan="5">No blocked attempts recorded in this period.</td></tr>'

    pol_rows = _rows([
        [str(c.get("seq", "")), c.get("ts", ""), c.get("actor", ""), c.get("action", ""), c.get("target", ""), c.get("outcome", "")]
        for c in report.policy_and_rule_changes
    ]) or '<tr><td colspan="6">No policy or configuration changes recorded in this period.</td></tr>'

    usr_rows = _rows([
        [str(u.get("seq", "")), u.get("ts", ""), u.get("actor", ""), u.get("action", ""), u.get("target", ""), u.get("outcome", "")]
        for u in report.user_and_role_changes
    ]) or '<tr><td colspan="6">No user or role changes recorded in this period.</td></tr>'

    bkp_rows = _rows([
        [b.get("created_at", ""), b.get("archive_name") or b.get("id", ""), b.get("backend", b.get("source", "")),
         "yes" if b.get("encrypted") else "no", b.get("actor", "-")]
        for b in report.backups_done
    ]) or '<tr><td colspan="5">No backups recorded in this period.</td></tr>'

    ropa_rows = _rows([
        [
            r["flow_id"],
            f"v{r['version']}",
            ", ".join(r["data_sources"]) or "-",
            r["data_classification"],
            ", ".join(r["pii_types"]) or "not tagged (2.0 labels)",
            r["recipients_destinations"],
            ", ".join(r["models_processors"]) or "-",
        ]
        for r in fw["gdpr_art_30"]["processing_activities"]
    ]) or '<tr><td colspan="7">No published processing activities mapped.</td></tr>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AgentOS Compliance Evidence Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #111827; margin: 32px auto; max-width: 1020px; line-height: 1.45; }}
  h1, h2, h3 {{ color: #0f172a; margin-top: 24px; }}
  .notice {{ background: #fef3c7; border: 1px solid #d97706; border-radius: 6px; padding: 12px 16px; font-weight: 600; margin: 16px 0; }}
  .meta {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0 20px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .card {{ border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px 16px; margin-bottom: 14px; background: #ffffff; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }}
</style>
</head>
<body>
  <h1>AgentOS Compliance Evidence Report</h1>
  <div class="notice">{_esc(report.disclaimer)}</div>
  <div class="meta">
    <div><strong>Period start:</strong> {_esc(p.get("since"))}</div>
    <div><strong>Period end:</strong> {_esc(p.get("until"))}</div>
    <div><strong>Generated at:</strong> {_esc(p.get("generated_at"))}</div>
    <div><strong>Deployment mode:</strong> {_esc(p.get("mode"))}</div>
    <div><strong>AgentOS version:</strong> {_esc(p.get("agentos_version"))}</div>
    <div><strong>Audit chain status:</strong> {_esc(av.get("status"))} ({_esc(av.get("entries_checked"))} checked)</div>
  </div>

  <h2>1. Flows and Versions in Production</h2>
  <table>
    <thead><tr><th>Flow ID</th><th>Version</th><th>Deployed By</th><th>Deployed At</th><th>Content SHA-256</th><th>Change Note</th></tr></thead>
    <tbody>{prod_rows}</tbody>
  </table>

  <h2>2. Approvals (Who / When)</h2>
  <table>
    <thead><tr><th>When</th><th>Who</th><th>Decision</th><th>Channel</th><th>Flow</th><th>Run</th><th>Node</th></tr></thead>
    <tbody>{app_rows}</tbody>
  </table>

  <h2>3. Blocked Attempts by Rule (Total: {report.blocked_attempts_total})</h2>
  <table>
    <thead><tr><th>Rule</th><th>Source</th><th>Count</th><th>Flows</th><th>Last Seen</th></tr></thead>
    <tbody>{blk_rows}</tbody>
  </table>

  <h2>4. Policy and Company-Rule Changes</h2>
  <p>{_esc(report.company_rule_note)}</p>
  <table>
    <thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th></tr></thead>
    <tbody>{pol_rows}</tbody>
  </table>

  <h2>5. User and Role Changes</h2>
  <table>
    <thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th></tr></thead>
    <tbody>{usr_rows}</tbody>
  </table>

  <h2>6. Audit Chain Verification for Period</h2>
  <div class="card">
    <p><strong>Full Chain Status:</strong> {_esc(av.get("status"))} | <strong>Total Checked:</strong> {_esc(av.get("entries_checked"))} | <strong>Entries in Period:</strong> {_esc(av.get("period_entries_count", 0))} | <strong>Scope:</strong> {_esc(av.get("verification_scope"))}</p>
  </div>

  <h2>7. Backups Done</h2>
  <table>
    <thead><tr><th>Created At</th><th>Archive / Ref</th><th>Backend / Source</th><th>Encrypted</th><th>Actor</th></tr></thead>
    <tbody>{bkp_rows}</tbody>
  </table>

  <h2>8. Security Settings Snapshot</h2>
  <div class="card">
    <p><strong>Internal domains:</strong> {_esc(", ".join(report.security_settings_snapshot.get("security_policy", {}).get("internal_domains", [])) or "(none)")}</p>
    <p><strong>HTTP allowlist:</strong> {_esc(", ".join(report.security_settings_snapshot.get("security_policy", {}).get("http_allowlist", [])) or "(none)")}</p>
    <p><strong>Offline mode:</strong> {_esc(report.security_settings_snapshot.get("system_settings", {}).get("offline_mode"))} | <strong>Confidential local-only:</strong> {_esc(report.security_settings_snapshot.get("system_settings", {}).get("confidential_local_only"))}</p>
    <p><strong>Separation of duties:</strong> {_esc(report.security_settings_snapshot.get("access", {}).get("separation_of_duties"))} | <strong>Legacy token enabled:</strong> {_esc(report.security_settings_snapshot.get("access", {}).get("legacy_token_enabled"))}</p>
    <p><strong>Retention (default run data days):</strong> {_esc(report.retention_summary.get("global_policy", {}).get("run_data_days"))}</p>
  </div>

  <h2>9. Framework Evidence Mappings</h2>
  <div class="card">
    <h3>SOC 2 (CC6 / CC7 / CC8)</h3>
    <p><em>{_esc(fw["soc2"]["note"])}</em></p>
    <ul>
      <li><strong>CC6 (Access Controls):</strong> Active users by role: {_esc(fw["soc2"]["CC6_access_controls"]["active_users_by_role"])}; User/role changes: {_esc(fw["soc2"]["CC6_access_controls"]["user_and_role_changes_count"])}; Approvals: {_esc(fw["soc2"]["CC6_access_controls"]["approvals_recorded"])}</li>
      <li><strong>CC7 (System Operations &amp; Monitoring):</strong> Audit chain: {_esc(fw["soc2"]["CC7_system_operations_monitoring"]["audit_chain_status"])}; Blocked attempts: {_esc(fw["soc2"]["CC7_system_operations_monitoring"]["blocked_attempts_total"])}; Backups: {_esc(fw["soc2"]["CC7_system_operations_monitoring"]["backups_recorded"])}</li>
      <li><strong>CC8 (Change Management):</strong> Production flows: {_esc(fw["soc2"]["CC8_change_management"]["production_flows_count"])}; Policy changes: {_esc(fw["soc2"]["CC8_change_management"]["policy_and_rule_changes_count"])}</li>
    </ul>
  </div>

  <div class="card">
    <h3>ISO/IEC 27001 Annex A (Access, Logging, Change Management)</h3>
    <p><em>{_esc(fw["iso_27001"]["note"])}</em></p>
    <ul>
      <li><strong>Access Control:</strong> Users inventoried: {_esc(fw["iso_27001"]["access_control"]["users_total"])}; Role changes: {_esc(fw["iso_27001"]["access_control"]["role_changes_in_period"])}; Separation of duties: {_esc(fw["iso_27001"]["access_control"]["separation_of_duties"])}</li>
      <li><strong>Logging &amp; Monitoring:</strong> Audit chain {_esc(fw["iso_27001"]["logging_and_monitoring"]["audit_chain_status"])} ({_esc(fw["iso_27001"]["logging_and_monitoring"]["entries_checked"])} checked, {_esc(fw["iso_27001"]["logging_and_monitoring"]["period_entries_count"])} in period)</li>
      <li><strong>Change Management:</strong> Production versions tracked: {_esc(len(fw["iso_27001"]["change_management"]["production_versions"]))}; Policy changes: {_esc(fw["iso_27001"]["change_management"]["policy_changes_in_period"])}</li>
    </ul>
  </div>

  <div class="card">
    <h3>GDPR Article 30 -- Record of Processing Activities</h3>
    <p><em>{_esc(fw["gdpr_art_30"]["note"])}</em></p>
    <table>
      <thead><tr><th>Flow</th><th>Version</th><th>Data Sources</th><th>Classification</th><th>PII Types</th><th>Destination</th><th>Models</th></tr></thead>
      <tbody>{ropa_rows}</tbody>
    </table>
    <p><strong>Erasures in period:</strong> {_esc(report.erasure_summary.get("erasure_requests_in_period"))} ({_esc(report.erasure_summary.get("total_items_erased_in_period"))} items; {_esc(report.erasure_summary.get("identifier_storage"))})</p>
  </div>

  <div class="card">
    <h3>India DPDP Act 2023 (Notice, Purpose, Retention)</h3>
    <p><em>{_esc(fw["india_dpdp_2023"]["note"])}</em></p>
    <ul>
      <li><strong>Notice:</strong> {_esc(fw["india_dpdp_2023"]["notice"]["coverage_note"])}</li>
      <li><strong>Purpose Limitation:</strong> Production flows: {_esc(fw["india_dpdp_2023"]["purpose"]["production_flows_count"])}; Blocked policy attempts: {_esc(report.blocked_attempts_total)}</li>
      <li><strong>Retention &amp; Erasure:</strong> Default run data retention: {_esc(fw["india_dpdp_2023"]["retention"]["default_run_data_days"])} days; Erasures in period: {_esc(report.erasure_summary.get("erasure_requests_in_period"))}. {_esc(report.erasure_summary.get("backup_note"))}</li>
    </ul>
  </div>
</body>
</html>
"""


def render_report_pdf(report: ComplianceReportData) -> bytes:
    """Render deterministic local PDF compliance evidence report."""
    p = report.period
    av = report.audit_verification
    fw = report.frameworks

    pdf = PdfBuilder(title="AgentOS Compliance Evidence Report")
    pdf.add_heading("AgentOS Compliance Evidence Report", level=1)
    pdf.add_paragraph(report.disclaimer, font="F2", size=9)
    pdf.add_spacer(4)
    pdf.add_paragraph(
        f"Period: {p.get('since')} to {p.get('until')} | Generated: {p.get('generated_at')} | "
        f"Mode: {p.get('mode')} | Version: {p.get('agentos_version')}",
        font="F3",
        size=8,
    )

    pdf.add_heading("1. Flows and Versions in Production", level=2)
    if not report.flows_in_production:
        pdf.add_bullet("No flows currently deployed to production.")
    for f in report.flows_in_production:
        pdf.add_bullet(
            f"{f['flow_id']} v{f['version']} (deployed by {f.get('deployed_by') or f.get('published_by') or '-'} "
            f"at {f.get('deployed_at') or f.get('published_at') or '-'}, sha256={(f.get('content_sha256') or '')[:12]})"
        )

    pdf.add_heading("2. Approvals (Who / When)", level=2)
    if not report.approvals:
        pdf.add_bullet("No approval decisions recorded in this period.")
    for a in report.approvals:
        pdf.add_bullet(
            f"{a.get('when')} | {a.get('who')} | {a.get('decision')} | channel={a.get('channel')} | "
            f"flow={a.get('flow_id')} run={a.get('run_id')} node={a.get('node_id')}"
        )

    pdf.add_heading(f"3. Blocked Attempts by Rule (Total: {report.blocked_attempts_total})", level=2)
    if not report.blocked_attempts_by_rule:
        pdf.add_bullet("No blocked attempts recorded in this period.")
    for b in report.blocked_attempts_by_rule:
        pdf.add_bullet(f"{b['rule']} [{b['source']}]: {b['count']} hit(s), flows={', '.join(b['flows']) or '-'}")

    pdf.add_heading("4. Policy and Company-Rule Changes", level=2)
    pdf.add_paragraph(report.company_rule_note, size=8)
    if not report.policy_and_rule_changes:
        pdf.add_bullet("No policy or configuration changes recorded in this period.")
    for c in report.policy_and_rule_changes:
        pdf.add_bullet(f"#{c.get('seq')} {c.get('ts')} | {c.get('actor')} | {c.get('action')} -> {c.get('target')} ({c.get('outcome')})")

    pdf.add_heading("5. User and Role Changes", level=2)
    if not report.user_and_role_changes:
        pdf.add_bullet("No user or role changes recorded in this period.")
    for u in report.user_and_role_changes:
        pdf.add_bullet(f"#{u.get('seq')} {u.get('ts')} | {u.get('actor')} | {u.get('action')} -> {u.get('target')} ({u.get('outcome')})")

    pdf.add_heading("6. Audit Chain Verification for Period", level=2)
    pdf.add_bullet(
        f"Status: {av.get('status')} | Checked: {av.get('entries_checked')} | "
        f"In period: {av.get('period_entries_count', 0)} | Scope: {av.get('verification_scope')}"
    )

    pdf.add_heading("7. Backups Done", level=2)
    if not report.backups_done:
        pdf.add_bullet("No backups recorded in this period.")
    for b in report.backups_done:
        pdf.add_bullet(
            f"{b.get('created_at')} | {b.get('archive_name') or b.get('id')} | "
            f"backend={b.get('backend', b.get('source'))} | encrypted={bool(b.get('encrypted'))}"
        )

    pdf.add_heading("8. Security Settings Snapshot", level=2)
    sec = report.security_settings_snapshot
    sp = sec.get("security_policy", {})
    ss = sec.get("system_settings", {})
    acc = sec.get("access", {})
    pdf.add_bullet(f"Internal domains: {', '.join(sp.get('internal_domains', [])) or '(none)'}")
    pdf.add_bullet(f"HTTP allowlist: {', '.join(sp.get('http_allowlist', [])) or '(none)'}")
    pdf.add_bullet(f"Offline mode: {ss.get('offline_mode')} | Confidential local-only: {ss.get('confidential_local_only')}")
    pdf.add_bullet(f"Separation of duties: {acc.get('separation_of_duties')} | Legacy token enabled: {acc.get('legacy_token_enabled')}")
    pdf.add_bullet(f"Default run data retention: {report.retention_summary.get('global_policy', {}).get('run_data_days')} days")

    pdf.add_heading("9. Mapped Compliance Sections", level=2)
    pdf.add_heading("SOC 2 (CC6 / CC7 / CC8)", level=3)
    pdf.add_paragraph(fw["soc2"]["note"], size=8)
    pdf.add_bullet(f"CC6 Access Controls: users_by_role={fw['soc2']['CC6_access_controls']['active_users_by_role']}, user_changes={fw['soc2']['CC6_access_controls']['user_and_role_changes_count']}, approvals={fw['soc2']['CC6_access_controls']['approvals_recorded']}")
    pdf.add_bullet(f"CC7 Operations & Monitoring: audit={av.get('status')}, blocked={report.blocked_attempts_total}, backups={len(report.backups_done)}")
    pdf.add_bullet(f"CC8 Change Management: prod_flows={len(report.flows_in_production)}, policy_changes={len(report.policy_and_rule_changes)}")

    pdf.add_heading("ISO/IEC 27001 Annex A (Access, Logging, Change Management)", level=3)
    pdf.add_paragraph(fw["iso_27001"]["note"], size=8)
    pdf.add_bullet(f"Access Control: users={len(report.user_inventory)}, role_changes={len(report.user_and_role_changes)}, sod={acc.get('separation_of_duties')}")
    pdf.add_bullet(f"Logging & Monitoring: audit_status={av.get('status')}, checked={av.get('entries_checked')}, period_entries={av.get('period_entries_count', 0)}")
    pdf.add_bullet(f"Change Management: prod_versions={len(report.flows_in_production)}, policy_changes={len(report.policy_and_rule_changes)}")

    pdf.add_heading("GDPR Article 30 -- Record of Processing Activities", level=3)
    pdf.add_paragraph(fw["gdpr_art_30"]["note"], size=8)
    for r in fw["gdpr_art_30"]["processing_activities"]:
        pdf.add_bullet(
            f"{r['flow_id']} v{r['version']}: sources={','.join(r['data_sources']) or '-'} | "
            f"class={r['data_classification']} | dest={r['recipients_destinations']} | models={','.join(r['models_processors']) or '-'}"
        )
    pdf.add_bullet(f"Erasures in period: {report.erasure_summary.get('erasure_requests_in_period')} ({report.erasure_summary.get('total_items_erased_in_period')} items)")

    pdf.add_heading("India DPDP Act 2023 (Notice, Purpose, Retention)", level=3)
    pdf.add_paragraph(fw["india_dpdp_2023"]["note"], size=8)
    pdf.add_bullet(f"Notice: {fw['india_dpdp_2023']['notice']['coverage_note']}")
    pdf.add_bullet(f"Purpose: prod_flows={len(report.flows_in_production)}, blocked_policy_attempts={report.blocked_attempts_total}")
    pdf.add_bullet(f"Retention & Erasure: default_run_data_days={report.retention_summary.get('global_policy', {}).get('run_data_days')}; {report.erasure_summary.get('backup_note')}")

    return pdf.build()
